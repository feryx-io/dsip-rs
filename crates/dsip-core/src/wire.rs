//! Wire-format payload rules enforced at parse.
//!
//! Spec: §10.3 — UTF-8, no number but an integer from -(2^53-1) to 2^53-1 written with digits only, integer
//! timestamps. These are enforced *before* any schema runs, on the decoded payload bytes, so a
//! payload that merely looks schema-valid after lossy parsing never gets that far.

use serde_json::Value;

use crate::did::is_did;
use crate::ulid::Ulid;
use crate::verdict::{RejectCode, Verdict};

/// The largest integer a payload may hold, 2^53 - 1; the smallest is its negative.
///
/// Spec: §10.3 (2.0, spec-gap 247; the range of I-JSON, RFC 7493 §2.2).
pub const MAX_INTEGER: i64 = (1 << 53) - 1;

/// Parse payload bytes into a JSON object under the §10.3 rules. In this order: `payload-not-utf8`, `payload-not-json`
/// (not JSON, not an object, or a lone surrogate, which serde_json refuses), `payload-float` (a number that is not a
/// wire-format integer, as written: [`numbers_are_integers`]).
///
/// `core_shape` additionally requires the DSIP core fields (`dsip`, `type`, `id`,
/// `from`, `issued_at`, `expires_at`) with correct primitive types; it is off
/// for delegation credentials, whose payload is not a message.
pub fn parse_payload(raw: &[u8], core_shape: bool) -> Result<Value, Verdict> {
    let text = std::str::from_utf8(raw).map_err(|_| Verdict::reject(RejectCode::PayloadNotUtf8))?;
    let value: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        // §10.3: "whatever value its parser would give it" — serde_json gives `1e400` none, and calls it a syntax error
        Err(_) if json_but_for_numbers(text).is_some_and(|v| v.is_object()) => return Err(Verdict::reject(RejectCode::PayloadFloat)),
        Err(_) => return Err(Verdict::reject(RejectCode::PayloadNotJson)),
    };
    if !value.is_object() {
        return Err(Verdict::reject(RejectCode::PayloadNotJson));
    }
    if !numbers_are_integers(text.as_bytes()) {
        return Err(Verdict::reject(RejectCode::PayloadFloat));
    }
    if core_shape {
        check_core_shape(&value)?;
    }
    Ok(value)
}

/// The number tokens of `text`, which is JSON: the byte ranges outside strings that start with a digit or `-`. Outside a
/// string nothing else in JSON does.
fn number_tokens(text: &[u8]) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
    let mut i = 0;
    std::iter::from_fn(move || {
        while let Some(&b) = text.get(i) {
            match b {
                b'"' => {
                    i += 1;
                    while let Some(&c) = text.get(i) {
                        // an escape is two bytes here: what follows `\u` is hex digits, never a quote
                        i += if c == b'\\' { 2 } else { 1 };
                        if c == b'"' {
                            break;
                        }
                    }
                }
                b'-' | b'0'..=b'9' => {
                    let start = i;
                    while text.get(i).is_some_and(|c| matches!(c, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')) {
                        i += 1;
                    }
                    return Some(start..i);
                }
                _ => i += 1,
            }
        }
        None
    })
}

/// Whether `n`, a number as JSON writes it, is a wire-format integer: `0`, or an optional `-`, a digit from 1 to 9 and
/// further digits, from -[`MAX_INTEGER`] to [`MAX_INTEGER`].
fn is_wire_integer(n: &[u8]) -> bool {
    let digits = n.strip_prefix(b"-").unwrap_or(n);
    match digits {
        b"0" => n.len() == 1,
        [b'1'..=b'9', rest @ ..] if rest.len() < 16 && rest.iter().all(u8::is_ascii_digit) => {
            digits.iter().fold(0i64, |v, d| v * 10 + i64::from(d - b'0')) <= MAX_INTEGER
        }
        _ => false,
    }
}

/// Whether every number in `json`, a text a JSON parser has accepted, is an integer from -(2^53-1) to 2^53-1 written as
/// `0` or as an optional `-`, a digit from 1 to 9 and further digits: no fraction, no exponent, no `-0`.
///
/// Spec: §10.3 (2.0, spec-gap 247) — a number is judged as written, whatever value a parser gives it.
/// Impl: the text is read, not serde_json's `Value`, which has `1e3` and `1000.0` alike and drops the first of two
/// members of one name. One pass, nothing copied, no recursion.
pub fn numbers_are_integers(json: &[u8]) -> bool {
    number_tokens(json).all(|r| is_wire_integer(&json[r]))
}

/// `text`, which serde_json refused, read with `0` for every number that is JSON but no wire-format integer; `None` when
/// that is no JSON either, or there is no such number. Only a refused text comes here.
fn json_but_for_numbers(text: &str) -> Option<Value> {
    let (mut out, mut from) = (String::new(), 0);
    for r in number_tokens(text.as_bytes()) {
        let n = &text[r.clone()];
        if !is_wire_integer(n.as_bytes()) && is_json_number(n.as_bytes()) {
            out.push_str(&text[from..r.start]);
            out.push('0');
            from = r.end;
        }
    }
    if from == 0 {
        return None;
    }
    out.push_str(&text[from..]);
    serde_json::from_str(&out).ok()
}

/// Whether `n` is a number by JSON's grammar (RFC 8259 §6).
fn is_json_number(n: &[u8]) -> bool {
    let digits = |s: &[u8]| s.iter().take_while(|b| b.is_ascii_digit()).count();
    let mut s = n.strip_prefix(b"-").unwrap_or(n);
    let int = digits(s);
    if int == 0 || (int > 1 && s[0] == b'0') {
        return false;
    }
    s = &s[int..];
    if let Some(f) = s.strip_prefix(b".") {
        let k = digits(f);
        if k == 0 {
            return false;
        }
        s = &f[k..];
    }
    if let [b'e' | b'E', e @ ..] = s {
        let e = e.strip_prefix(b"+").or_else(|| e.strip_prefix(b"-")).unwrap_or(e);
        let k = digits(e);
        if k == 0 {
            return false;
        }
        s = &e[k..];
    }
    s.is_empty()
}

/// Whether every number in `v`, a value already parsed or one about to be written, is an integer from -(2^53-1) to
/// 2^53-1. What a peer sent is judged by its text ([`parse_payload`]); this is for what never was one.
///
/// Spec: §10.3 (2.0, spec-gap 247).
pub fn holds_only_integers(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.as_i64().is_some_and(|n| (-MAX_INTEGER..=MAX_INTEGER).contains(&n)),
        Value::Array(a) => a.iter().all(holds_only_integers),
        Value::Object(o) => o.values().all(holds_only_integers),
        _ => true,
    }
}

/// Core fields every DSIP payload must carry, typed, before schema validation.
pub fn check_core_shape(p: &Value) -> Result<(), Verdict> {
    let shape = |what: &str| Err(Verdict::reject(RejectCode::PayloadShape).detail(what.to_string()));
    if !p.get("dsip").is_some_and(Value::is_object) {
        return shape("dsip");
    }
    if !p.get("type").is_some_and(Value::is_string) {
        return shape("type");
    }
    if p.get("id").and_then(Value::as_str).and_then(Ulid::parse).is_none() {
        return shape("id");
    }
    if !p.get("from").and_then(Value::as_str).is_some_and(is_did) {
        return shape("from");
    }
    let ts = |k: &str| p.get(k).and_then(Value::as_i64).filter(|t| *t >= 0);
    if ts("issued_at").is_none() || ts("expires_at").is_none() {
        return shape("timestamps");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_judged_as_written() {
        let code = |t: &str| parse_payload(t.as_bytes(), false).err().and_then(|v| v.code);
        for ok in ["0", "7", "-1", "10", "9007199254740991", "-9007199254740991"] {
            for t in [format!(r#"{{"a":{ok}}}"#), format!(r#"{{"a":[ {ok} ,{{"b":{ok}}}]}}"#)] {
                assert_eq!(code(&t), None, "{t}");
            }
        }
        for bad in ["-0", "0.0", "-0.0", "1.0", "1e3", "1E3", "1e+3", "10e-1", "0e0", "9007199254740992", "-9007199254740992", "9007199254740993",
                    "9223372036854775808", "18446744073709551616", "100000000000000000000000000000", "1e400", "-1e400", "1e99999999999999999999"] {
            for t in [format!(r#"{{"a":{bad}}}"#), format!(r#"{{"a":[1,{{"b":{bad}}}]}}"#), format!(r#"{{"a":{bad},"a":1}}"#),
                      format!(r#"{{"s":"\\\"","a":{bad}}}"#)] {
                assert_eq!(code(&t), Some(RejectCode::PayloadFloat), "{t}");
            }
            // digits in a string or a member name are no number, whatever is escaped around them
            for t in [format!(r#"{{"a":"{bad}"}}"#), format!(r#"{{"{bad}":"\" {bad}"}}"#), format!(r#"{{"a":"\\\\\"{bad}\u0022{bad}","b":"\\"}}"#)] {
                assert_eq!(code(&t), None, "{t}");
            }
            // what is no JSON object is said first
            for t in [format!(r#"{{"a":{bad}"#), format!(r#"{{"a":{bad},"b":01}}"#), format!(r#"{{"a":{bad},"b":"\ud83d"}}"#), format!("[{bad}]"), bad.to_string()] {
                assert_eq!(code(&t), Some(RejectCode::PayloadNotJson), "{t}");
            }
        }
        for t in [r#"{"a":01}"#, r#"{"a":1.}"#, r#"{"a":+1}"#, r#"{"a":1e}"#, r#"{"a":-}"#, r#"{"a":.5}"#, r#"{"a":1-1}"#, r#"{"a":-01}"#] {
            assert_eq!(code(t), Some(RejectCode::PayloadNotJson), "{t}");
        }
    }

    #[test]
    fn a_value_is_judged_by_its_range() {
        use serde_json::json;
        assert!(holds_only_integers(&json!({"a": [MAX_INTEGER, -MAX_INTEGER, {"b": 0}], "c": "1.5"})));
        for bad in [json!(2.0), json!(-0.0), json!(MAX_INTEGER + 1), json!(-MAX_INTEGER - 1), json!(u64::MAX), json!(1.79e9)] {
            assert!(!holds_only_integers(&json!({"a": [1, {"b": bad}]})));
        }
    }

    #[test]
    fn not_an_object_and_not_utf8() {
        assert_eq!(parse_payload(b"[1]", true).unwrap_err().code, Some(RejectCode::PayloadNotJson));
        assert_eq!(parse_payload(b"\xff", true).unwrap_err().code, Some(RejectCode::PayloadNotUtf8));
    }
}
