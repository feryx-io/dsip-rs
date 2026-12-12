//! Post-quantum media keys: the `pq` member of a `transport:webrtc` descriptor and the SRTP keying material.
//!
//! Spec: B§7.1 (spec-gap 214) — offer and answer may each carry 32 random octets in a sealed `transports` (§10.4,
//! X-Wing). When both do, the keying material RFC 5764 §4.2 exports from DTLS is replaced by HKDF-SHA-256 over it,
//! salted with the two contributions and bound to the ids of the two messages, so a recorded call does not open by
//! breaking the DTLS exchange alone.

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;

use dsip_core::{RejectCode, Verdict};

/// The octets of a contribution.
pub const LEN: usize = 32;

/// B§7.1: the 32 octets of a `pq` member; `None` when it is not their unpadded base64url (43 characters of the
/// URL-safe alphabet, the one encoding of those octets).
pub fn octets(value: &Value) -> Option<[u8; LEN]> {
    let s = value.as_str()?;
    if s.len() != 43 || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return None;
    }
    let bytes = dsip_core::b64::decode(s)?;
    // B§7.1: a last character with bits no octet holds is the encoding of no 32 octets
    (dsip_core::b64::encode(&bytes) == s).then_some(())?;
    bytes.try_into().ok()
}

/// A new contribution, as a descriptor carries it. `random` is 32 octets from a cryptographically secure source.
pub fn member(random: &[u8; LEN]) -> String {
    dsip_core::b64::encode(random)
}

/// B§7.1 "The keys": the keying material SRTP uses, in RFC 5764 §4.2's layout. With a `pq` on the offer and on the
/// answer it is `HKDF-Expand(HKDF-Extract(pq_offer ‖ pq_answer, ekm), "dsip pq-media v1" ‖ 0 ‖ offer_id ‖ 0 ‖
/// answer_id, len(ekm))`; when either has none (or one that is not a contribution), `ekm` itself.
pub fn keys(ekm: &[u8], pq_offer: &Value, pq_answer: &Value, offer_id: &str, answer_id: &str) -> Vec<u8> {
    match (octets(pq_offer), octets(pq_answer)) {
        (Some(o), Some(a)) => mix(ekm, &o, &a, offer_id, answer_id),
        _ => ekm.to_vec(),
    }
}

/// B§7.1's `OKM` for two contributions.
pub fn mix(ekm: &[u8], pq_offer: &[u8; LEN], pq_answer: &[u8; LEN], offer_id: &str, answer_id: &str) -> Vec<u8> {
    let hmac = |key: &[u8], parts: &[&[u8]]| {
        let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
        parts.iter().for_each(|p| m.update(p));
        m.finalize().into_bytes()
    };
    let salt = [pq_offer.as_slice(), pq_answer.as_slice()].concat();
    let prk = hmac(&salt, &[ekm]);
    let info = [b"dsip pq-media v1\0".as_slice(), offer_id.as_bytes(), b"\0", answer_id.as_bytes()].concat();
    let (mut okm, mut block) = (Vec::with_capacity(ekm.len() + 32), Vec::new());
    let mut i = 1u8;
    while okm.len() < ekm.len() {
        block = hmac(&prk, &[&block, &info, &[i]]).to_vec();
        okm.extend_from_slice(&block);
        i += 1;
    }
    okm.truncate(ekm.len());
    okm
}

/// B§7.1 "Refusing", after every other check of a description: a `pq` that is not one; one in a `transports` that
/// did not arrive sealed; on an answer (`offer` given), one the offer did not carry. `None`: nothing to refuse.
pub(crate) fn check(descriptor: &Value, bad: &'static str, sealed: &[&str], offer: Option<&Value>) -> Option<Verdict> {
    let pq = descriptor.get("pq")?;
    let refuse = |code, detail: &str| Some(Verdict::reject_with(code, bad).detail(detail.to_string()));
    if octets(pq).is_none() {
        return refuse(RejectCode::BindingPqInvalid, "transports[0].pq is not the base64url of 32 octets");
    }
    if !sealed.contains(&"transports") {
        return refuse(RejectCode::BindingPqInClear, "transports[0].pq in a transports that was not sealed");
    }
    if let Some(offer) = offer {
        if octets(crate::transport0(offer).get("pq").unwrap_or(&Value::Null)).is_none() {
            return refuse(RejectCode::BindingPqUnsolicited, "the offer carried no pq");
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// B§7.1's worked example.
    #[test]
    fn the_worked_example() {
        let ekm: Vec<u8> = (0x40..0x40 + 60).collect();
        let keys = keys(&ekm, &json!("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"), &json!("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"),
                        "01JEVQ3K5T0000000000000001", "01JEVQ3K5T0000000000000002");
        assert_eq!(hex::encode(&keys),
                   "e7cb5e96e9b219d966597dfb31fb2a2478d4ceecad80a3f4283a4349bcc91013fdbf0b1505b8ab04af1630b641ea2169b692cf6e9553b08a5d926338");
        assert_eq!(octets(&json!(member(&[7; 32]))), Some([7; 32]));
    }
}
