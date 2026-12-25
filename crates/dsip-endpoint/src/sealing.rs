//! Whether what is sent to a DID is sealed: what is known of its key agreement key ([`RecipientKey`]), and what follows
//! from that when the key was not found. Every message of a session goes through the one rule here.
//!
//! Spec: §10.4 "Who seals", "A key that was not found" (2.0, spec-gap 257).
//! Impl: the rule is in [`RecipientKey::absent`] (which DIDs can be said to have no key), `decide` (what is done then) and
//! the sessions' choices, and nowhere else; the `key-agreement` vectors' `bodies` check runs these ([`run_vector`]).

use std::collections::HashMap;

use serde_json::{json, Value};

use crate::error::{Error, Result};

/// What is known of the key agreement key of a DID.
///
/// Spec: §10.4 "A key that was not found" (2.0, spec-gap 257) — not finding a key is not the same as there being none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientKey {
    /// It is held: this X-Wing public key. What is sealed to the DID goes to it, whatever a later lookup says.
    Held(Vec<u8>),
    /// There is none: the DID's document is held and names none, and no delegation of one is held. What is sent goes in
    /// clear.
    None,
    /// It is not held, and nothing held says that there is none. Looking it up may find it.
    NotFound,
}

impl RecipientKey {
    /// What the absence of a key for `did` means, `document` saying whether its DID document is held.
    ///
    /// Spec: §10.4 (2.0, spec-gap 257) — a `did:dsip` always has a key, named by its key record (§7.2); for a `did:web`
    /// there is none only when its document was obtained and names none.
    /// Impl: a DID of any other method is judged as a `did:web` is: only its document can say that there is none.
    pub(crate) fn absent(did: &str, document: bool) -> RecipientKey {
        if document && !did.starts_with("did:dsip:") {
            RecipientKey::None
        } else {
            RecipientKey::NotFound
        }
    }
}

/// How the sealable fields of a message go: sealed to the key (`Some`), or in clear (`None`). `clear` says that the
/// user, told that the relays on the way will read them, chose to send this attempt in clear.
///
/// Spec: §10.4 (2.0, spec-gap 257) — a key held is sealed to, the user's choice notwithstanding; without one that was
/// found, the fields do not go in clear unless the user chose so for this call.
pub(crate) fn decide(key: RecipientKey, to: &str, clear: bool) -> Result<Option<Vec<u8>>> {
    match key {
        RecipientKey::Held(k) => Ok(Some(k)),
        RecipientKey::None => Ok(None),
        RecipientKey::NotFound if clear => Ok(None),
        RecipientKey::NotFound => Err(Error::KeyNotFound(to.to_string())),
    }
}

/// Whether `payload` carries a field that §10.4 seals.
pub(crate) fn has_sealable(payload: &Value) -> bool {
    dsip_schema::sealed::sealable(payload["type"].as_str().unwrap_or("")).iter().any(|f| payload.get(*f).is_some())
}

/// Whether every sealable field of `payload`, a message opened here, was among those that arrived sealed; `None` when it
/// carries no such field.
pub(crate) fn arrived_sealed(payload: &Value, sealed: &[String]) -> Option<bool> {
    has_sealable(payload).then(|| {
        dsip_schema::sealed::sealable(payload["type"].as_str().unwrap_or("")).iter().all(|f| payload.get(*f).is_none() || sealed.iter().any(|s| s == f))
    })
}

/// What is known of one session's bodies.
#[derive(Debug, Default)]
struct Bodies {
    /// Whom the user chose to call in clear in this session.
    clear_to: Option<String>,
    /// Whether everything sealable so far went, and came, sealed.
    sealed: Option<bool>,
}

/// The sessions' bodies, for as long as the sessions last.
#[derive(Debug, Default)]
pub(crate) struct Sessions(HashMap<String, Bodies>);

impl Sessions {
    /// The user chose to send what goes `to` this DID in `session` in clear.
    ///
    /// Spec: §10.4 (2.0, spec-gap 257) — the choice covers one attempt: the `invite` and what is sent to the same `to` in
    /// its session. It is not remembered for the next call: it goes with the session and is written nowhere.
    pub(crate) fn choose_clear(&mut self, session: &str, to: &str) {
        self.0.entry(session.to_string()).or_default().clear_to = Some(to.to_string());
    }

    /// Whether that was chosen.
    pub(crate) fn clear_chosen(&self, session: &str, to: &str) -> bool {
        self.0.get(session).is_some_and(|b| b.clear_to.as_deref() == Some(to))
    }

    /// Note a message of `session` whose bodies went or came `sealed`; the session's status when that changed it.
    ///
    /// Impl: §10.4 says that a client shows "that a session's bodies are not sealed" and not what a session is of which
    /// one message went in clear and the later ones sealed (the callee's key record comes with its answer). Such a
    /// session counts as not sealed to its end: what was in the clear message stays read.
    pub(crate) fn note(&mut self, session: &str, sealed: bool) -> Option<bool> {
        let b = self.0.entry(session.to_string()).or_default();
        let now = sealed && b.sealed != Some(false);
        (b.sealed.replace(now) != Some(now)).then_some(now)
    }

    /// The session's status: `None` before anything sealable went or came.
    pub(crate) fn sealed(&self, session: &str) -> Option<bool> {
        self.0.get(session)?.sealed
    }

    /// Keep what is known of the sessions that `live` names.
    pub(crate) fn retain(&mut self, live: impl Fn(&str) -> bool) {
        self.0.retain(|s, _| live(s));
    }
}

/// Run a `key-agreement/` vector whose `check` is `bodies`: its actual expectation object. What the endpoint does with a
/// message is done here: `source` and `document_obtained` give what is known of the key, `clear_chosen` is noted attempt by
/// attempt as the invites of sessions are, and the rule is asked for `attempt`. `lookup` changes nothing: what a lookup
/// finds is held, and what it does not find is not.
///
/// Spec: §10.4 "Who seals", "A key that was not found" (2.0, spec-gap 257).
pub fn run_vector(v: &Value) -> Value {
    let i = &v["input"];
    let (Some(to), Some(attempt), Some(source)) = (i["to"].as_str(), i["attempt"].as_str(), i["source"].as_str()) else {
        return json!({"verdict": "error", "detail": "bodies needs to, attempt and source"});
    };
    let key = match source {
        "document" | "delegation" | "record" => RecipientKey::Held(vec![]),
        "none" => RecipientKey::absent(to, i["document_obtained"] == true),
        other => return json!({"verdict": "error", "detail": format!("unknown source {other}")}),
    };
    let mut sessions = Sessions::default();
    for chosen in i["clear_chosen"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        sessions.choose_clear(chosen, to);
    }
    let bodies = match decide(key, to, sessions.clear_chosen(attempt, to)) {
        Ok(Some(_)) => "sealed",
        Ok(None) => "clear",
        Err(_) => "not-sent",
    };
    json!({"verdict": "accept", "bodies": bodies})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_document_says_that_there_is_no_key() {
        assert_eq!(RecipientKey::absent("did:web:example.org", true), RecipientKey::None);
        assert_eq!(RecipientKey::absent("did:web:example.org", false), RecipientKey::NotFound);
        assert_eq!(RecipientKey::absent("did:dsip:abc", false), RecipientKey::NotFound);
        assert_eq!(RecipientKey::absent("did:dsip:abc", true), RecipientKey::NotFound, "a did:dsip always has one");
    }

    #[test]
    fn what_is_known_and_what_was_chosen_decide() {
        let held = || RecipientKey::Held(vec![7]);
        assert_eq!(decide(held(), "did:x", false).unwrap(), Some(vec![7]));
        assert_eq!(decide(held(), "did:x", true).unwrap(), Some(vec![7]), "a key held is used, whatever was chosen");
        assert_eq!(decide(RecipientKey::None, "did:x", false).unwrap(), None);
        assert_eq!(decide(RecipientKey::NotFound, "did:x", true).unwrap(), None);
        assert!(matches!(decide(RecipientKey::NotFound, "did:x", false), Err(Error::KeyNotFound(d)) if d == "did:x"));
    }

    #[test]
    fn a_session_is_sealed_until_something_goes_in_clear() {
        let mut s = Sessions::default();
        assert_eq!(s.sealed("a"), None);
        assert_eq!(s.note("a", true), Some(true));
        assert_eq!(s.note("a", true), None, "said once");
        assert_eq!(s.note("a", false), Some(false));
        assert_eq!(s.note("a", true), None);
        assert_eq!(s.sealed("a"), Some(false));
        s.choose_clear("a", "did:x");
        assert!(s.clear_chosen("a", "did:x") && !s.clear_chosen("a", "did:y") && !s.clear_chosen("b", "did:x"));
        s.retain(|_| false);
        assert!(!s.clear_chosen("a", "did:x") && s.sealed("a").is_none());
    }

    #[test]
    fn a_message_with_one_field_in_clear_did_not_arrive_sealed() {
        let p = json!({"type": "info", "about": "transport:webrtc", "data": {}});
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(arrived_sealed(&p, &names(&["about", "data"])), Some(true));
        assert_eq!(arrived_sealed(&p, &names(&["data"])), Some(false));
        assert_eq!(arrived_sealed(&json!({"type": "progress", "status": "ringing"}), &[]), None);
    }
}
