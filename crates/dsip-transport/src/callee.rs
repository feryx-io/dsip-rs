//! Looking up what a caller needs of a callee before it places a call: the key what it sends is sealed to, and the relay
//! it is reached at, which its DID document names, or, for a `did:dsip`, its hint. It runs off the agent's loop ([`look_up`]); what it found is then held
//! ([`crate::agent::Agent::hold_callee`]), and only then does the endpoint decide what goes sealed.
//!
//! Spec: §8.1 (rule 4: the DID document is authoritative for service endpoints; rule 6: a hint only for an identity without a document), §10.4 "A key that
//! was not found" (2.0, spec-gap 257), DHT Hints Profile §5 (the winner's bundle carries the subject's key record and key
//! agreement delegation).

use dsip_core::did::{DidDocument, StaticResolver};
use dsip_dht::record::Hint;

use crate::hints::HintsClient;
use crate::resolver::DidResolver;

/// What was found of a callee.
#[derive(Debug, Clone, Default)]
pub struct Callee {
    /// The winning hint of a `did:dsip`: its relay, its key records, its key agreement delegation.
    pub hint: Option<Box<Hint>>,
    /// The DID document of any other DID.
    pub document: Option<DidDocument>,
}

impl Callee {
    /// The relay the callee is reached at: the one its DID document names, or, without a document, its hint. `None` when
    /// neither names one: the caller's own relay is then asked.
    ///
    /// Spec: §8.1 rules 4 and 6, §13.2.
    pub fn relay(&self) -> Option<String> {
        match &self.document {
            Some(d) => d.signaling_uri(),
            None => self.hint.as_ref().and_then(|h| crate::hints::relay_of(h)),
        }
    }
}

/// Look `did` up: a `did:dsip` on the hints nodes, any other DID by its method, through `documents`. `needed` says that its
/// key is not held ([`dsip_endpoint::RecipientKey::NotFound`]): then the nodes that cannot answer now are asked again for a
/// few seconds ([`HintsClient::look_up_patiently`]). With a key held already each node is asked once, for the relay the hint
/// names. A document is fetched either way: it names the relay ([`Callee::relay`]).
///
/// Spec: §8.1, §10.4 (2.0, spec-gap 257). Impl: the document of a DID is fetched once: only the hints nodes are said to be
/// asked again.
pub async fn look_up(did: &str, needed: bool, hints: Option<&HintsClient>, documents: &dyn DidResolver) -> Callee {
    if !did.starts_with(dsip_core::did::DID_DSIP) {
        let document = documents.resolve(did).await.map_err(|e| tracing::info!("the document of {did}: {e}")).ok();
        return Callee { document, ..Callee::default() };
    }
    let Some(hints) = hints else { return Callee::default() };
    // a `did:dsip` needs no documents: its key record is in the hint's bundle
    let (none, now) = (StaticResolver::default(), crate::now_s());
    let found = if needed { hints.look_up_patiently(did, &none, now).await } else { hints.look_up(did, &none, now).await };
    Callee { hint: found.hint().map(Box::new), ..Callee::default() }
}
