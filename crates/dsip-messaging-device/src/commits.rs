//! Commits a device makes: built for a change of the group, deposited with their welcome and grants, and retried as the
//! vector-pinned `CommitRetry` decides when the hub refuses them.
//!
//! Spec: M§6.5 (a commit is applied only on the hub's `accepted`; on a conflict the device syncs past the winning commit
//! and re-proposes while still needed), M§7.2 (an identity's devices added in one commit), M§7.3 (another identity removed
//! whole, every leaf of it; leaving by committing the leaver's Remove proposals), M§7.4 (a commit moving the hub),
//! M§14.2 (an Add carries the grants that admitted it), M§6.4 (a Welcome that would pass `MAX_MLS_BYTES` with the
//! `ratchet_tree` extension inline is made without it, and the tree goes as a blob; 2.0, spec-gap 209).
//!
//! Impl (spec-gap 58, spec-gap 60): the decisions are `dsip_messaging::client::CommitRetry`'s; [`Retry`] reads them as
//! types. When a host re-proposes, and what it calls still needed, stays the host's.

use dsip_core::envelope::Context;
use dsip_messaging::client::CommitRetry;
use dsip_mls::{member_identity, Device};
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use serde_json::{json, Value};

/// A change of the group a commit makes.
pub enum Change<'a> {
    /// Add these devices' KeyPackages, already authenticated (M§5.5, M§7.2).
    Add(&'a [KeyPackage]),
    /// Remove these leaves (M§7.3).
    Remove(&'a [LeafNodeIndex]),
    /// Refresh this device's own leaf key material (post-compromise security), with the delegation the device holds now
    /// in the new leaf (M§6.2 "Renewal").
    Update,
    /// Move the group to another hub, `{did, uri}`: `dsip_conversation.hub` and nothing else (M§7.4).
    MoveHub(&'a Value),
    /// Commit the pending proposals: a leave, by the leaver's Remove proposals (M§7.3 "Leaving").
    Proposals,
}

/// A commit staged in the group, and its welcome if it adds anyone.
#[derive(Debug)]
pub struct Built {
    /// The commit's MLS bytes.
    pub commit: Vec<u8>,
    /// The welcome's MLS bytes.
    pub welcome: Option<Vec<u8>>,
    /// The ratchet tree after the commit ([`dsip_mls::ratchet_tree`]'s bytes), when the welcome was made without it
    /// (M§6.4): the committer uploads it as a blob and names it in the deposit's `ratchet_tree_blob`.
    pub tree: Option<Vec<u8>>,
}

impl Built {
    /// The handshake deposit's fields (M§5.2): the commit, its welcome, and the grants that admitted the devices it adds
    /// (M§14.2), when there are any.
    pub fn fields(&self, grants: &[String]) -> Value {
        let mut fields = json!({"mls": dsip_core::b64::encode(&self.commit)});
        if let Some(w) = &self.welcome {
            fields["welcome"] = json!(dsip_core::b64::encode(w));
        }
        if !grants.is_empty() {
            fields["grants"] = json!(grants);
        }
        fields
    }
}

/// Stage a commit for `change` in `group` (M§6.5: merged only once the hub accepts it).
///
/// Spec: M§6.4 — a Welcome MUST NOT inline the `ratchet_tree` extension when that would exceed `MAX_MLS_BYTES`.
/// Impl: the commit is built with the tree inline, as the group is configured; only when its Welcome comes out over
/// the limit is that commit dropped (it never left the device) and the change committed again with a Welcome that
/// leaves the tree out ([`Built::tree`]). A small group is built once, as before.
pub fn build<P: OpenMlsProvider>(mls: &Device<P>, group: &mut MlsGroup, change: Change) -> Result<Built, String> {
    build_within(mls, group, change, dsip_messaging::checks::MAX_MLS_BYTES)
}

/// [`build`], with the size a Welcome may reach with its tree inline (`MAX_MLS_BYTES`; a test sets less).
pub fn build_within<P: OpenMlsProvider>(mls: &Device<P>, group: &mut MlsGroup, change: Change, limit: usize) -> Result<Built, String> {
    let e = |x: &dyn std::fmt::Debug| format!("{x:?}");
    let built = build_inline(mls, group, &change)?;
    if built.welcome.as_ref().is_none_or(|w| w.len() <= limit) {
        return Ok(built);
    }
    let provider = mls.provider();
    group.clear_pending_commit(provider.storage()).map_err(|x| e(&x))?;
    let b = group.commit_builder();
    let b = match &change {
        Change::Add(kps) => b.propose_adds(kps.iter().cloned()).force_self_update(true),
        Change::Remove(leaves) => b.propose_removals(leaves.iter().cloned()),
        Change::Update => b.leaf_node_parameters(mls.leaf_parameters().map_err(|x| x.0)?),
        Change::Proposals => b,
        // a commit that moves the hub carries no welcome ([`build_inline`])
        Change::MoveHub(_) => return Err("a hub move with a welcome".into()),
    };
    let bundle = b
        .consume_proposal_store(true)
        .load_psks(provider.storage())
        .map_err(|x| e(&x))?
        .use_ratchet_tree_extension(false)
        .build(provider.rand(), provider.crypto(), &mls.signer(), |_| true)
        .map_err(|x| e(&x))?
        .stage_commit(provider)
        .map_err(|x| e(&x))?;
    let (commit, welcome, _) = bundle.into_messages();
    let tree = dsip_mls::pending_ratchet_tree(group, provider).map_err(|x| x.0)?.ok_or("no tree for the staged commit")?;
    Ok(Built {
        commit: commit.tls_serialize_detached().map_err(|x| e(&x))?,
        welcome: welcome.map(|w| w.tls_serialize_detached()).transpose().map_err(|x| e(&x))?,
        tree: Some(tree),
    })
}

/// The commit for `change` as the group's configuration makes it: its Welcome carries the ratchet tree.
fn build_inline<P: OpenMlsProvider>(mls: &Device<P>, group: &mut MlsGroup, change: &Change) -> Result<Built, String> {
    let (provider, signer) = (mls.provider(), mls.signer());
    let e = |x: &dyn std::fmt::Debug| format!("{x:?}");
    let (commit, welcome) = match *change {
        Change::Add(kps) => {
            let (commit, welcome, _) = group.add_members(provider, &signer, kps).map_err(|x| e(&x))?;
            (commit, Some(welcome))
        }
        Change::Remove(leaves) => {
            let (commit, welcome, _) = group.remove_members(provider, &signer, leaves).map_err(|x| e(&x))?;
            (commit, welcome)
        }
        Change::Update => {
            // M§6.2 "Renewal": the new leaf carries the delegation the device holds now
            let (commit, welcome, _) = group.self_update(provider, &signer, mls.leaf_parameters().map_err(|x| x.0)?).map_err(|x| e(&x))?.into_messages();
            (commit, welcome)
        }
        Change::MoveHub(hub) => (mls.move_hub_commit(group, hub).map_err(|x| x.0)?, None),
        Change::Proposals => {
            let (commit, welcome, _) = group.commit_to_pending_proposals(provider, &signer).map_err(|x| e(&x))?;
            (commit, welcome)
        }
    };
    Ok(Built {
        commit: commit.tls_serialize_detached().map_err(|x| e(&x))?,
        welcome: welcome.map(|w| w.tls_serialize_detached()).transpose().map_err(|x| e(&x))?,
        tree: None,
    })
}

/// The leaves of `group` that are `identity`'s, every device of it, whether or not its delegation is still live.
///
/// Spec: M§7.3 — another identity is removed whole, and one that leaves proposes the removal of every leaf of it; M§7.5
/// (spec-gap 139) — a lapsed leaf is its identity's until a commit removes it.
pub fn identity_leaves(group: &MlsGroup, identity: &str) -> Vec<LeafNodeIndex> {
    group.members().filter(|m| dsip_mls::leaf_subject(group, m.index).as_deref() == Some(identity)).map(|m| m.index).collect()
}

/// The leaves of `group` whose credential names `device`, whether or not their delegation still verifies: a lapsed
/// device is removed by its credential.
pub fn device_leaves(group: &MlsGroup, device: &str) -> Vec<LeafNodeIndex> {
    group.members()
        .filter(|m| BasicCredential::try_from(m.credential.clone()).is_ok_and(|b| b.identity() == device.as_bytes()))
        .map(|m| m.index)
        .collect()
}

/// Every leaf of `group`: the device its credential names, and when the delegation it carries was issued (`None` when it
/// carries no single one), whether or not that delegation is still live.
pub fn delegated_leaves(group: &MlsGroup) -> Vec<(String, Option<i64>)> {
    group.members()
        .filter_map(|m| {
            let b = BasicCredential::try_from(m.credential.clone()).ok()?;
            Some((String::from_utf8_lossy(b.identity()).into_owned(), dsip_mls::leaf_delegated_at(group, m.index)))
        })
        .collect()
}

/// Whether an Add of `identity`, or of its `device` when one is named, is still needed in `group` after a lost conflict
/// (M§6.5 "if still needed"): while no leaf authenticates as the identity, or while no leaf's credential names the
/// device. A lapsed leaf of the device counts as there: an Add beside it would repeat the device's signature key, which
/// MLS refuses; the device renews its delegation (M§6.2), or the leaf is removed, instead.
pub fn add_needed(group: &MlsGroup, ctx: &Context, identity: &str, device: Option<&str>) -> bool {
    match device {
        Some(d) => device_leaves(group, d).is_empty(),
        None => !has_member(group, ctx, identity, None),
    }
}

/// The roster of `group` by identity, sorted, as recorded for the successor checks (M§7.5): every leaf's delegation
/// subject, lapsed leaves included, since only a commit ends a membership (spec-gap 139). `None` while no leaf names
/// one.
pub fn roster(group: &MlsGroup) -> Option<Vec<String>> {
    let mut ids: Vec<String> = group.members().filter_map(|m| dsip_mls::leaf_subject(group, m.index)).collect();
    ids.sort();
    ids.dedup();
    (!ids.is_empty()).then_some(ids)
}

/// Whether `group` has a leaf that authenticates as `identity` (M§6.2), and as `device` of it when one is named.
pub fn has_member(group: &MlsGroup, ctx: &Context, identity: &str, device: Option<&str>) -> bool {
    group.members().any(|m| {
        member_identity(group, m.index, ctx).ok().is_some_and(|w| w.identity == identity && device.is_none_or(|d| w.device == d))
    })
}

/// What to do with the hub's answer to a commit.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// Accepted: merge the staged commit.
    Merge,
    /// Refused: discard the staged commit, then either sync past the winning commit and ask [`Retry::synced`]
    /// (`surface` `None`) or give up with `surface`.
    Discard {
        /// The reason to surface, when the commit is given up.
        surface: Option<String>,
    },
}

/// What to do once synced after a refusal.
#[derive(Debug, PartialEq, Eq)]
pub enum Synced {
    /// The change is no longer needed: a winning commit made it.
    Done,
    /// Give up with this reason.
    Surface(String),
    /// Propose it again; this is attempt `n`.
    Repropose(i64),
}

/// One commit's retries: `CommitRetry`'s decisions as types.
#[derive(Debug, Clone)]
pub struct Retry(CommitRetry);

impl Default for Retry {
    fn default() -> Retry {
        Retry(CommitRetry::new(&json!({})))
    }
}

impl Retry {
    /// The hub answered: `reason` `None` for `accepted`.
    pub fn answer(&mut self, reason: Option<&str>) -> Answer {
        let actions = self.0.answer(reason);
        if actions.iter().any(|a| a.get("merge").is_some()) {
            return Answer::Merge;
        }
        Answer::Discard { surface: actions.iter().find_map(|a| a["surface"].as_str().map(String::from)) }
    }

    /// Synced after a refusal: whether the change is `still_needed`, and whether the group's hub moved (M§7.4).
    pub fn synced(&mut self, still_needed: bool, hub_moved: bool) -> Synced {
        let actions = self.0.synced(still_needed, hub_moved);
        if let Some(r) = actions.iter().find_map(|a| a["surface"].as_str()) {
            return Synced::Surface(r.to_string());
        }
        match actions.iter().find_map(|a| a["repropose"]["attempt"].as_i64()) {
            Some(n) => Synced::Repropose(n),
            None => Synced::Done,
        }
    }
}
