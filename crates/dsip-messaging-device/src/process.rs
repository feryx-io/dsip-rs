//! The MLS side of one inbound item, with no I/O, so a host can run it inside the item's transaction: a welcome
//! joined and its members authenticated; a commit's sender, adds, removes and conversation change checked, then
//! merged; an application message's object checked; a proposal stored.
//!
//! Spec: M§6.2 (every leaf authenticated; a lapsed leaf's content is unauthenticated; the leaves a commit brings and
//! the leaf it comes from, the pinned `commit-leaves`, spec-gap 222), M§6.5, M§6.8 and spec-gap 62
//! (an external join checked as the hub checked it), M§7.3 and spec-gap 126 (a commit failing the roster rules is not
//! merged), M§7.3 "Leaving" and spec-gap 125 (a member's own Remove proposals), M§7.4 and spec-gap 60 (a commit may
//! change the hub and nothing else in `dsip_conversation`), M§8.1 (unknown objects are ignored), C§5, C§9, M§6.4 (an
//! item is held to its class, the pinned `item-form`) and M§6.5 rule 3 (whose an application message of the epoch
//! before is, the pinned `epoch-sender`; spec-gap 223), M§6.5 rule 2 (the one standalone proposal is a leave, the
//! pinned `standalone-proposal`; spec-gap 224).

use dsip_core::envelope::Context;
use dsip_messaging::checks::check_object;
use dsip_mls::{authenticate_members, conversation_extension, conversation_update, external_commit, member_identity, Device, MlsError};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use serde_json::{json, Value};

/// What processing one inbound item produced.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// A welcome joined; `by` is the identity whose commit added this device (the GroupInfo's signer).
    Joined {
        /// The member identities.
        members: Vec<String>,
        /// The group id (base64url).
        group: String,
        /// The `dsip_conversation` extension.
        conv: Value,
        /// The epoch joined at.
        epoch: u64,
        /// Who added this device (M§7.3).
        by: String,
    },
    /// A welcome for another device of this identity: it holds none of our KeyPackages (M§12.3 step 5).
    NotForDevice,
    /// An application object that passed its checks.
    Object {
        /// The sender's identity.
        sender: String,
        /// The sender's device.
        sender_device: String,
        /// The object.
        object: Value,
    },
    /// Not merged or not shown, with why.
    Dropped(String),
    /// M§6.2: content from a member leaf whose delegation no longer verifies (revoked, expired) — not rendered, not
    /// archived. Expected, not an error: a device can send just before its revocation is known.
    Unauthenticated(String),
    /// M§6.2 (2.0, spec-gap 269): the DID documents of these identities are needed to judge the item, and are not held.
    /// Nothing of it was refused, and nothing of it may stay: a host undoes what processing wrote and loads the group
    /// again ([`crate::inbound::Inbound::commit_processed`] rolls the store back), keeps the item, and processes it again when it has them.
    Unresolved(Vec<String>),
    /// C§5: `content` from a recorder leaf, treated as from an unauthenticated leaf: not rendered, not archived. Its
    /// other objects are processed as any member's (dsip-rs 3j-3c: dsip-msg dropped them too).
    RecorderContent {
        /// The recorder device.
        device: String,
        /// The content's `id`.
        id: Value,
    },
    /// M§7.3: a commit merged, attributed to the committing identity; `hub` is set when it changed the group's hub
    /// reference (M§7.4); `left` names the identities it removed by their own Remove proposals (M§7.3 "Leaving").
    Epoch {
        /// The new epoch.
        epoch: u64,
        /// The committing identity.
        by: String,
        /// `identity#device` of each leaf added.
        added: Vec<String>,
        /// `identity#device` of each leaf removed (`unverified#device` when it no longer authenticates).
        removed: Vec<String>,
        /// The identities that left by their own proposals.
        left: Vec<String>,
        /// The new hub reference.
        hub: Option<Value>,
    },
    /// This device was removed; `remaining` are the member identities left in the group.
    Removed {
        /// Who removed it.
        by: String,
        /// The identities left.
        remaining: Vec<String>,
    },
    /// A proposal stored for the next commit (M§7.3 "Leaving"): the proposer's
    /// pending proposals in this epoch, Remove ones as `{identity, device}` and the count of others, with the roster.
    Proposal {
        /// `{identity, device}` of the proposer.
        proposer: Value,
        /// The leaves its Remove proposals name.
        removes: Vec<Value>,
        /// Its other proposals.
        others: usize,
        /// `{identity, device}` of every member.
        roster: Vec<Value>,
    },
    /// Nothing to act on.
    Nothing,
}

fn mls_err<E: std::fmt::Debug>(what: &'static str) -> impl FnOnce(E) -> MlsError {
    move |e| MlsError(format!("{what}: {e:?}"))
}

/// The device name in a leaf's credential, for a leaf that no longer authenticates.
fn leaf_device(group: &MlsGroup, idx: LeafNodeIndex) -> String {
    group
        .public_group()
        .leaf(idx)
        .and_then(|l| BasicCredential::try_from(l.credential().clone()).ok())
        .map(|b| String::from_utf8_lossy(b.identity()).into_owned())
        .unwrap_or_default()
}

/// Process one MLS item: `group` is the target group with its conversation id and kind (a welcome needs none),
/// `class` the item's class (`welcome`, else a handshake or application message), `me` this device's identity.
pub fn process<P: OpenMlsProvider>(mls: &Device<P>, group: Option<(&mut MlsGroup, &str, &str)>, class: &str, bytes: &[u8], ctx: &Context,
                                   me: &str) -> Result<Outcome, MlsError> {
    process_with_tree(mls, group, class, bytes, None, ctx, me)
}

/// The leaves of a group as they are before a commit is merged, to be kept while the application messages of that
/// epoch are taken: `{epoch, leaves}`, `leaves` as [`dsip_mls::tree_leaves`] gives them. A host takes it before it
/// processes a handshake item or merges its own commit, keeps it when the epoch advanced, and hands the one it holds
/// to [`process_in_epoch`].
///
/// Spec: M§6.5 rule 3 (2.0, spec-gap 223).
/// Impl: the leaves are kept until the next commit replaces them; MLS keeps the secrets of one past epoch
/// ([`dsip_mls::PAST_EPOCHS`]), so no older message is opened.
pub fn epoch_leaves(group: &MlsGroup) -> Value {
    json!({"epoch": group.epoch().as_u64(), "leaves": dsip_mls::tree_leaves(group)})
}

/// [`process()`], for a welcome made without the `ratchet_tree` extension: `tree` is the blob its item's
/// `ratchet_tree_blob` names, already checked against that reference's `sha256` and `size`.
///
/// Spec: M§6.4 (2.0, spec-gap 209).
///
/// It holds no leaves of the epoch before, so an application message of that epoch is dropped ([`process_in_epoch`]).
pub fn process_with_tree<P: OpenMlsProvider>(mls: &Device<P>, group: Option<(&mut MlsGroup, &str, &str)>, class: &str, bytes: &[u8],
                                             tree: Option<&[u8]>, ctx: &Context, me: &str) -> Result<Outcome, MlsError> {
    process_in_epoch(mls, group, class, bytes, tree, Held::default(), ctx, me)
}

/// What a host holds beside the group an item is for, that the item is judged against.
#[derive(Debug, Clone, Copy, Default)]
pub struct Held<'a> {
    /// The leaves of the group's epoch before, as [`epoch_leaves`] gave them before the last commit was merged
    /// (M§6.5 rule 3, spec-gap 223).
    pub previous: Option<&'a Value>,
    /// The group id (base64url) of the personal group this device holds (M§7.1, spec-gap 225).
    pub personal: Option<&'a str>,
    /// The retired keys this device kept for the identities of its groups (M§6.2, spec-gap 228): `None` is none.
    pub kept: Option<&'a dsip_mls::KeptKeys>,
}

/// [`process_with_tree()`], with what the host holds: the leaves of the epoch before, and its personal group.
///
/// Spec: M§7.1 (2.0, spec-gap 225), the pinned `personal-group` and `personal-foreign-sender` — a Welcome of a group
/// of `kind: personal` that has a leaf of another identity than `me`, or that is neither the held personal group nor
/// its successor, is refused: the group is not kept. A commit that would add a leaf of another identity to a personal
/// group is not merged, and an object in one from another identity's leaf is dropped.
///
/// Spec: M§6.4 (2.0, spec-gap 223) — a `handshake` item that is not a PublicMessage holding a proposal or a commit,
/// and an `application` item that is not a PrivateMessage holding application content, is dropped without being
/// processed. M§6.5 rule 3 — the sender of an application message is the leaf at its sender index in the tree of the
/// message's own epoch; one of the epoch before is dropped when `held.previous` is not of that epoch, and when its
/// sender's device has no leaf now.
#[allow(clippy::too_many_arguments)] // one item, with everything it is judged against
pub fn process_in_epoch<P: OpenMlsProvider>(mls: &Device<P>, group: Option<(&mut MlsGroup, &str, &str)>, class: &str, bytes: &[u8],
                                            tree: Option<&[u8]>, held: Held, ctx: &Context, me: &str) -> Result<Outcome, MlsError> {
    if class == "welcome" {
        let (mut joined, adder) = match mls.join_from_with_tree(bytes, tree) {
            Ok(g) => g,
            Err(e) if e.0.contains("NoMatchingKeyPackage") => return Ok(Outcome::NotForDevice),
            Err(e) => return Err(e),
        };
        let ext = conversation_extension(&joined).ok_or_else(|| MlsError("no dsip_conversation".into()))?;
        let Some(conv) = dsip_mls::conversation_value(&ext) else {
            // M§6.3, §10.3: what is no wire-format JSON object names no conversation, and leaves no group behind
            joined.delete(mls.provider().storage()).map_err(mls_err("delete the refused group"))?;
            return Ok(Outcome::Dropped("welcome refused: its dsip_conversation is no wire-format JSON object".into()));
        };
        // M§7.1 (2.0, spec-gap 225): a group of kind personal is this identity's by its leaves, and a device that holds
        // its personal group takes no other but that group's successor. A refused Welcome leaves no group behind (MLS
        // joins no group it already holds, so the state deleted is the Welcome's own)
        let v = dsip_messaging::checks::check_personal_group(&personal_group(&joined, &conv, "welcome", me, held.personal, &[]));
        if v["verdict"] != "accept" {
            joined.delete(mls.provider().storage()).map_err(mls_err("delete the refused group"))?;
            return Ok(Outcome::Dropped(format!("welcome refused: {}", v["code"])));
        }
        // M§6.2 (2.0, spec-gap 265): a leaf whose delegation ran out is in the group, unauthenticated; one its subject did
        // not sign refuses the Welcome. M§7.2 (2.0, spec-gap 263): a direct conversation is of two identities
        let no_keys = dsip_mls::KeptKeys::new();
        let leaves = dsip_mls::welcome_leaves(&joined, ctx, held.kept.unwrap_or(&no_keys));
        let v = dsip_messaging::checks::check_welcome_leaves(&json!({"leaves": leaves}));
        let waits = v["code"] == "welcome-leaf-unresolved"; // once nothing else refuses it (2.0, spec-gap 269)
        if v["verdict"] != "accept" && !waits {
            joined.delete(mls.provider().storage()).map_err(mls_err("delete the refused group"))?;
            let why = authenticate_members(&joined, ctx).err().map(|e| format!(" ({e})")).unwrap_or_default();
            return Ok(Outcome::Dropped(format!("welcome refused: {}{why}", v["code"])));
        }
        let v = dsip_messaging::checks::check_direct_group(&json!({"kind": conv["kind"], "via": "welcome", "leaves": leaves}));
        if v["verdict"] != "accept" {
            joined.delete(mls.provider().storage()).map_err(mls_err("delete the refused group"))?;
            return Ok(Outcome::Dropped(format!("welcome refused: {}", v["code"])));
        }
        if waits {
            joined.delete(mls.provider().storage()).map_err(mls_err("delete the group that waits"))?;
            return Ok(Outcome::Unresolved(dsip_mls::unresolved(&leaves)));
        }
        let members: Vec<String> = leaves.iter().filter_map(|l| l["identity"].as_str().map(String::from)).collect();
        let by = member_identity(&joined, adder, ctx).map(|w| w.identity).unwrap_or_default();
        return Ok(Outcome::Joined { members, group: dsip_core::b64::encode(joined.group_id().as_slice()), conv, epoch: joined.epoch().as_u64(), by });
    }
    let Some((group, conversation, kind)) = group else { return Ok(Outcome::Nothing) };
    // M§6.4 (2.0, spec-gap 223): an item is held to its class before anything of it is processed
    let form = dsip_mls::item_form(bytes);
    let v = dsip_messaging::checks::check_item_form(&json!({"at": "member", "class": class, "wire": form.map(|f| f.0), "content": form.map(|f| f.1)}));
    if v["verdict"] != "accept" {
        return Ok(Outcome::Dropped(format!("{class} item refused: {}", v["code"])));
    }
    let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(mls_err("mls bytes"))?;
    let pm = msg.try_into_protocol_message().map_err(mls_err("protocol message"))?;
    let (message_epoch, epoch) = (pm.epoch().as_u64(), group.epoch().as_u64());
    let processed = group.process_message(mls.provider(), pm).map_err(mls_err("undecryptable"))?;
    // the sender's leaf in the tree this device has now
    let mut from = match processed.sender() {
        Sender::Member(idx) => Some(*idx),
        _ => None,
    };
    if message_epoch != epoch {
        // M§6.5 rule 3 (2.0, spec-gap 223): the sender index of a message of the epoch before is read in that epoch's
        // tree, never in this one's; the message counts only while that device still has a leaf
        let now_leaves = dsip_mls::tree_leaves(group);
        let before = held.previous.filter(|p| p["epoch"].as_u64() == Some(message_epoch)).map(|p| p["leaves"].clone());
        let v = dsip_messaging::checks::epoch_sender(&json!({"epoch": epoch, "message_epoch": message_epoch, "sender_index": from.map(|i| i.u32()),
            "leaves": now_leaves, "previous_leaves": before}));
        if v["verdict"] != "accept" {
            return Ok(Outcome::Dropped(format!("message of epoch {message_epoch} at epoch {epoch}: {}", v["code"])));
        }
        from = now_leaves.iter().position(|l| l.is_object() && l["device"] == v["device"] && l["identity"] == v["identity"]).map(|i| LeafNodeIndex::new(i as u32));
    }
    let who = from.and_then(|idx| member_identity(group, idx, ctx).ok());
    // M§6.2 (2.0, spec-gap 269): or whose identity's document is not held, which says nothing of it yet
    let none_kept = dsip_mls::KeptKeys::new();
    let sender_waits: Option<Vec<String>> = from.filter(|_| who.is_none())
        .filter(|idx| dsip_mls::leaf_standing_at(group, *idx, ctx, held.kept.unwrap_or(&none_kept)) == "unresolved")
        .map(|idx| dsip_mls::leaf_subject(group, idx).into_iter().collect());
    // M§6.2: a member leaf whose credential no longer authenticates (delegation revoked or expired)
    let lapsed_leaf = from.filter(|_| who.is_none()).map(|idx| leaf_device(group, idx));
    let committer = match processed.sender() {
        Sender::Member(idx) => Some(*idx),
        _ => None,
    };
    let external = matches!(processed.sender(), Sender::NewMemberCommit);
    let from_recorder = who.as_ref().is_some_and(|w| w.is_recorder());
    let (mut sender, sender_device, sender_capabilities) = who.map(|w| (w.identity, w.device, w.capabilities)).unwrap_or_default();
    match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(app) => {
            // M§8.1: the plaintext is one UTF-8 JSON object obeying §10.3, read by the one parse of a payload, which
            // judges a number as written (2.0, spec-gap 247)
            let obj = match dsip_core::wire::parse_payload(&app.into_bytes(), false) {
                Ok(o) => o,
                Err(v) if v.code == Some(dsip_core::RejectCode::PayloadFloat) => return Ok(Outcome::Dropped("payload-float".into())),
                Err(v) => return Err(MlsError(format!("content json: {:?}", v.code))),
            };
            if let Some(identities) = sender_waits {
                return Ok(Outcome::Unresolved(identities));
            }
            if let Some(device) = lapsed_leaf {
                return Ok(Outcome::Unauthenticated(format!("{} from {device}: its delegation no longer verifies", obj["id"])));
            }
            // E§2 (spec-gap 165): a device-event needs the sender leaf's delegation to carry dsip.events
            // M§7.1 (2.0, spec-gap 225): `self`, so that nothing in a personal group is taken from another identity
            let octx = json!({"conversation": conversation, "conversation_kind": kind, "leaf_identity": sender, "leaf_device": sender_device,
                              "leaf_capabilities": sender_capabilities, "self": me});
            let verdict = check_object(&obj, &octx);
            if verdict["verdict"] != "accept" {
                return Ok(Outcome::Dropped(format!("{} {}", verdict["code"], obj["id"])));
            }
            if from_recorder && obj["object"] == "content" {
                // C§5: content from a recorder leaf is treated as from an unauthenticated leaf: not rendered, not archived
                return Ok(Outcome::RecorderContent { device: sender_device, id: obj["id"].clone() });
            }
            if verdict["effective"]["store"] == "call-record" {
                return Ok(Outcome::Object { sender, sender_device, object: obj }); // C§9: kept, never rendered
            }
            if obj["object"] == "profile-card" {
                // M§8.6: never rendered; whether its card is taken depends on the grant held from the sender, which
                // the messenger knows
                return Ok(Outcome::Object { sender, sender_device, object: obj });
            }
            if verdict["effective"]["render"] == "ignore" {
                return Ok(Outcome::Nothing); // M§8.1: unknown objects and receipt kinds are ignored
            }
            Ok(Outcome::Object { sender, sender_device, object: obj })
        }
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            let mut joined_externally = vec![];
            if let Some(joiner) = dsip_mls::external_joiner(&staged, ctx).filter(|l| external && l["delegation"] == "unresolved") {
                // M§6.2 (2.0, spec-gap 269): that the joiner names an identity of the group needs no document
                let named = dsip_mls::tree_leaves(group).iter().any(|l| l["identity"] == joiner["identity"]);
                if !named && !(kind == "personal" && joiner["identity"] == json!(me)) {
                    return Ok(Outcome::Dropped("external join refused: \"external-join-not-member\"".into()));
                }
                return Ok(Outcome::Unresolved(dsip_mls::unresolved([&joiner])));
            }
            if external {
                // M§6.8 (spec-gap 62): every member checks an external join as the hub did, before applying it
                let described = match external_commit(group, &staged, ctx) {
                    Ok(d) => d,
                    Err(e) => return Ok(Outcome::Dropped(format!("external commit: {e}"))),
                };
                let mut roster: Vec<String> = group.members().filter_map(|m| member_identity(group, m.index, ctx).ok()).map(|w| w.identity).collect();
                roster.sort();
                roster.dedup();
                let mut inp = described.clone();
                inp["kind"] = json!(kind);
                inp["owner"] = json!(if kind == "personal" { me } else { "" });
                inp["roster"] = json!(roster);
                let v = dsip_messaging::checks::check_external_join(&inp);
                if v["verdict"] != "accept" {
                    return Ok(Outcome::Dropped(format!("external join refused: {}", v["code"])));
                }
                sender = described["joiner"]["identity"].as_str().unwrap_or("").to_string();
                joined_externally.push(format!("{}#{}", sender, described["joiner"]["device"].as_str().unwrap_or("")));
            }
            let (mut brought, mut waits) = (vec![], vec![]);
            if let Some(idx) = committer {
                // M§6.2 (2.0, spec-gap 222): a member does not merge a commit that brings a leaf whose delegation its
                // subject did not sign for that device and key, that replaces a leaf with another's, or that comes
                // from such a leaf. A delegation that has run out is no reason: members share no clock, and the hub
                // ordered the commit. Such a leaf is in the group, unauthenticated
                // (2.0, spec-gap 228) a delegation under a key its subject retired is judged against the keys this device
                // kept: lapsed under one of them, and not its subject's under a key the device never held
                let no_keys = dsip_mls::KeptKeys::new();
                let described = dsip_mls::commit_leaves(group.public_group(), &staged, idx, ctx, held.kept.unwrap_or(&no_keys), "member");
                let v = dsip_messaging::checks::check_commit_leaves(&described);
                if v["code"] == "commit-leaf-unresolved" {
                    waits = dsip_mls::unresolved_in_commit(&described); // once nothing below refuses it (2.0, spec-gap 269)
                } else if v["verdict"] != "accept" {
                    return Ok(Outcome::Dropped(format!("commit refused: {}", v["code"])));
                }
                if sender.is_empty() {
                    // a commit from a lapsed leaf is its identity's, at whatever time a member processes it
                    sender = described["sender"]["identity"].as_str().unwrap_or("").to_string();
                }
                brought = described["adds"].as_array().cloned().unwrap_or_default();
            }
            if kind == "personal" {
                // M§7.1 (2.0, spec-gap 225): a commit that would add a leaf of another identity to the personal group
                // is not merged; an external joiner is such a leaf too
                let mut adds = brought.clone();
                adds.extend(joined_externally.iter().map(|j| json!({"identity": j.split('#').next().unwrap_or("")})));
                let conv = json!({"kind": kind});
                let v = dsip_messaging::checks::check_personal_group(&personal_group(group, &conv, "commit", me, held.personal, &adds));
                if v["verdict"] != "accept" {
                    return Ok(Outcome::Dropped(format!("commit refused: {}", v["code"])));
                }
            }
            let change = dsip_mls::roster_change(group, &staged, ctx, held.kept.unwrap_or(&dsip_mls::KeptKeys::new()), &sender);
            if kind == "direct" {
                // M§7.2 (2.0, spec-gap 263): nor is one that leaves a direct conversation with a third identity
                let leaves: Vec<Value> = dsip_mls::tree_leaves(group).into_iter().filter(|l| l.is_object()).collect();
                let v = dsip_messaging::checks::check_direct_group(&json!({"kind": kind, "via": "commit", "leaves": leaves, "adds": brought, "removes": change["removes"]}));
                if v["verdict"] != "accept" {
                    return Ok(Outcome::Dropped(format!("commit refused: {}", v["code"])));
                }
            }
            let rc = dsip_messaging::checks::check_roster_change(&change);
            if rc["verdict"] != "accept" {
                // M§7.3 (spec-gap 126): every member enforces the roster rules itself; a commit failing them is not merged
                return Ok(Outcome::Dropped(format!("commit refused: {}", rc["code"])));
            }
            let added: Vec<String> = joined_externally
                .into_iter()
                // every leaf added, a lapsed one too: it is in the group (M§6.2)
                .chain(brought.iter().map(|a| format!("{}#{}", a["identity"].as_str().unwrap_or(""), a["device"].as_str().unwrap_or(""))))
                .collect();
            let removed_leaves: Vec<LeafNodeIndex> = staged.remove_proposals().map(|r| r.remove_proposal().removed()).collect();
            let left = left_identities(group, &staged, ctx);
            // A removed leaf may no longer authenticate (a revoked delegation, spec-gap 57): render it by its credential.
            let removed: Vec<String> = removed_leaves
                .iter()
                .map(|i| match member_identity(group, *i, ctx) {
                    Ok(w) => format!("{}#{}", w.identity, w.device),
                    Err(_) => format!("unverified#{}", leaf_device(group, *i)),
                })
                .collect();
            let remaining: Vec<String> = group
                .members()
                .filter(|m| !removed_leaves.contains(&m.index))
                .filter_map(|m| member_identity(group, m.index, ctx).ok())
                .map(|w| w.identity)
                .collect();
            let before = conversation_extension(group);
            let mut hub = None;
            if let Some(update) = conversation_update(before.as_deref(), &staged) {
                // M§6.3, M§7.4 (spec-gap 60): a commit may change the hub and nothing else in dsip_conversation
                if update["verdict"] != "accept" {
                    return Ok(Outcome::Dropped(format!("commit {} dsip_conversation", update["code"])));
                }
                hub = Some(update["effective"]["hub"].clone());
            }
            if !waits.is_empty() {
                return Ok(Outcome::Unresolved(waits));
            }
            group.merge_staged_commit(mls.provider(), *staged).map_err(mls_err("merge commit"))?;
            if !group.is_active() {
                return Ok(Outcome::Removed { by: sender, remaining });
            }
            Ok(Outcome::Epoch { epoch: group.epoch().as_u64(), by: sender, added, removed, left, hub })
        }
        ProcessedMessageContent::ProposalMessage(qp) => {
            // M§6.5 rule 2 (2.0, spec-gap 224): the one standalone proposal is a leave, a Remove of a leaf of the
            // proposer's own identity; any other is dropped and nothing of it is kept
            let v = dsip_messaging::checks::check_standalone_proposal(&dsip_mls::describe_proposal(group.public_group(), &qp));
            if v["verdict"] != "accept" {
                return Ok(Outcome::Dropped(format!("proposal refused: {}", v["code"])));
            }
            if let Some(identities) = sender_waits {
                return Ok(Outcome::Unresolved(identities));
            }
            // M§7.3 "Leaving" (spec-gap 125): stored for the commit that covers it; the decision is the caller's
            group.store_pending_proposal(mls.provider().storage(), *qp).map_err(mls_err("store proposal"))?;
            let leaf = |idx: LeafNodeIndex| member_identity(group, idx, ctx).ok().map(|w| json!({"identity": w.identity, "device": w.device}));
            let (mut removes, mut others) = (vec![], 0);
            for q in group.pending_proposals() {
                let by = match q.sender() {
                    Sender::Member(i) => member_identity(group, *i, ctx).ok().map(|w| w.identity),
                    _ => None,
                };
                if sender.is_empty() || by.as_deref() != Some(sender.as_str()) {
                    continue;
                }
                match q.proposal() {
                    Proposal::Remove(r) => removes.push(leaf(r.removed()).unwrap_or(json!({"identity": "", "device": ""}))),
                    _ => others += 1,
                }
            }
            let roster: Vec<Value> = group.members().filter_map(|m| leaf(m.index)).collect();
            Ok(Outcome::Proposal { proposer: json!({"identity": sender, "device": sender_device}), removes, others, roster })
        }
        _ => Ok(Outcome::Nothing),
    }
}

/// A group as the pinned `personal-group` takes it: its `kind` and `successor_of` from `conv`, its leaves by their
/// delegations' subjects, `me` as the device's identity and `held` as the personal group it holds.
///
/// Spec: M§7.1 (2.0, spec-gap 225).
fn personal_group(group: &MlsGroup, conv: &Value, via: &str, me: &str, held: Option<&str>, adds: &[Value]) -> Value {
    let leaves: Vec<Value> = dsip_mls::tree_leaves(group).into_iter().filter(|l| l.is_object()).collect();
    json!({"identity": me, "kind": conv["kind"], "via": via, "group": dsip_core::b64::encode(group.group_id().as_slice()), "leaves": leaves,
           "adds": adds, "held": held, "successor_of": conv["successor_of"]})
}

/// The identities a staged commit removes by their own Remove proposals: a leave (M§7.3 "Leaving"), told apart from a
/// removal by another member when the roster change is rendered.
pub fn left_identities(group: &MlsGroup, staged: &StagedCommit, ctx: &Context) -> Vec<String> {
    let mut out: Vec<String> = staged
        .remove_proposals()
        .filter_map(|q| {
            let removed = member_identity(group, q.remove_proposal().removed(), ctx).ok()?.identity;
            let Sender::Member(by) = q.sender() else { return None };
            (member_identity(group, *by, ctx).ok()?.identity == removed).then_some(removed)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}
