//! `dsip-mls` — the DSIP Messaging Profile 1.0 (v0.8 draft, cited `M§n`) on real MLS (RFC 9420)
//! via OpenMLS.
//!
//! Spec: sections owned by this crate — M§6.1 (the one ciphersuite,
//! `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`: X-Wing, ChaCha20-Poly1305, SHA-384, ML-DSA-44), M§6.2
//! (the leaf credential is a basic credential naming the device DID, the leaf signature key is the device's
//! ML-DSA-44 MLS key, which its delegation names in `mls_key` — [`DeviceSigner`] — and `dsip_delegation` carries
//! that delegation; leaves are authenticated by [`authenticate_leaf_node`]), M§6.3 (`dsip_conversation` in the GroupContext, required by
//! `RequiredCapabilities`), M§6.4 (handshake messages as PublicMessage, application messages as
//! PrivateMessage), M§6.5 (the hub validates commits against the public group state without group
//! secrets — [`HubView`]; the ratchet tree outside a Welcome or a GroupInfo that would pass `MAX_MLS_BYTES` with it
//! inline: [`ratchet_tree`], [`Device::join_from_with_tree`], [`Device::external_join_with_tree`],
//! [`HubView::from_group_info_with_tree`]), M§11.1 (the activity key is `MLS-Exporter("dsip activity", group_id, 32)`
//! — [`activity_key`]).
//!
//! Impl: the protocol rules themselves (extension encoding, the authentication service, the hub and
//! mailbox state machines, AES-GCM formats) live in `dsip-messaging` and are pinned by
//! `impl/vectors/messaging/`; this crate binds them to OpenMLS objects and is exercised end to end by
//! `tests/e2e.rs`. OpenMLS 0.9 needs Rust 1.91, so this crate carries its own `rust-version`. The
//! `sqlite` feature adds a persistent provider ([`sqlite::SqliteProvider`]).

#![deny(missing_docs)]
#![forbid(unsafe_code)]

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use dsip_core::envelope::Context;
use dsip_core::keys::KeyPair;
use dsip_messaging::mls_wire::{authenticate_leaf, LeafIdentity, EXT_DSIP_CONVERSATION, EXT_DSIP_DELEGATION};

#[cfg(feature = "sqlite")]
pub mod sqlite;

/// The one ciphersuite of 2.0: X-Wing (ML-KEM-768 with X25519), ChaCha20-Poly1305, SHA-384, ML-DSA-44.
///
/// Spec: M§6.1 (2.0, spec-gap 203).
/// Impl: OpenMLS 0.9 offers this suite behind its feature `draft-ietf-mls-pq-ciphersuites` under the value `0x0052`.
/// The workspace patches `openmls_traits` so that it has the profile's `0x0020` (`vendor/README.md`): that is the
/// value in every MLS message this crate makes ([`dsip_messaging::MLS_CIPHERSUITE`]).
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

/// The MLS wire-format policy of every group: handshake messages are sent as PublicMessage, and one that arrives as a
/// PrivateMessage is not processed.
///
/// Spec: M§6.4 (2.0, spec-gap 223) — plaintext handshake messages only.
pub const WIRE_FORMAT_POLICY: WireFormatPolicy = PURE_PLAINTEXT_WIRE_FORMAT_POLICY;

/// Exporter label for the per-epoch activity key.
///
/// Spec: M§11.1.
pub const ACTIVITY_EXPORTER_LABEL: &str = "dsip activity";

/// An error from the MLS layer, carried as text.
///
/// Spec: none (infrastructure).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsError(pub String);

impl std::fmt::Display for MlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MlsError {}

fn err<E: std::fmt::Debug>(what: &str) -> impl FnOnce(E) -> MlsError + '_ {
    move |e| MlsError(format!("{what}: {e:?}"))
}

/// Past epochs whose application secrets a member keeps.
///
/// Spec: M§6.5 rule 3 — a hub accepts application messages for the current or the previous epoch, so a member that
/// has already processed a commit must still decrypt one sent just before it.
pub const PAST_EPOCHS: usize = 1;

/// A DSIP device's MLS leaf signer: its ML-DSA-44 key ([`KeyPair::mls_public`]), not its DSIP signing key.
///
/// Spec: M§6.2 — the leaf `signature_key` MUST be the ML-DSA-44 key the device's delegation names in `mls_key`
/// (core §7.4), a key the device makes for messaging and uses for nothing else.
pub struct DeviceSigner<'a>(pub &'a KeyPair);

impl Signer for DeviceSigner<'_> {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        Ok(self.0.mls_sign(payload))
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::MLDSA44
    }
}

/// Leaf capabilities advertising the DSIP extensions and the basic credential.
///
/// Spec: M§6.1, M§6.2, M§6.3.
pub fn capabilities() -> Capabilities {
    capabilities_with(&[])
}

/// [`capabilities`], with the extension types `more`.
fn capabilities_with(more: &[ExtensionType]) -> Capabilities {
    let extensions = [&[ExtensionType::Unknown(EXT_DSIP_DELEGATION), ExtensionType::Unknown(EXT_DSIP_CONVERSATION)], more].concat();
    Capabilities::new(None, Some(&[CIPHERSUITE]), Some(&extensions), None, Some(&[CredentialType::Basic]))
}

/// One messaging device: its DSIP key, its compact `dsip.messaging` delegation, and its MLS provider.
///
/// Spec: M§6.2, M§6.7.
///
/// Impl: the provider is in memory by default; with the `sqlite` feature a device can keep its MLS
/// state on disk ([`sqlite::SqliteProvider`]) and so survive a restart.
pub struct Device<P: OpenMlsProvider = OpenMlsRustCrypto> {
    key: KeyPair,
    delegation: String,
    provider: P,
}

impl Device {
    /// A device from its key and the compact delegation envelope that authorizes it, with in-memory MLS state.
    pub fn new(key: KeyPair, delegation_compact: String) -> Device {
        Device::with_provider(key, delegation_compact, OpenMlsRustCrypto::default())
    }
}

impl<P: OpenMlsProvider> Device<P> {
    /// A device whose MLS state lives in `provider`.
    pub fn with_provider(key: KeyPair, delegation_compact: String, provider: P) -> Device<P> {
        Device { key, delegation: delegation_compact, provider }
    }

    /// Hold `delegation_compact` in place of the delegation held: every leaf this device makes from now on (a
    /// KeyPackage, an Update, a commit's own leaf) carries it. The leaves it has in groups keep the one they were made
    /// with until an Update replaces them ([`Device::leaf_parameters`]).
    ///
    /// Spec: M§6.2 "Renewal"; §7.4 "Lifetime" (2.0, spec-gap 231).
    pub fn set_delegation(&mut self, delegation_compact: String) {
        self.delegation = delegation_compact;
    }

    /// The compact delegation this device puts in the leaves it makes.
    pub fn delegation(&self) -> &str {
        &self.delegation
    }

    /// The device DID (the credential identity).
    pub fn did(&self) -> String {
        self.key.did()
    }

    /// The MLS provider (crypto and storage) of this device.
    pub fn provider(&self) -> &P {
        &self.provider
    }

    /// The MLS signer: the device's ML-DSA-44 leaf key.
    pub fn signer(&self) -> DeviceSigner<'_> {
        DeviceSigner(&self.key)
    }

    fn credential_with_key(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.did().into_bytes()).into(),
            signature_key: self.key.mls_public().into(),
        }
    }

    fn leaf_extensions(&self) -> Result<Extensions<LeafNode>, MlsError> {
        Extensions::single(Extension::Unknown(EXT_DSIP_DELEGATION, UnknownExtension(self.delegation.clone().into_bytes())))
            .map_err(err("leaf extensions"))
    }

    /// The parameters of a new leaf of this device in a group it is in: its capabilities and the delegation it holds
    /// now, so an Update commit carries a renewed delegation.
    ///
    /// Spec: M§6.2 "Renewal" — a device commits an Update carrying a renewed delegation.
    pub fn leaf_parameters(&self) -> Result<LeafNodeParameters, MlsError> {
        Ok(LeafNodeParameters::builder().with_capabilities(capabilities()).with_extensions(self.leaf_extensions()?).build())
    }

    /// A fresh KeyPackage for upload to the mailbox (M§5.5), TLS-serialized: this device joins one group with it. It lasts
    /// as long as the MLS library has one last, and no longer than the delegation in it.
    ///
    /// Spec: M§6.7 — the lifetime extension is set no later than the delegation's `expires_at`.
    pub fn key_package(&self) -> Result<Vec<u8>, MlsError> {
        self.new_key_package(false)
    }

    /// A fresh KeyPackage to upload as `last_resort`: this device joins with it every group it is added to by it.
    ///
    /// Spec: M§5.5 — the mailbox serves a device's `last_resort` to everyone once its one-time KeyPackages are gone, and
    /// does not remove it. M§6.7 (2.0, spec-gap 277) — the device keeps its private keys when it joins by it, and the
    /// KeyPackage carries the MLS `last_resort` extension (0x000A), by which the MLS library keeps them. Impl: those of
    /// one that was replaced are not deleted yet, which M§6.7 asks for (SHOULD) after `mls_retention_s`.
    pub fn last_resort_key_package(&self) -> Result<Vec<u8>, MlsError> {
        self.new_key_package(true)
    }

    fn new_key_package(&self, last_resort: bool) -> Result<Vec<u8>, MlsError> {
        let most = Lifetime::default();
        let ends = self.delegation.split('.').nth(1).and_then(payload_end).map_or(most.not_after(), |t| most.not_after().min(t.max(0) as u64));
        let builder = KeyPackage::builder()
            .key_package_lifetime(Lifetime::init(most.not_before(), ends))
            // RFC 9420 §10.1: a KeyPackage's extensions are among its leaf's capabilities
            .leaf_node_capabilities(capabilities_with(if last_resort { &[ExtensionType::LastResort] } else { &[] }))
            .leaf_node_extensions(self.leaf_extensions()?);
        let bundle = if last_resort { builder.mark_as_last_resort() } else { builder }
            .build(CIPHERSUITE, &self.provider, &self.signer(), self.credential_with_key())
            .map_err(err("key package"))?;
        bundle.key_package().tls_serialize_detached().map_err(err("serialize key package"))
    }

    /// Create a group whose GroupContext carries `dsip_conversation` and requires the DSIP extensions.
    ///
    /// Spec: M§6.3, M§6.4 (handshake as PublicMessage), M§7.2.
    pub fn create_group(&self, group_id: &[u8], conversation_json: &[u8]) -> Result<MlsGroup, MlsError> {
        let required = RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(EXT_DSIP_DELEGATION), ExtensionType::Unknown(EXT_DSIP_CONVERSATION)],
            &[],
            &[CredentialType::Basic],
        );
        let gc = Extensions::from_vec(vec![
            Extension::RequiredCapabilities(required),
            Extension::Unknown(EXT_DSIP_CONVERSATION, UnknownExtension(conversation_json.to_vec())),
        ])
        .map_err(err("group context extensions"))?;
        MlsGroup::builder()
            .with_group_id(GroupId::from_slice(group_id))
            .ciphersuite(CIPHERSUITE)
            .with_wire_format_policy(WIRE_FORMAT_POLICY)
            .max_past_epochs(PAST_EPOCHS)
            .use_ratchet_tree_extension(true)
            .with_capabilities(capabilities())
            .with_leaf_node_extensions(self.leaf_extensions()?)
            .map_err(err("leaf node extensions"))?
            .with_group_context_extensions(gc)
            .build(&self.provider, &self.signer(), self.credential_with_key())
            .map_err(err("create group"))
    }

    /// A GroupContextExtensions commit moving `group` to `hub` (`{did, uri}`), everything else in `dsip_conversation`
    /// unchanged. Staged as the pending commit: merge it only on the hub's `accepted`.
    ///
    /// Spec: M§7.4, M§6.4 (a PublicMessage the old hub validates).
    pub fn move_hub_commit(&self, group: &mut MlsGroup, hub: &Value) -> Result<MlsMessageOut, MlsError> {
        let mut conv: Value = serde_json::from_slice(&conversation_extension(group).ok_or_else(|| MlsError("no dsip_conversation".into()))?)
            .map_err(err("dsip_conversation"))?;
        conv["hub"] = hub.clone();
        let mut ext = group.extensions().clone();
        ext.add_or_replace(Extension::Unknown(EXT_DSIP_CONVERSATION, UnknownExtension(serde_json::to_vec(&conv).map_err(err("json"))?)))
            .map_err(err("group context extensions"))?;
        let (commit, _, _) = group.update_group_context_extensions(&self.provider, ext, &self.signer()).map_err(err("move hub commit"))?;
        Ok(commit)
    }

    /// Join a group by external commit from a TLS-serialized GroupInfo carrying the ratchet tree. A leaf of this same
    /// device key already in the group is removed by the commit (MLS resync). The group is stored with the commit
    /// applied: if the hub refuses the commit, [`MlsGroup::delete`] it.
    ///
    /// Spec: M§6.8, M§6.4 (the external commit is a PublicMessage the hub validates).
    pub fn external_join(&self, group_info: &[u8]) -> Result<(MlsGroup, MlsMessageOut), MlsError> {
        self.external_join_with_tree(group_info, None)
    }

    /// As [`Device::external_join`], for a GroupInfo whose ratchet tree came apart from it: `tree` is the blob its
    /// `ratchet_tree_blob` names ([`ratchet_tree`]'s bytes), already checked against that reference's `sha256` and
    /// `size`. MLS checks it against the tree hash the GroupInfo signs.
    ///
    /// Spec: M§6.4 (2.0, spec-gap 209), M§6.8.
    pub fn external_join_with_tree(&self, group_info: &[u8], tree: Option<&[u8]>) -> Result<(MlsGroup, MlsMessageOut), MlsError> {
        self.external_join_in(&self.provider, group_info, tree)
    }

    /// As [`Device::external_join_with_tree`], with the joined group stored in `provider` and not in this device's own:
    /// a device that holds state for the group keeps it, untouched, until the join is complete, and then takes the
    /// joined state over with [`adopt_group`].
    ///
    /// Spec: M§6.8 (2.0, spec-gap 220) — a device that holds state for the group keeps it until the join is complete.
    /// Impl: OpenMLS keeps one state per group id in a store, so the joined state is made in another.
    pub fn external_join_in<Q: OpenMlsProvider>(&self, provider: &Q, group_info: &[u8], tree: Option<&[u8]>) -> Result<(MlsGroup, MlsMessageOut), MlsError> {
        let tree = tree.map(tree_in).transpose()?;
        let msg = MlsMessageIn::tls_deserialize_exact(group_info).map_err(err("group info bytes"))?;
        let MlsMessageBodyIn::GroupInfo(gi) = msg.extract() else { return Err(MlsError("not a group info".into())) };
        let config = MlsGroupJoinConfig::builder()
            .wire_format_policy(WIRE_FORMAT_POLICY)
            .max_past_epochs(PAST_EPOCHS)
            .use_ratchet_tree_extension(true)
            .build();
        let leaf = LeafNodeParameters::builder().with_capabilities(capabilities()).with_extensions(self.leaf_extensions()?).build();
        let mut builder = MlsGroup::external_commit_builder().with_config(config);
        if let Some(t) = tree {
            builder = builder.with_ratchet_tree(t);
        }
        let (group, bundle) = builder
            .build_group(provider, gi, self.credential_with_key())
            .map_err(err("external commit"))?
            .leaf_node_parameters(leaf)
            .load_psks(provider.storage())
            .map_err(err("external commit psks"))?
            .build(provider.rand(), provider.crypto(), &self.signer(), |_| true)
            .map_err(err("external commit build"))?
            .finalize(provider)
            .map_err(err("external commit finalize"))?;
        Ok((group, bundle.into_commit()))
    }

    /// Join a group from a TLS-serialized Welcome message.
    ///
    /// Spec: M§6.6, M§6.7. The caller authenticates every member afterwards ([`authenticate_members`]).
    pub fn join(&self, welcome: &[u8]) -> Result<MlsGroup, MlsError> {
        self.join_from(welcome).map(|(g, _)| g)
    }

    /// As [`Device::join`], with the leaf index of the member whose commit added this device: the GroupInfo's signer
    /// (RFC 9420 §12.4.3.1), so the joiner can attribute its own add (M§7.3).
    pub fn join_from(&self, welcome: &[u8]) -> Result<(MlsGroup, LeafNodeIndex), MlsError> {
        self.join_from_with_tree(welcome, None)
    }

    /// As [`Device::join_from`], for a Welcome made without the `ratchet_tree` extension: `tree` is the blob its
    /// deposit's `ratchet_tree_blob` names ([`ratchet_tree`]'s bytes), already checked against that reference's
    /// `sha256` and `size`. MLS checks it against the tree hash the Welcome's GroupInfo signs.
    ///
    /// Spec: M§6.4 (2.0, spec-gap 209).
    pub fn join_from_with_tree(&self, welcome: &[u8], tree: Option<&[u8]>) -> Result<(MlsGroup, LeafNodeIndex), MlsError> {
        let tree = tree.map(tree_in).transpose()?;
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(err("welcome bytes"))?;
        let MlsMessageBodyIn::Welcome(w) = msg.extract() else { return Err(MlsError("not a welcome".into())) };
        let config = MlsGroupJoinConfig::builder()
            .wire_format_policy(WIRE_FORMAT_POLICY)
            .max_past_epochs(PAST_EPOCHS)
            .use_ratchet_tree_extension(true)
            .build();
        let staged = StagedWelcome::new_from_welcome(&self.provider, &config, w, tree).map_err(err("stage welcome"))?;
        let sender = staged.welcome_sender_index();
        Ok((staged.into_group(&self.provider).map_err(err("join"))?, sender))
    }

    /// Whether a TLS-serialized Welcome holds group secrets for a KeyPackage this device still has, read without
    /// consuming it: a welcome for a sibling device does not (M§12.3 step 5).
    ///
    /// Spec: M§6.4 — a device fetches a Welcome's ratchet tree only for a Welcome it can use.
    pub fn welcome_is_for_device(&self, welcome: &[u8]) -> Result<bool, MlsError> {
        use openmls_traits::storage::StorageProvider as _;
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(err("welcome bytes"))?;
        let MlsMessageBodyIn::Welcome(w) = msg.extract() else { return Err(MlsError("not a welcome".into())) };
        for egs in w.secrets() {
            let held: Option<KeyPackageBundle> = self.provider.storage().key_package(&egs.new_member()).map_err(err("key package storage"))?;
            if held.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// A group this device already holds in its provider's storage, if any.
    pub fn load_group(&self, group_id: &[u8]) -> Result<Option<MlsGroup>, MlsError> {
        MlsGroup::load(self.provider.storage(), &GroupId::from_slice(group_id)).map_err(err("load group"))
    }
}

/// A ratchet tree blob's bytes as MLS takes them.
fn tree_in(bytes: &[u8]) -> Result<RatchetTreeIn, MlsError> {
    RatchetTreeIn::tls_deserialize_exact(bytes).map_err(err("ratchet tree bytes"))
}

fn tree_out(tree: &openmls::treesync::RatchetTree) -> Result<Vec<u8>, MlsError> {
    tree.tls_serialize_detached().map_err(err("serialize ratchet tree"))
}

/// A group's ratchet tree as the blob `ratchet_tree_blob` names: the data of RFC 9420's `ratchet_tree` extension,
/// `optional<Node> ratchet_tree<V>`, as it would have been inlined.
///
/// Spec: M§6.4 (2.0, spec-gap 209); RFC 9420 §12.4.3.3.
pub fn ratchet_tree(group: &MlsGroup) -> Result<Vec<u8>, MlsError> {
    tree_out(&group.export_ratchet_tree())
}

/// The ratchet tree `group` will have once its pending commit is merged, as [`ratchet_tree`] gives it: the tree a
/// Welcome made by that commit without the `ratchet_tree` extension needs. `None` when no commit is pending.
///
/// Spec: M§6.4 (2.0, spec-gap 209).
pub fn pending_ratchet_tree<P: OpenMlsProvider>(group: &MlsGroup, provider: &P) -> Result<Option<Vec<u8>>, MlsError> {
    let Some(staged) = group.pending_commit() else { return Ok(None) };
    let tree = staged.export_ratchet_tree(provider.crypto(), group.export_ratchet_tree()).map_err(err("pending ratchet tree"))?;
    tree.as_ref().map(tree_out).transpose()
}

/// Whether a TLS-serialized GroupInfo carries the `ratchet_tree` extension; `None` when the bytes are not a GroupInfo.
///
/// Spec: M§6.4.
pub fn group_info_has_tree(group_info: &[u8]) -> Option<bool> {
    let msg = MlsMessageIn::tls_deserialize_exact(group_info).ok()?;
    let MlsMessageBodyIn::GroupInfo(gi) = msg.extract() else { return None };
    Some(gi.extensions().ratchet_tree().is_some())
}

/// Authenticate one leaf node with the DSIP authentication service.
///
/// Spec: M§6.2.
pub fn authenticate_leaf_node(leaf: &LeafNode, ctx: &Context) -> Result<LeafIdentity, &'static str> {
    let cred = leaf.credential();
    let identity = BasicCredential::try_from(cred.clone()).map(|b| b.identity().to_vec()).unwrap_or_default();
    let exts: Vec<(u16, Vec<u8>)> = leaf
        .extensions()
        .iter()
        .filter_map(|e| match e {
            Extension::Unknown(t, UnknownExtension(d)) => Some((*t, d.clone())),
            _ => None,
        })
        .collect();
    authenticate_leaf(u16::from(cred.credential_type()), &identity, leaf.signature_key().as_slice(), &exts, ctx)
}

/// Validate a serialized KeyPackage and authenticate its leaf before adding it (M§5.5, M§6.2).
pub fn authenticate_key_package<P: OpenMlsProvider>(bytes: &[u8], provider: &P, ctx: &Context) -> Result<(KeyPackage, LeafIdentity), MlsError> {
    let kp_in = KeyPackageIn::tls_deserialize_exact(bytes).map_err(err("key package bytes"))?;
    let kp = kp_in.validate(provider.crypto(), ProtocolVersion::Mls10).map_err(err("key package"))?;
    let who = authenticate_leaf_node(kp.leaf_node(), ctx).map_err(|c| MlsError(format!("leaf authentication: {c}")))?;
    Ok((kp, who))
}

/// Verify a KeyPackage that `device` of `identity` uploads: it is valid, and its leaf authenticates and names them. Returns
/// when it ends: with its MLS lifetime or the delegation in its leaf, whichever is first.
///
/// Spec: M§5.5 (the mailbox verifies each KeyPackage; "How long a KeyPackage is kept", 2.0, spec-gap 260), M§6.2.
pub fn verify_uploaded_key_package(bytes: &[u8], device: &str, identity: &str, ctx: &Context) -> Result<i64, MlsError> {
    let (kp, who) = authenticate_key_package(bytes, &OpenMlsRustCrypto::default(), ctx)?;
    if who.device != device || who.identity != identity {
        return Err(MlsError(format!("key package: of {} for {}", who.device, who.identity)));
    }
    Ok(key_package_ends(&kp))
}

/// When a KeyPackage that was taken before its end was kept ends ([`verify_uploaded_key_package`]): `None` for bytes that
/// are not a KeyPackage, 0 for one whose lifetime is over. The delegation in it is not verified again.
///
/// Spec: M§5.5 "How long a KeyPackage is kept" (2.0, spec-gap 260). Impl: what cannot be read has no end known and stays
/// until newer ones displace it; whoever fetches it verifies it (M§5.5) and does not use it.
pub fn stored_key_package_end(bytes: &[u8]) -> Option<i64> {
    let kp = KeyPackageIn::tls_deserialize_exact(bytes).ok()?;
    match kp.validate(OpenMlsRustCrypto::default().crypto(), ProtocolVersion::Mls10) {
        Ok(kp) => Some(key_package_ends(&kp)),
        Err(KeyPackageVerifyError::LifetimeError(_)) => Some(0),
        Err(_) => None,
    }
}

fn key_package_ends(kp: &KeyPackage) -> i64 {
    let lifetime = i64::try_from(kp.life_time().not_after()).unwrap_or(i64::MAX);
    let delegation = leaf_delegation(kp.leaf_node()).and_then(|d| payload_end(&d.payload));
    delegation.map_or(lifetime, |t| t.min(lifetime))
}

/// The `expires_at` of a delegation's payload, base64url as it came, unverified.
fn payload_end(payload: &str) -> Option<i64> {
    serde_json::from_slice::<Value>(&dsip_core::b64::decode(payload)?).ok()?["expires_at"].as_i64()
}

/// Authenticate every member of a group; the first failure is returned with its leaf index.
///
/// Spec: M§6.2 — every member MUST validate credentials when they enter the group.
pub fn authenticate_members(group: &MlsGroup, ctx: &Context) -> Result<Vec<LeafIdentity>, MlsError> {
    group
        .members()
        .map(|m| {
            let leaf = group.public_group().leaf(m.index).ok_or_else(|| MlsError(format!("no leaf {}", m.index.u32())))?;
            authenticate_leaf_node(leaf, ctx).map_err(|c| MlsError(format!("leaf {}: {c}", m.index.u32())))
        })
        .collect()
}

/// The identity of the member at a leaf index, authenticated (M§8.1: `content.sender` must equal it).
pub fn member_identity(group: &MlsGroup, index: LeafNodeIndex, ctx: &Context) -> Result<LeafIdentity, MlsError> {
    let leaf = group.public_group().leaf(index).ok_or_else(|| MlsError("unknown sender leaf".into()))?;
    authenticate_leaf_node(leaf, ctx).map_err(|c| MlsError(format!("sender leaf: {c}")))
}

/// The identity a member leaf belongs to, its delegation's `subject` (M§6.2), whether or not that delegation is still
/// live: `None` when the leaf carries no single delegation naming its own credential's device. The leaf was
/// authenticated when it entered the group; a lapsed delegation does not end its membership, a commit does.
///
/// Spec: M§6.2 (the identity a leaf belongs to), M§7.5 (the roster by identity).
/// Impl: spec-gap 139 — the roster recorded for the successor checks counts lapsed leaves.
pub fn leaf_subject(group: &MlsGroup, index: LeafNodeIndex) -> Option<String> {
    leaf_node_subject(group.public_group().leaf(index)?)
}

/// The compact delegation this device's own leaf in `group` carries; `None` when it carries no single one.
///
/// Spec: M§6.2 "Renewal" — a device whose leaf carries another delegation than the one it holds now commits an Update.
pub fn own_leaf_delegation(group: &MlsGroup) -> Option<String> {
    let d = leaf_delegation(group.own_leaf()?)?;
    Some(format!("{}.{}.{}", d.protected, d.payload, d.signature))
}

/// When the delegation the leaf at `index` carries was issued, unverified; `None` when it carries no single one.
///
/// Spec: core §7.4 — a revocation covers the delegations issued at or before its `revoked_at`.
pub fn leaf_delegated_at(group: &MlsGroup, index: LeafNodeIndex) -> Option<i64> {
    dsip_core::delegation::times(&leaf_delegation(group.public_group().leaf(index)?)?).map(|(issued_at, _)| issued_at)
}

/// Every leaf of `group` that carries a single delegation: where it is, and that delegation, unverified
/// ([`leaf_standing_at`] says how it stands).
///
/// Spec: M§6.2; M§12.3 "When" (2.0, spec-gap 256) — a device looks at the delegations of its siblings' leaves.
pub fn leaf_delegations(group: &MlsGroup) -> Vec<(LeafNodeIndex, dsip_core::envelope::Envelope)> {
    group.members().filter_map(|m| Some((m.index, leaf_delegation(group.public_group().leaf(m.index)?)?))).collect()
}

/// The devices this device's own commit, not merged yet, adds to `group`, by their credentials; none when it made none.
///
/// Spec: M§12.3 "Once" (2.0, spec-gap 256) — a device reads nothing sent before the epoch its Add begins.
pub fn pending_adds(group: &MlsGroup) -> Vec<String> {
    group.pending_commit().into_iter().flat_map(|staged| staged.add_proposals())
        .filter_map(|a| BasicCredential::try_from(a.add_proposal().key_package().leaf_node().credential().clone()).ok())
        .map(|c| String::from_utf8_lossy(c.identity()).into_owned())
        .collect()
}

/// How the delegation of the leaf at `index` stands, `valid`, `lapsed`, `unresolved` or `invalid`; `invalid` when there is no leaf.
///
/// Spec: M§6.2 "How a delegation stands" (2.0, spec-gap 228), the pinned `leaf-delegation`.
pub fn leaf_standing_at(group: &MlsGroup, index: LeafNodeIndex, ctx: &Context, kept: &KeptKeys) -> &'static str {
    group.public_group().leaf(index).map_or("invalid", |leaf| delegation_state(leaf, ctx, kept, false).0)
}

/// [`leaf_subject`] of a leaf node.
fn leaf_node_subject(leaf: &LeafNode) -> Option<String> {
    let device = BasicCredential::try_from(leaf.credential().clone()).ok().map(|b| b.identity().to_vec())?;
    let (subject, named) = dsip_core::delegation::names(&leaf_delegation(leaf)?)?;
    (named.as_bytes() == device.as_slice()).then_some(subject)
}

/// The one delegation a leaf node carries in `dsip_delegation`, as an envelope, unverified; `None` when it carries
/// none, several, or one that is not a compact envelope.
fn leaf_delegation(leaf: &LeafNode) -> Option<dsip_core::envelope::Envelope> {
    let mut delegations = leaf.extensions().iter().filter_map(|e| match e {
        Extension::Unknown(t, UnknownExtension(d)) if *t == EXT_DSIP_DELEGATION => Some(d.clone()),
        _ => None,
    });
    let (Some(data), None) = (delegations.next(), delegations.next()) else { return None };
    let text = String::from_utf8(data).ok()?;
    let [protected, payload, signature] = text.split('.').collect::<Vec<_>>()[..] else { return None };
    Some(dsip_core::envelope::Envelope { protected: protected.into(), payload: payload.into(), signature: signature.into() })
}

/// The device a leaf node's credential names, as text.
fn leaf_node_device(leaf: &LeafNode) -> String {
    String::from_utf8_lossy(&BasicCredential::try_from(leaf.credential().clone()).map(|b| b.identity().to_vec()).unwrap_or_default()).into_owned()
}

/// One stored MLS value, moved between stores as the JSON both encode it in.
struct Stored(Value);

impl serde::Serialize for Stored {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl<'de> serde::Deserialize<'de> for Stored {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Stored, D::Error> {
        Value::deserialize(d).map(Stored)
    }
}

mod stored {
    use openmls_traits::storage::{traits, Entity, CURRENT_VERSION};

    impl Entity<CURRENT_VERSION> for super::Stored {}
    impl traits::TreeSync<CURRENT_VERSION> for super::Stored {}
    impl traits::GroupContext<CURRENT_VERSION> for super::Stored {}
    impl traits::InterimTranscriptHash<CURRENT_VERSION> for super::Stored {}
    impl traits::ConfirmationTag<CURRENT_VERSION> for super::Stored {}
    impl traits::GroupState<CURRENT_VERSION> for super::Stored {}
    impl traits::MessageSecrets<CURRENT_VERSION> for super::Stored {}
    impl traits::ResumptionPskStore<CURRENT_VERSION> for super::Stored {}
    impl traits::LeafNodeIndex<CURRENT_VERSION> for super::Stored {}
    impl traits::GroupEpochSecrets<CURRENT_VERSION> for super::Stored {}
    impl traits::MlsGroupJoinConfig<CURRENT_VERSION> for super::Stored {}
    impl traits::LeafNode<CURRENT_VERSION> for super::Stored {}
    impl traits::HpkeKeyPair<CURRENT_VERSION> for super::Stored {}
}

/// Take the state of `group`, which lives in the store of `from`, over into the store of `to`, replacing whatever
/// `to` holds under the same group id (deleted first), and load it from there. `from` keeps its copy.
///
/// Spec: M§6.8 (2.0, spec-gap 220) — the state a device holds for a group is kept until its join by external commit
/// is complete; the joined state, made apart ([`Device::external_join_in`]), replaces it only then.
/// Impl: every record OpenMLS keeps for a group (what `MlsGroup::delete` removes) is read from one store and written
/// to the other as the JSON both stores encode it in; a group just joined has no queued proposals to carry.
pub fn adopt_group<A: OpenMlsProvider, B: OpenMlsProvider>(from: &A, to: &B, group: &MlsGroup) -> Result<MlsGroup, MlsError> {
    use openmls_traits::storage::StorageProvider as _;
    let (a, b, id) = (from.storage(), to.storage(), group.group_id());
    if let Some(mut old) = MlsGroup::load(b, id).map_err(err("load the held group"))? {
        old.delete(b).map_err(err("delete the held group"))?;
    }
    macro_rules! carry {
        ($read:ident, $write:ident) => {
            if let Some(v) = a.$read::<_, Stored>(id).map_err(err("read group state"))? {
                b.$write(id, &v).map_err(err("write group state"))?;
            }
        };
    }
    carry!(tree, write_tree);
    carry!(group_context, write_context);
    carry!(interim_transcript_hash, write_interim_transcript_hash);
    carry!(confirmation_tag, write_confirmation_tag);
    carry!(message_secrets, write_message_secrets);
    carry!(resumption_psk_store, write_resumption_psk_store);
    carry!(own_leaf_index, write_own_leaf_index);
    carry!(group_epoch_secrets, write_group_epoch_secrets);
    carry!(mls_group_join_config, write_mls_join_config);
    if let Some(v) = a.group_state::<Stored, _>(id).map_err(err("read group state"))? {
        b.write_group_state(id, &v).map_err(err("write group state"))?;
    }
    for leaf in a.own_leaf_nodes::<_, Stored>(id).map_err(err("read own leaf nodes"))? {
        b.append_own_leaf_node(id, &leaf).map_err(err("write own leaf nodes"))?;
    }
    let (epoch, leaf) = (group.epoch(), group.own_leaf_index().u32());
    let pairs: Vec<Stored> = a.encryption_epoch_key_pairs(id, &epoch, leaf).map_err(err("read epoch key pairs"))?;
    b.write_encryption_epoch_key_pairs(id, &epoch, leaf, &pairs).map_err(err("write epoch key pairs"))?;
    MlsGroup::load(b, id).map_err(err("load the joined group"))?.ok_or_else(|| MlsError("the joined group did not load".into()))
}

/// A verification key an identity's document named earlier and names no longer, as the device that verified it then
/// keeps it.
///
/// Spec: M§6.2 "How a delegation stands" (2.0, spec-gap 228) — a key the device itself verified as the subject's
/// earlier and has kept; §7.5 — the rotation's `reason` and time are the `key-rotation` record's when the device
/// holds it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KeptKey {
    /// The verification method the key was under, as a DID URL (`did:web:example.com#key-1`).
    pub kid: String,
    /// The composite public key, unpadded base64url.
    pub key: String,
    /// The rotation's `reason` (§7.5), when the device holds the `key-rotation` record.
    #[serde(default)]
    pub reason: Option<String>,
    /// When the key was retired: the record's `issued_at` when the device holds it, else the time the device first
    /// found the subject's document without the key. `None` until the device has had a clock to say so.
    #[serde(default)]
    pub since: Option<i64>,
}

/// The retired keys a device keeps, by identity: the only keys besides those the subject's document names now that
/// a delegation is judged against.
///
/// Spec: M§6.2 "How a delegation stands" (2.0, spec-gap 228); §8.1 — a kept key was verified through the subject's
/// document when that document named it, and is never one a peer presents: what fills this is the device's own
/// resolution. A hub keeps none.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KeptKeys(std::collections::BTreeMap<String, Vec<KeptKey>>);

impl KeptKeys {
    /// No kept keys.
    pub fn new() -> KeptKeys {
        KeptKeys::default()
    }

    /// The keys kept for `identity`, oldest first.
    pub fn of(&self, identity: &str) -> &[KeptKey] {
        self.0.get(identity).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Keep `key` for `identity`; a key already kept under the same method is not kept twice.
    pub fn keep(&mut self, identity: &str, key: KeptKey) {
        let held = self.0.entry(identity.to_string()).or_default();
        if !held.iter().any(|k| k.kid == key.kid && k.key == key.key) {
            held.push(key);
        }
    }

    /// The keys kept for `identity`, to change what is known of their rotation.
    pub fn of_mut(&mut self, identity: &str) -> &mut [KeptKey] {
        self.0.get_mut(identity).map(Vec::as_mut_slice).unwrap_or(&mut [])
    }

    /// Every kept key, to change.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut KeptKey> {
        self.0.values_mut().flatten()
    }

    /// Keep only the identities `keep` says to.
    pub fn retain(&mut self, mut keep: impl FnMut(&str) -> bool) {
        self.0.retain(|identity, _| keep(identity));
    }

    /// Whether nothing is kept.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The kept key of `subject` that `deleg`'s signature verifies under: the one its `kid` names. The signature is
    /// over the bytes received (§10.2).
    fn signed(&self, deleg: &dsip_core::envelope::Envelope, subject: &str) -> Option<&KeptKey> {
        let (header, _, sig) = dsip_core::envelope::verify_shape_and_header(deleg).ok()?;
        let input = format!("{}.{}", deleg.protected, deleg.payload);
        self.of(subject).iter().find(|k| {
            k.kid == header.kid && dsip_core::b64::decode(&k.key).is_some_and(|pk| dsip_core::keys::verify(&pk, input.as_bytes(), &sig))
        })
    }
}

/// What the pinned check `leaf-delegation` asks of a leaf, with the kept key its delegation is under, if any.
struct Standing<'k> {
    binds: bool,
    signed_by: &'static str,
    expired: bool,
    revoked: bool,
    /// The delegation's `expires_at`.
    expires_at: Option<i64>,
    /// The kept key the delegation verifies under, when it does not verify under the current one.
    under: Option<&'k KeptKey>,
}

impl Standing<'_> {
    /// The pinned check's answer: `valid`, `lapsed`, `unresolved` or `invalid`.
    fn delegation(&self) -> &'static str {
        let inp = json!({"binds": self.binds, "signed_by": self.signed_by, "expired": self.expired, "revoked": self.revoked});
        match dsip_messaging::checks::leaf_delegation(&inp)["delegation"].as_str() {
            Some("valid") => "valid",
            Some("lapsed") => "lapsed",
            Some("unresolved") => "unresolved",
            _ => "invalid",
        }
    }
}

/// The inputs of the pinned check `leaf-delegation` for a leaf, computed from the leaf: whether its delegation binds
/// it, which of the subject's keys signed it, and whether it has run out or been revoked. `known` says the device
/// holds the same leaf node in the group's state: it authenticated to this device before.
///
/// Spec: M§6.2 "How a delegation stands" (2.0, spec-gap 228) — `binds`: a valid compact envelope naming the leaf's
/// device, carrying `dsip.messaging`, its `mls_key` the leaf's `signature_key`; `signed_by`: `current` under the key
/// the subject's document names now (§8.1), `retired` under a key the device verified as the subject's earlier and
/// kept, or because the same leaf authenticated to it before, `unresolved` when the subject is a `did:web` whose
/// document the resolver does not hold, whatever keys are kept (2.0, spec-gap 269), else `unknown`.
/// Impl: "binds" also takes what §7.4 asks of any delegation and no clock or key changes: the type, a subject that is
/// the signer's DID, the `mls_key` rule, and the longest lifetime (§7.4 "Lifetime"; 2.0, spec-gap 231: a delegation
/// that lasts longer than D-Delegation does not bind). A delegation with no readable lifetime counts as expired, as
/// §7.4's check has it.
fn leaf_standing<'k>(leaf: &LeafNode, ctx: &Context, kept: &'k KeptKeys, known: bool) -> Standing<'k> {
    let mut st = Standing { binds: false, signed_by: "unknown", expired: false, revoked: false, expires_at: None, under: None };
    // the credential itself, and a single delegation that carries `dsip.messaging` for this leaf key
    let unbound = ["credential-type", "credential-identity", "delegation-missing", "delegation-capability", "credential-key-mismatch"];
    let authenticated = authenticate_leaf_node(leaf, ctx);
    if authenticated.is_err_and(|code| unbound.contains(&code)) {
        return st;
    }
    let (Some(deleg), Some(subject)) = (leaf_delegation(leaf), leaf_node_subject(leaf)) else { return st };
    let Ok((header, payload, _)) = dsip_core::envelope::verify_shape_and_header(&deleg) else { return st };
    // the one parse of a payload (§10.3): a delegation that parse refuses names nothing, and binds nothing
    let Ok(p) = dsip_core::wire::parse_payload(&payload, false) else { return st };
    let carries = p["capabilities"].as_array().is_some_and(|c| c.iter().any(|x| x == dsip_core::delegation::MESSAGING_CAPABILITY));
    st.binds = p["type"] == "DeviceDelegation"
        && dsip_core::did::split_did_url(&header.kid).is_some_and(|(did, _)| did == subject)
        && dsip_core::delegation::mls_key_rule_holds(&p)
        // §7.4 "Lifetime" (2.0, spec-gap 231): one that lasts longer than D-Delegation binds nothing
        && ctx.delegation_lifetime.admits(&p)
        && carries
        && names_leaf_key(leaf);
    if !st.binds {
        return st;
    }
    let current = dsip_core::envelope::verify_raw_with(&deleg, ctx, &dsip_core::did::KeyRecords::new(), false).is_ok_and(|v| v.signer_did == subject);
    if current {
        st.signed_by = "current";
    } else if dsip_core::did::did_web_url(&subject).is_some() && ctx.resolver.resolve(&subject).is_none() {
        st.signed_by = "unresolved";
    } else {
        st.under = kept.signed(&deleg, &subject);
        if st.under.is_some() || known {
            st.signed_by = "retired";
        }
    }
    let (issued, expires) = (p["issued_at"].as_i64(), p["expires_at"].as_i64());
    st.expires_at = expires;
    st.expired = !matches!((issued, expires), (Some(i), Some(e)) if i <= ctx.now && ctx.now < e);
    // a revocation covers a delegation by when it was issued, run out or not (§7.5)
    let device = leaf_node_device(leaf);
    st.revoked = issued.is_some_and(|issued| {
        dsip_core::delegation::revocations_for(&subject, ctx)
            .iter()
            .any(|r| dsip_core::delegation::revokes(r, &subject, &device, issued, ctx, &dsip_core::did::KeyRecords::new()))
    });
    st
}

/// How a leaf's delegation stands (M§6.2), as the pinned checks `commit-leaves` and `external-join-from` take it:
/// `valid`, `lapsed` or `invalid`, with the identity the leaf names.
///
/// Spec: M§6.2 "How a delegation stands" (2.0, spec-gap 228), the pinned `leaf-delegation` over [`leaf_standing`]:
/// a delegation under a key its subject retired is `lapsed` at a device that kept that key, or that saw the same
/// leaf authenticate before (`known`), and `invalid` at one that did neither.
fn delegation_state(leaf: &LeafNode, ctx: &Context, kept: &KeptKeys, known: bool) -> (&'static str, Option<String>) {
    (leaf_standing(leaf, ctx, kept, known).delegation(), leaf_node_subject(leaf))
}

/// Whether a leaf's delegation names the leaf's own signature key in `mls_key` (M§6.2).
fn names_leaf_key(leaf: &LeafNode) -> bool {
    leaf_delegation(leaf).and_then(|d| dsip_core::delegation::mls_key(&d)).is_some_and(|k| k.as_slice() == leaf.signature_key().as_slice())
}

/// One leaf as the pinned check `commit-leaves` takes it: `{identity, device, delegation}`.
fn described_leaf(leaf: &LeafNode, ctx: &Context, kept: &KeptKeys, known: bool) -> Value {
    let (delegation, identity) = delegation_state(leaf, ctx, kept, known);
    json!({"identity": identity, "device": leaf_node_device(leaf), "delegation": delegation})
}

/// The identities whose DID documents are to be had before `leaves` (as [`welcome_leaves`] describes them) are judged.
///
/// Spec: M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269).
pub fn unresolved<'v>(leaves: impl IntoIterator<Item = &'v Value>) -> Vec<String> {
    let of: std::collections::BTreeSet<String> =
        leaves.into_iter().filter(|l| l["delegation"] == "unresolved").filter_map(|l| l["identity"].as_str().map(String::from)).collect();
    of.into_iter().collect()
}

/// [`unresolved`] of a commit as [`commit_leaves`] describes it.
pub fn unresolved_in_commit(described: &Value) -> Vec<String> {
    let list = |k: &str| described[k].as_array().into_iter().flatten();
    unresolved([&described["sender"], &described["path"]].into_iter().chain(list("adds")).chain(list("updates").map(|u| &u["after"])))
}

/// The leaf an external commit brings, its joiner's own, as [`welcome_leaves`] describes one; `None` without one.
///
/// Spec: M§6.8, M§6.2 (2.0, spec-gap 269) — how it stands is known before the join is judged.
pub fn external_joiner(staged: &StagedCommit, ctx: &Context) -> Option<Value> {
    staged.update_path_leaf_node().map(|leaf| described_leaf(leaf, ctx, &KeptKeys::new(), false))
}

/// Describe a member's staged commit the way [`dsip_messaging::checks::check_commit_leaves`] takes it, read before
/// the commit is merged: `{at, sender, path?, updates, adds, removes}`. `group` is the group before the commit (a
/// member's [`MlsGroup::public_group`], or the hub's view), `sender` the committing leaf and `at` `hub` or `member`.
/// Each leaf's `delegation` is `valid`, `lapsed` or `invalid`; `kept` are the retired keys this device kept (a hub
/// keeps none).
///
/// Spec: M§6.2 "Leaves a commit brings, and the leaf it comes from" (2.0, spec-gap 222) — the leaf of each Add, the new
/// leaf of each Update, and the committer's own new leaf when the commit has an update path. M§6.2 "How a delegation
/// stands" (2.0, spec-gap 228) — the sender's leaf is in the tree: the same leaf authenticated to this device before,
/// so a delegation of its that no longer verifies under the subject's current key is `lapsed`. A leaf the commit
/// brings has no such history: it is `lapsed` under a key the device kept, and `invalid` under one it never held.
pub fn commit_leaves(group: &PublicGroup, staged: &StagedCommit, sender: LeafNodeIndex, ctx: &Context, kept: &KeptKeys, at: &str) -> Value {
    let named = |leaf: &LeafNode| json!({"identity": leaf_node_subject(leaf), "device": leaf_node_device(leaf)});
    let mut out = json!({"at": at, "sender": group.leaf(sender).map(|l| described_leaf(l, ctx, kept, true)).unwrap_or(json!({"delegation": "invalid"}))});
    if let Some(path) = staged.update_path_leaf_node() {
        out["path"] = described_leaf(path, ctx, kept, false);
    }
    let updates: Vec<Value> = staged
        .update_proposals()
        .map(|u| {
            let before = match u.sender() {
                Sender::Member(i) => group.leaf(*i).map(named),
                _ => None,
            };
            json!({"before": before.unwrap_or(json!({})), "after": described_leaf(u.update_proposal().leaf_node(), ctx, kept, false)})
        })
        .collect();
    let adds: Vec<Value> = staged.add_proposals().map(|a| described_leaf(a.add_proposal().key_package().leaf_node(), ctx, kept, false)).collect();
    let removes: Vec<Value> = staged.remove_proposals().filter_map(|r| group.leaf(r.remove_proposal().removed()).map(named)).collect();
    out["updates"] = json!(updates);
    out["adds"] = json!(adds);
    out["removes"] = json!(removes);
    out
}

/// Every leaf of a group as the pinned check `lapsed-leaf` takes it, with whose it is: `{identity, device, state,
/// expired_for_s?, reason?, rotated_for_s?}`, in leaf order. `state` is `live` when the leaf authenticates, `revoked`
/// when a revocation covers its delegation (whether or not that delegation has also run out), `expired` with
/// `expired_for_s` when its delegation ran out that long ago, `rotated` when its delegation is under a key of `kept`
/// (with the rotation's `reason` and `rotated_for_s` as far as the device knows them), and `unverified` for a leaf
/// that fails any other way. A leaf whose delegation is under a kept key is listed once for each state that applies
/// to it: `rotated`, and `revoked` or `expired` as well.
///
/// Spec: M§6.2 (2.0, spec-gaps 222, 228) — a leaf of a revoked device (§7.5) is removed at once, one whose delegation
/// expired 7 days ago or more SHOULD be; one whose delegation is under a key its subject retired is removed at once
/// when the rotation's reason is `compromised` or `lost`, otherwise as an expired one, counted from the rotation. A
/// leaf to which several of these apply is proposed for removal as soon as one of them says so.
/// Impl: a leaf is `rotated` only on the evidence of a kept key. One whose delegation verifies under neither the
/// current key nor a kept one stays `unverified`, and is not proposed for removal: without the key the device cannot
/// tell a rotation from a document it does not hold at the moment, and has no time to count from.
pub fn lapsed_leaves(group: &MlsGroup, ctx: &Context, kept: &KeptKeys) -> Vec<Value> {
    let mut all = vec![];
    for m in group.members() {
        let Some(leaf) = group.public_group().leaf(m.index) else { continue };
        let st = leaf_standing(leaf, ctx, kept, false);
        let named = |state: &str| json!({"identity": leaf_node_subject(leaf), "device": leaf_node_device(leaf), "state": state});
        let expired_for = st.expires_at.filter(|e| *e <= ctx.now).map(|e| ctx.now - e);
        match (st.delegation(), st.signed_by) {
            ("valid", _) => all.push(named("live")),
            ("lapsed", "current") => {
                let mut out = named(if st.revoked { "revoked" } else { "expired" });
                if let Some(s) = expired_for.filter(|_| !st.revoked) {
                    out["expired_for_s"] = json!(s);
                }
                all.push(out);
            }
            ("lapsed", _) => {
                let mut out = named("rotated");
                if let Some(k) = st.under {
                    if let Some(reason) = &k.reason {
                        out["reason"] = json!(reason);
                    }
                    if let Some(since) = k.since {
                        out["rotated_for_s"] = json!((ctx.now - since).max(0));
                    }
                }
                all.push(out);
                if st.revoked {
                    all.push(named("revoked"));
                } else if let Some(s) = expired_for {
                    let mut out = named("expired");
                    out["expired_for_s"] = json!(s);
                    all.push(out);
                }
            }
            _ => all.push(named("unverified")),
        }
    }
    all
}

/// A TLS-serialized GroupInfo as the pinned check `external-join-from` takes it, without joining:
/// `{group, conversation, kind, hub, epoch, signer, leaves: [{identity, device, delegation}]}`, with `group` the group
/// id base64url, `hub` the hub's DID, `signer` the device of the leaf that signed it and `delegation` each leaf's
/// `valid`, `lapsed` or `invalid`. `tree` is the ratchet tree when the GroupInfo came without it. `held` is the state
/// the device holds for the group, if any: a leaf it has, unchanged, was authenticated when it entered. `kept` are
/// the retired keys this device kept.
///
/// Spec: M§6.8 (2.0, spec-gap 220) — the GroupInfo is checked before an external commit is built; MLS verifies its
/// signature against the signer's leaf and the tree against the tree hash it signs. M§6.2 "How a delegation stands"
/// (2.0, spec-gap 228) — each leaf's `delegation` is the pinned `leaf-delegation`'s.
pub fn describe_group_info(group_info: &[u8], tree: Option<&[u8]>, ctx: &Context, kept: &KeptKeys, held: Option<&MlsGroup>) -> Result<Value, MlsError> {
    let view = HubView::from_group_info_with_tree(group_info, tree)?;
    let conv = view.conversation().ok_or_else(|| MlsError("no dsip_conversation".into()))?;
    let signer = view.signer.ok_or_else(|| MlsError("group info signer".into()))?;
    let mut leaves = vec![];
    let mut signer_device = Value::Null;
    for m in view.group.members() {
        let leaf = view.group.leaf(m.index).ok_or_else(|| MlsError("missing leaf".into()))?;
        let known = held.is_some_and(|h| h.members().any(|hm| h.public_group().leaf(hm.index) == Some(leaf)));
        let (delegation, identity) = delegation_state(leaf, ctx, kept, known);
        let device = String::from_utf8_lossy(&BasicCredential::try_from(leaf.credential().clone()).map(|b| b.identity().to_vec()).unwrap_or_default()).into_owned();
        if m.index.u32() == signer {
            signer_device = json!(device);
        }
        leaves.push(json!({"identity": identity, "device": device, "delegation": delegation}));
    }
    Ok(json!({
        "group": dsip_core::b64::encode(view.group.group_id().as_slice()), "conversation": conv["conversation"], "kind": conv["kind"],
        "hub": conv["hub"]["did"], "hub_uri": conv["hub"]["uri"], "epoch": view.epoch(), "signer": signer_device, "leaves": leaves,
    }))
}

/// Every leaf of a group as a device shows it: `{device, identity, authenticated}`, in leaf order. `identity` is the
/// leaf's delegation subject, `null` when the leaf names none; `authenticated` is whether the leaf authenticates now.
///
/// Spec: M§6.8 (2.0, spec-gap 220) — a device shows every leaf of a group it is in, and a leaf that does not
/// authenticate is shown as such, never left out.
pub fn leaves(group: &MlsGroup, ctx: &Context) -> Vec<Value> {
    group
        .members()
        .filter_map(|m| {
            let leaf = group.public_group().leaf(m.index)?;
            let device = String::from_utf8_lossy(&BasicCredential::try_from(leaf.credential().clone()).map(|b| b.identity().to_vec()).unwrap_or_default()).into_owned();
            Some(match authenticate_leaf_node(leaf, ctx) {
                Ok(who) => json!({"device": who.device, "identity": who.identity, "authenticated": true}),
                Err(_) => json!({"device": device, "identity": leaf_node_subject(leaf), "authenticated": false}),
            })
        })
        .collect()
}

/// The `dsip_conversation` extension bytes of a group, if present.
///
/// Spec: M§6.3.
pub fn conversation_extension(group: &MlsGroup) -> Option<Vec<u8>> {
    group.extensions().unknown(EXT_DSIP_CONVERSATION).map(|u| u.0.clone())
}

/// The value of `dsip_conversation` extension bytes; `None` for what is no §10.3 JSON object (a number in it that is no
/// wire-format integer included). Its shape is not checked here.
///
/// Spec: M§6.3, §10.3 (2.0, spec-gap 247).
pub fn conversation_value(ext: &[u8]) -> Option<Value> {
    dsip_core::wire::parse_payload(ext, false).ok()
}

/// The `dsip_conversation` value a TLS-serialized GroupInfo carries, without joining.
///
/// Spec: M§6.3, M§6.8.
pub fn group_info_conversation(group_info: &[u8]) -> Option<Value> {
    let msg = MlsMessageIn::tls_deserialize_exact(group_info).ok()?;
    let MlsMessageBodyIn::GroupInfo(gi) = msg.extract() else { return None };
    let ext = gi.group_context().extensions().unknown(EXT_DSIP_CONVERSATION)?;
    conversation_value(&ext.0)
}

/// The epoch a serialized GroupInfo is of; `None` when it cannot be read.
///
/// Spec: M§6.8.
pub fn group_info_epoch(group_info: &[u8]) -> Option<u64> {
    let msg = MlsMessageIn::tls_deserialize_exact(group_info).ok()?;
    let MlsMessageBodyIn::GroupInfo(gi) = msg.extract() else { return None };
    Some(gi.group_context().epoch().as_u64())
}

/// Describe an external commit the way [`dsip_messaging::checks::check_external_join`] takes it: `{joiner: {identity,
/// device}, adds: [joiner], removes: [{identity, device}]}`, read before the commit is merged. A removed leaf that no
/// longer authenticates is named by its credential with an empty identity — unless it is the joiner's own device.
///
/// Spec: M§6.8 — every member verifies an external join as the hub does.
pub fn external_commit(group: &MlsGroup, staged: &StagedCommit, ctx: &Context) -> Result<Value, MlsError> {
    let leaf = staged.update_path_leaf_node().ok_or_else(|| MlsError("external commit without a path".into()))?;
    let who = authenticate_leaf_node(leaf, ctx).map_err(|c| MlsError(format!("external joiner: {c}")))?;
    let joiner = json!({"identity": who.identity, "device": who.device});
    let removes: Vec<Value> = staged
        .remove_proposals()
        .map(|r| {
            let index = r.remove_proposal().removed();
            match member_identity(group, index, ctx) {
                Ok(w) => json!({"identity": w.identity, "device": w.device}),
                Err(_) => {
                    let device = group.public_group().leaf(index)
                        .and_then(|l| BasicCredential::try_from(l.credential().clone()).ok())
                        .map(|b| String::from_utf8_lossy(b.identity()).into_owned())
                        .unwrap_or_default();
                    // the joiner's own stale leaf (MLS resync) is the joiner's identity (spec-gap 62)
                    let identity = if device == joiner["device"] { joiner["identity"].clone() } else { json!("") };
                    json!({"identity": identity, "device": device})
                }
            }
        })
        .collect();
    Ok(json!({"joiner": joiner, "adds": [joiner], "removes": removes}))
}

/// Describe a staged commit the way [`dsip_messaging::checks::check_roster_change`] takes it: `{committer, roster,
/// adds, removes}`, read before the commit is merged. `roster` holds every leaf under the identity its delegation names,
/// live or not, as the hub's does; a removed leaf that no longer authenticates has `delegation_valid: false` beside it
/// (and the identity `""` when its delegation names none); an added leaf whose
/// delegation has run out is named by its subject, and one its subject did not sign is left out (M§6.2 refuses it on
/// its own, the pinned `commit-leaves`).
///
/// Spec: M§7.3 — members enforce the roster rules themselves, the hub's check being defense in depth (spec-gap 126).
/// M§6.2 (2.0, spec-gap 228) — `kept` are the retired keys this device kept: an added leaf under one is merged, and
/// is its subject's.
pub fn roster_change(group: &MlsGroup, staged: &StagedCommit, ctx: &Context, kept: &KeptKeys, committer: &str) -> Value {
    let roster: Vec<Value> = group
        .members()
        .filter_map(|m| group.public_group().leaf(m.index))
        .filter_map(|leaf| Some(json!({"identity": leaf_node_subject(leaf)?, "device": leaf_node_device(leaf)})))
        .collect();
    // an added leaf whose delegation has run out, or is under a key its subject retired and this device kept, is its
    // subject's all the same (M§6.2, spec-gaps 222, 228: a member merges it)
    let adds: Vec<Value> = staged
        .add_proposals()
        .map(|a| described_leaf(a.add_proposal().key_package().leaf_node(), ctx, kept, false))
        .filter(|l| l["delegation"] != "invalid")
        .map(|l| json!({"identity": l["identity"], "device": l["device"]}))
        .collect();
    let removes: Vec<Value> = staged
        .remove_proposals()
        .map(|r| {
            let index = r.remove_proposal().removed();
            match member_identity(group, index, ctx) {
                Ok(w) => json!({"identity": w.identity, "device": w.device}),
                // M§7.3: a member whose delegation ran out is removed whole as any other, that leaf with the rest
                Err(_) => {
                    let leaf = group.public_group().leaf(index);
                    json!({"identity": leaf.and_then(leaf_node_subject).unwrap_or_default(), "device": leaf.map(leaf_node_device).unwrap_or_default(),
                           "delegation_valid": false})
                }
            }
        })
        .collect();
    json!({"committer": committer, "roster": roster, "adds": adds, "removes": removes})
}

/// What a staged commit does to `dsip_conversation`, given the value before it: `None` when it leaves it unchanged,
/// otherwise the `conversation-update` verdict (`effective.moves_to`, `effective.hub`, or a rejection).
///
/// Spec: M§6.3, M§7.4 — a GroupContextExtensions commit is the only way to change the hub.
pub fn conversation_update(before: Option<&[u8]>, staged: &StagedCommit) -> Option<Value> {
    let after = staged.group_context().extensions().unknown(EXT_DSIP_CONVERSATION).map(|u| u.0.as_slice());
    if after == before {
        return None;
    }
    let parse = |b: Option<&[u8]>| b.and_then(conversation_value).unwrap_or(Value::Null);
    Some(dsip_messaging::checks::check_conversation_update(&parse(before), &parse(after)))
}

/// The proposals of a staged commit as the pinned `commit-form` takes them
/// ([`dsip_messaging::checks::check_commit_form`]): `[{type, changes?}]`. `changes` names the extensions of the group's
/// context, `before` as it is without the commit, that a `group-context-extensions` adds, removes or alters:
/// `dsip-conversation`, or another by its type.
///
/// Spec: M§6.5 rule 2 (2.0, spec-gap 261).
pub fn commit_proposals(before: &GroupContext, staged: &StagedCommit) -> Vec<Value> {
    let name = |e: &Extension| match e {
        Extension::Unknown(EXT_DSIP_CONVERSATION, _) => "dsip-conversation".to_string(),
        other => format!("{:?}", other.extension_type()),
    };
    let (old, new): (Vec<&Extension>, Vec<&Extension>) = (before.extensions().iter().collect(), staged.group_context().extensions().iter().collect());
    let changes: std::collections::BTreeSet<String> =
        old.iter().filter(|e| !new.contains(e)).chain(new.iter().filter(|e| !old.contains(e))).map(|e| name(e)).collect();
    staged.queued_proposals().map(|q| match proposal_type(q.proposal()) {
        "group-context-extensions" => json!({"type": "group-context-extensions", "changes": changes}),
        t => json!({"type": t}),
    }).collect()
}

/// The leaves of a group as the pinned `welcome-leaves` takes them ([`dsip_messaging::checks::check_welcome_leaves`]):
/// `[{identity, device, delegation}]`, `delegation` as [`leaf_standing_at`] says it stands.
///
/// Spec: M§6.2 (2.0, spec-gap 265).
pub fn welcome_leaves(group: &MlsGroup, ctx: &Context, kept: &KeptKeys) -> Vec<Value> {
    group.members().filter_map(|m| group.public_group().leaf(m.index)).map(|leaf| described_leaf(leaf, ctx, kept, false)).collect()
}

/// The per-epoch activity key.
///
/// Spec: M§11.1 — `MLS-Exporter("dsip activity", group_id, 32)`.
pub fn activity_key<P: OpenMlsProvider>(group: &MlsGroup, provider: &P) -> Result<[u8; 32], MlsError> {
    let k = group
        .export_secret(provider.crypto(), ACTIVITY_EXPORTER_LABEL, group.group_id().as_slice(), 32)
        .map_err(err("export activity key"))?;
    k.try_into().map_err(|_| MlsError("exporter length".into()))
}

/// Epoch and group id read from a serialized MLS protocol message's cleartext header — what a hub
/// observes on any deposit (M§6.5).
pub fn message_header(bytes: &[u8]) -> Result<(Vec<u8>, u64, bool), MlsError> {
    let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(err("message bytes"))?;
    let pm = msg.try_into_protocol_message().map_err(err("protocol message"))?;
    let handshake = matches!(pm, ProtocolMessage::PublicMessage(_));
    Ok((pm.group_id().as_slice().to_vec(), pm.epoch().as_u64(), handshake))
}

/// The form of a serialized MLS message, read from its cleartext framing: its wire format (`public` for a
/// PublicMessage, `private` for a PrivateMessage) and what it holds (`proposal`, `commit` or `application`). `None` for
/// bytes that are not one of the two (a Welcome, a GroupInfo, a KeyPackage, or nothing MLS). These are the `wire` and
/// `content` of the pinned `item-form` ([`dsip_messaging::checks::check_item_form`]).
///
/// Spec: M§6.4 (2.0, spec-gap 223).
pub fn item_form(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    let msg = MlsMessageIn::tls_deserialize_exact(bytes).ok()?;
    let pm = msg.try_into_protocol_message().ok()?;
    let content = match pm.content_type() {
        ContentType::Application => "application",
        ContentType::Proposal => "proposal",
        ContentType::Commit => "commit",
    };
    Some((if matches!(pm, ProtocolMessage::PublicMessage(_)) { "public" } else { "private" }, content))
}

/// A proposal that came on its own, as the pinned `standalone-proposal` takes it
/// ([`dsip_messaging::checks::check_standalone_proposal`]): `{proposer, type, target?}`. `proposer` is the leaf it was
/// sent from, `{identity, device}` (`null` when the sender is not a member), `type` the proposal's kind (`remove`,
/// `add`, `update`, `psk`, `reinit`, `external-init`, `group-context-extensions`, or `other`) and `target` the leaf a
/// Remove names. A leaf's `identity` is its delegation's subject, whether or not the delegation is still live.
///
/// Spec: M§6.5 rule 2, M§7.3 (2.0, spec-gap 224).
pub fn describe_proposal(group: &PublicGroup, proposal: &QueuedProposal) -> Value {
    let leaf = |i: LeafNodeIndex| {
        group.leaf(i).map(|l| {
            let device = BasicCredential::try_from(l.credential().clone()).map(|b| String::from_utf8_lossy(b.identity()).into_owned()).unwrap_or_default();
            json!({"identity": leaf_node_subject(l), "device": device})
        })
    };
    let proposer = match proposal.sender() {
        Sender::Member(i) => leaf(*i),
        _ => None,
    };
    let target = match proposal.proposal() {
        Proposal::Remove(r) => leaf(r.removed()),
        _ => None,
    };
    json!({"proposer": proposer, "type": proposal_type(proposal.proposal()), "target": target})
}

/// The kind of a proposal, as the pinned `standalone-proposal` and `commit-form` name it; `other` for one they do not.
fn proposal_type(proposal: &Proposal) -> &'static str {
    match proposal {
        Proposal::Remove(_) => "remove",
        Proposal::Add(_) => "add",
        Proposal::Update(_) => "update",
        Proposal::PreSharedKey(_) => "psk",
        Proposal::ReInit(_) => "reinit",
        Proposal::ExternalInit(_) => "external-init",
        Proposal::GroupContextExtensions(_) => "group-context-extensions",
        _ => "other",
    }
}

/// The tree of a group by leaf index: `{identity, device}` per leaf, `null` for a blank one. `device` is the leaf's
/// credential and `identity` its delegation's subject (`null` when the leaf names none), whether or not the delegation
/// is still live. These are the `leaves` and `previous_leaves` of the pinned `epoch-sender`
/// ([`dsip_messaging::checks::epoch_sender`]).
///
/// Spec: M§6.5 rule 3 (2.0, spec-gap 223) — a device keeps the leaves of the epoch before while it takes that epoch's
/// application messages.
pub fn tree_leaves(group: &MlsGroup) -> Vec<Value> {
    let mut out = vec![];
    for m in group.members() {
        let i = m.index.usize();
        if out.len() <= i {
            out.resize(i + 1, Value::Null);
        }
        let Some(leaf) = group.public_group().leaf(m.index) else { continue };
        let device = BasicCredential::try_from(leaf.credential().clone()).map(|b| String::from_utf8_lossy(b.identity()).into_owned()).unwrap_or_default();
        out[i] = json!({"identity": leaf_node_subject(leaf), "device": device});
    }
    out
}

/// SHA-256 hex of MLS bytes: the digest the hub uses for idempotent re-deposit (M§9.3).
pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The hub's public view of one group: validates commits without any group secret.
///
/// Spec: M§6.5 — the hub tracks the epoch and public tree from accepted commits and validates each
/// commit (framing signature by a member leaf, credentials per M§6.2) before sequencing it.
pub struct HubView {
    group: PublicGroup,
    /// The leaf that signed the GroupInfo the view was made from; `None` for a loaded view.
    signer: Option<u32>,
    crypto: openmls_rust_crypto::RustCrypto,
    storage: openmls_rust_crypto::MemoryStorage,
}

impl HubView {
    /// Start tracking a group from a GroupInfo that carries the ratchet tree extension.
    pub fn from_group_info(group_info: &[u8]) -> Result<HubView, MlsError> {
        HubView::from_group_info_with_tree(group_info, None)
    }

    /// As [`HubView::from_group_info`], for a GroupInfo whose ratchet tree came apart from it: `tree` is the blob its
    /// deposit's `ratchet_tree_blob` names, already checked against that reference's `sha256` and `size`, and used
    /// when the GroupInfo carries no tree of its own. MLS checks it against the tree hash the GroupInfo signs.
    ///
    /// Spec: M§6.4 (2.0, spec-gap 209), M§6.5 rule 6.
    pub fn from_group_info_with_tree(group_info: &[u8], tree: Option<&[u8]>) -> Result<HubView, MlsError> {
        let (crypto, storage) = (openmls_rust_crypto::RustCrypto::default(), openmls_rust_crypto::MemoryStorage::default());
        let msg = MlsMessageIn::tls_deserialize_exact(group_info).map_err(err("group info bytes"))?;
        let MlsMessageBodyIn::GroupInfo(gi) = msg.extract() else { return Err(MlsError("not a group info".into())) };
        let tree = match (gi.extensions().ratchet_tree(), tree) {
            (Some(t), _) => t.ratchet_tree().clone(),
            (None, Some(bytes)) => tree_in(bytes)?,
            (None, None) => return Err(MlsError("group info without ratchet tree".into())),
        };
        let (group, gi) = PublicGroup::from_external(&crypto, &storage, tree, gi, ProposalStore::new()).map_err(err("public group"))?;
        // GroupInfo ends `… signer (uint32) ‖ signature<V>` (RFC 9420 §12.4.3). Impl: read from the object MLS verified,
        // written out again, never from the bytes it came as
        let bytes = gi.tls_serialize_detached().map_err(err("group info"))?;
        let signature = gi.signature().tls_serialize_detached().map_err(err("group info signature"))?;
        let signer = bytes.strip_suffix(signature.as_slice()).and_then(|b| b.last_chunk::<4>()).map(|b| u32::from_be_bytes(*b));
        Ok(HubView { group, signer, crypto, storage })
    }

    /// The tree this view holds, as [`ratchet_tree`] gives a member's: what a GroupInfo of the view's epoch made
    /// without the `ratchet_tree` extension needs.
    ///
    /// Spec: M§6.4 (2.0, spec-gap 209).
    pub fn ratchet_tree(&self) -> Result<Vec<u8>, MlsError> {
        tree_out(&self.group.export_ratchet_tree())
    }

    /// The view's MLS storage as bytes, to be written wherever the hub keeps its state.
    ///
    /// Impl (spec-gap 59): the public group lives in an in-memory OpenMLS store whose every record is copied out; a
    /// restarted hub reloads it with [`HubView::load`] and validates the next commit against the same tree and epoch.
    pub fn save(&self) -> Vec<u8> {
        let values = self.storage.values.read().map(|v| v.clone()).unwrap_or_default();
        let mut records: Vec<(String, String)> = values.iter().map(|(k, v)| (hex::encode(k), hex::encode(v))).collect();
        records.sort();
        serde_json::to_vec(&json!({"group_id": hex::encode(self.group.group_id().as_slice()), "records": records}))
            .unwrap_or_default()
    }

    /// A view restored from [`HubView::save`].
    pub fn load(bytes: &[u8]) -> Result<HubView, MlsError> {
        let v: Value = serde_json::from_slice(bytes).map_err(err("hub view bytes"))?;
        let unhex = |x: &Value| hex::decode(x.as_str().unwrap_or("")).map_err(err("hub view hex"));
        let mut values = std::collections::HashMap::new();
        for rec in v["records"].as_array().into_iter().flatten() {
            values.insert(unhex(&rec[0])?, unhex(&rec[1])?);
        }
        let storage = openmls_rust_crypto::MemoryStorage::default();
        *storage.values.write().map_err(|_| MlsError("hub view storage lock".into()))? = values;
        let group_id = GroupId::from_slice(&unhex(&v["group_id"])?);
        let group = PublicGroup::load(&storage, &group_id)
            .map_err(err("load public group"))?
            .ok_or_else(|| MlsError("no public group in the saved view".into()))?;
        Ok(HubView { group, signer: None, crypto: openmls_rust_crypto::RustCrypto::default(), storage })
    }

    /// The device whose leaf signed the GroupInfo this view was made from
    /// ([`HubView::from_group_info_with_tree`], which had MLS verify the signature against that leaf): its DID, when
    /// the leaf authenticates (M§6.2). `None` for a view that was loaded, or a leaf that does not authenticate.
    ///
    /// Spec: M§6.5 rule 1 (2.0, spec-gap 221) — a GroupInfo's signer is a leaf of the group that authenticates.
    pub fn group_info_signer(&self, ctx: &Context) -> Option<String> {
        let leaf = self.group.leaf(LeafNodeIndex::new(self.signer?))?;
        authenticate_leaf_node(leaf, ctx).ok().map(|who| who.device)
    }

    /// The MLS group id.
    pub fn group_id(&self) -> &[u8] {
        self.group.group_id().as_slice()
    }

    /// Whether `other` is a view of the same state of the group: the same tree hash and the same confirmed transcript
    /// hash.
    ///
    /// Spec: M§6.5 rule 1 (2.0, spec-gap 221) — the GroupInfo a hub keeps has the tree hash and the confirmed
    /// transcript hash of the hub's view.
    pub fn same_state(&self, other: &HubView) -> bool {
        let (a, b) = (self.group.group_context(), other.group.group_context());
        a.tree_hash() == b.tree_hash() && a.confirmed_transcript_hash() == b.confirmed_transcript_hash()
    }

    /// The group's `dsip_conversation` value, as JSON (M§6.3): its kind and its hub.
    pub fn conversation(&self) -> Option<Value> {
        let ext = self.group.group_context().extensions().unknown(EXT_DSIP_CONVERSATION)?;
        conversation_value(&ext.0)
    }

    /// The identities whose DID documents this hub needs before it judges the commit `bytes`, and does not hold; none for
    /// what is no commit of the group. Nothing of it is kept.
    ///
    /// Spec: M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269) — the hub asks for them first.
    pub fn documents_wanted(&self, bytes: &[u8], ctx: &Context) -> Vec<String> {
        let Ok(msg) = MlsMessageIn::tls_deserialize_exact(bytes) else { return vec![] };
        let Some(processed) = msg.try_into_protocol_message().ok().and_then(|pm| self.group.process_message(&self.crypto, pm).ok()) else { return vec![] };
        let sender = match processed.sender() {
            Sender::Member(i) => Some(*i),
            _ => None,
        };
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else { return vec![] };
        match sender {
            Some(i) => unresolved_in_commit(&commit_leaves(&self.group, &staged, i, ctx, &KeptKeys::new(), "hub")),
            None => unresolved(external_joiner(&staged, ctx).iter()),
        }
    }

    /// The identities of this view's leaves whose DID documents are not held.
    ///
    /// Spec: M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269).
    pub fn unresolved(&self, ctx: &Context) -> Vec<String> {
        let leaves: Vec<Value> = self.group.members().filter_map(|m| self.group.leaf(m.index)).map(|l| described_leaf(l, ctx, &KeptKeys::new(), false)).collect();
        unresolved(&leaves)
    }

    /// The current epoch.
    pub fn epoch(&self) -> u64 {
        self.group.group_context().epoch().as_u64()
    }

    /// The group roster as the hub state machine's `context.roster`: identity → device DIDs.
    ///
    /// Spec: M§6.5 — the hub derives member identities from leaf credentials (M§6.2).
    pub fn roster(&self, ctx: &Context) -> Result<Value, MlsError> {
        let mut roster: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
        for m in self.group.members() {
            let leaf = self.group.leaf(m.index).ok_or_else(|| MlsError("missing leaf".into()))?;
            let who = authenticate_leaf_node(leaf, ctx).map_err(|c| MlsError(format!("leaf {}: {c}", m.index.u32())))?;
            roster.entry(who.identity).or_default().push(who.device);
        }
        Ok(json!(roster))
    }

    /// Validate a commit and describe it as the hub state machine's `deposit.commit` (M§6.5, M§7.3, M§7.4):
    /// `{adds: [{identity, device}], removes: [{identity, device, delegation_valid}], valid, external, moves_to?}`.
    /// One with a leaf whose DID document is not held has the `code` `commit-leaf-unresolved` ([`HubView::documents_wanted`]).
    /// A commit that fails MLS validation, leaf authentication or the pinned `commit-leaves` (then with its `code`) is
    /// `valid: false`; a valid one is merged. A valid
    /// standalone proposal is stored for the commit that covers it and described as
    /// `{proposal: true, valid: true, type, target}` ([`describe_proposal`]).
    pub fn observe_commit(&mut self, bytes: &[u8], ctx: &Context) -> Result<Value, MlsError> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(err("commit bytes"))?;
        let pm = msg.try_into_protocol_message().map_err(err("protocol message"))?;
        let processed = match self.group.process_message(&self.crypto, pm) {
            Ok(p) => p,
            Err(_) => return Ok(json!({"adds": [], "removes": [], "valid": false})),
        };
        let external = !matches!(processed.sender(), Sender::Member(_));
        let committer = match processed.sender() {
            Sender::Member(i) => Some(*i),
            _ => None,
        };
        let staged = match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => staged,
            ProcessedMessageContent::ProposalMessage(qp) => {
                // M§7.3 "Leaving" (spec-gap 125): a standalone proposal is kept, so the commit that covers it by
                // reference validates; it is not a commit, and the hub sequences it as one (no `adds`)
                // M§6.5 rule 2 (2.0, spec-gap 224): what it is and the leaf it names, for the hub's `standalone-proposal`
                let described = describe_proposal(&self.group, &qp);
                self.group.add_proposal(&self.storage, *qp).map_err(err("store proposal"))?;
                return Ok(json!({"proposal": true, "valid": true, "type": described["type"], "target": described["target"]}));
            }
            _ => return Err(MlsError("not a commit".into())),
        };
        let before = self.group.group_context().extensions().unknown(EXT_DSIP_CONVERSATION).map(|u| u.0.clone());
        let mut moves_to = None;
        if let Some(update) = conversation_update(before.as_deref(), &staged) {
            // M§7.4, spec-gap 60: only the hub may change; a commit rewriting anything else is not ordered
            if update["verdict"] != "accept" {
                return Ok(json!({"adds": [], "removes": [], "valid": false}));
            }
            moves_to = update["effective"]["moves_to"].as_str().map(String::from);
        }
        if let Some(sender) = committer {
            // M§6.2 (2.0, spec-gap 222): every leaf a member's commit brings validates, a leaf is replaced only by
            // one of the same device and identity, and the commit comes from a leaf whose delegation is live, or
            // does nothing but replace that leaf with a live one; a commit that fails is not ordered
            let described = commit_leaves(&self.group, &staged, sender, ctx, &KeptKeys::new(), "hub");
            let v = dsip_messaging::checks::check_commit_leaves(&described);
            if v["verdict"] != "accept" {
                return Ok(json!({"adds": [], "removes": [], "valid": false, "code": v["code"]}));
            }
        } else if external_joiner(&staged, ctx).is_some_and(|l| l["delegation"] == "unresolved") {
            return Ok(json!({"adds": [], "removes": [], "valid": false, "code": "commit-leaf-unresolved"})); // spec-gap 269
        }
        let mut adds = vec![];
        if external {
            // M§6.8: an external joiner is the commit's own path leaf, not an Add proposal
            let joiner = staged.update_path_leaf_node().ok_or_else(|| MlsError("external commit without a path".into()))?;
            match authenticate_leaf_node(joiner, ctx) {
                Ok(who) => adds.push(json!({"identity": who.identity, "device": who.device})),
                Err(_) => return Ok(json!({"adds": [], "removes": [], "valid": false})),
            }
        }
        for add in staged.add_proposals() {
            match authenticate_leaf_node(add.add_proposal().key_package().leaf_node(), ctx) {
                Ok(who) => adds.push(json!({"identity": who.identity, "device": who.device})),
                Err(_) => return Ok(json!({"adds": [], "removes": [], "valid": false})),
            }
        }
        let mut removes = vec![];
        for rm in staged.remove_proposals() {
            let index = rm.remove_proposal().removed();
            let Some(leaf) = self.group.leaf(index) else { continue };
            let identity = BasicCredential::try_from(leaf.credential().clone()).map(|b| b.identity().to_vec()).unwrap_or_default();
            match authenticate_leaf_node(leaf, ctx) {
                Ok(who) => removes.push(json!({"identity": who.identity, "device": who.device})),
                Err(_) => {
                    let device = String::from_utf8_lossy(&identity).into_owned();
                    // An external joiner replacing its own stale leaf (MLS resync) is that leaf's identity (spec-gap 62)
                    let own = adds.first().filter(|j| external && j["device"] == json!(device)).map(|j| j["identity"].clone());
                    // M§7.3: a member whose delegation ran out is removed whole as any other, that leaf with the rest
                    let whose = own.unwrap_or_else(|| json!(leaf_node_subject(leaf).unwrap_or_default()));
                    removes.push(json!({"identity": whose, "device": device, "delegation_valid": false}))
                }
            }
        }
        // M§6.5 rule 2 (2.0, spec-gap 261): what the commit carries, for the hub's `commit-form`
        let proposals = commit_proposals(self.group.group_context(), &staged);
        self.group.merge_commit(&self.storage, *staged).map_err(err("merge commit"))?;
        let mut out = json!({"adds": adds, "removes": removes, "valid": true, "external": external, "proposals": proposals});
        if let Some(to) = moves_to {
            out["moves_to"] = json!(to);
        }
        Ok(out)
    }
}
