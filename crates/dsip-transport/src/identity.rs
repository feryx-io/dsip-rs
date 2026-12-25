//! On-disk identity: controller key, device key, the device delegation, and an optional key agreement key the
//! identity delegated (`key-agreement.json`).
//!
//! Spec: §7.2 (`did:dsip`, the key record), §7.3 (identity vs device keys; key agreement delegation, spec-gap 179),
//! §7.4 (device delegation, `mls_key`). The controller key signs exactly one thing in Phase 1 — the delegation — and
//! never a session message; the device key signs everything on the wire.
//!
//! Impl: a key file (`controller.key`, `device.key`) holds the 128 bytes of [`KeyPair::secret`] as hex: the four
//! seeds the key is made of (Ed25519, ML-DSA-65, X-Wing, and the ML-DSA-44 MLS leaf key), whichever way the key was
//! made. How a holder keeps its keys is local; nothing on the wire depends on it.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use dsip_core::delegation::{issue, longest_expiry, renewal_due_at, MESSAGING_CAPABILITY};
use dsip_core::envelope::{encode_payload, sign_presenting, Envelope};
use dsip_core::keys::KeyPair;
use dsip_schema::own_key_agreement::{self, NotReplaced};
pub use dsip_schema::own_key_agreement::{Adopted, KeyAgreement};

use crate::error::{file, Error, Result};

/// Metadata written next to the keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityMeta {
    /// Controller DID.
    pub identity: String,
    /// Device DID.
    pub device: String,
    /// Display name (a claim; §18.2).
    pub display_name: String,
}

/// A loaded identity directory.
pub struct Identity {
    /// Directory.
    pub dir: PathBuf,
    /// The identity key (`did:dsip`), when this device holds it: the first device does; a device that joined holds
    /// only its own key, its delegation and the key agreement key (§7.3, decision 5 (a) of the app plan).
    pub controller: Option<KeyPair>,
    /// Device key (`did:dsip`).
    pub device: KeyPair,
    /// Delegation controller→device (signed by the controller).
    pub delegation: Envelope,
    /// Metadata.
    pub meta: IdentityMeta,
    /// The key agreement key the identity delegated, if it has one (§7.3, spec-gap 179): what is sealed to the
    /// identity opens with it, and a device holding it needs no identity key to open anything.
    pub key_agreement: Option<KeyAgreement>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.trim();
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, c) in s.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()?;
    }
    Some(out)
}

fn write(path: &Path, contents: impl AsRef<[u8]>) -> Result<()> {
    file(path, std::fs::write(path, contents))
}

/// A key file: readable by its owner alone (Unix; elsewhere the folder's own protection).
fn write_key(path: &Path, key: &KeyPair) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = file(path, std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path))?;
        // an existing file keeps its mode through `open`: set it
        file(path, f.set_permissions(std::fs::Permissions::from_mode(0o600)))?;
        file(path, f.write_all(hex(&key.secret()).as_bytes()))
    }
    #[cfg(not(unix))]
    write(path, hex(&key.secret()))
}

impl Identity {
    /// Create a new identity directory with fresh keys and a delegation that lasts D-Delegation, 30 days, the longest
    /// (§7.4 "Lifetime", 2.0, spec-gap 231); [`Identity::renew_delegation`] renews it.
    pub fn init(dir: &Path, display_name: &str, fixture: Option<&str>, controller_from: Option<&Path>) -> Result<Identity> {
        Identity::init_with(dir, display_name, fixture, controller_from, &[])
    }

    /// As [`Identity::init`], delegating `extra` capabilities as well (e.g. `dsip.record`, Recording Profile C§1).
    pub fn init_with(dir: &Path, display_name: &str, fixture: Option<&str>, controller_from: Option<&Path>, extra: &[String]) -> Result<Identity> {
        file(dir, std::fs::create_dir_all(dir))?;
        let (controller, device) = match (fixture, controller_from) {
            // A second device of an existing identity: reuse its controller, mint a new device key.
            (_, Some(src)) => (Identity::load(src)?.identity_key()?.clone(), KeyPair::generate()),
            (Some(f), None) => (KeyPair::from_fixture_name(f), KeyPair::from_fixture_name(&format!("{f}-phone"))),
            (None, None) => (KeyPair::generate(), KeyPair::generate()),
        };
        let now = crate::now_s();
        // §7.4: the delegation grants `dsip.messaging`, so it names the device's MLS leaf key
        let delegation = issue(
            &controller,
            &controller.kid(),
            &controller.did(),
            &device.did(),
            &["dsip.signaling", "dsip.media.interactive", "dsip.messaging"]
                .iter()
                .copied()
                .chain(extra.iter().map(String::as_str))
                .collect::<Vec<_>>(),
            Some(&device.mls_public()),
            now - 60,
            longest_expiry(now - 60),
        );
        let meta = IdentityMeta { identity: controller.did(), device: device.did(), display_name: display_name.into() };
        write_key(&dir.join("controller.key"), &controller)?;
        write_key(&dir.join("device.key"), &device)?;
        write(&dir.join("delegation.json"), delegation.frame())?;
        write(&dir.join("identity.json"), serde_json::to_string_pretty(&meta)?)?;
        Ok(Identity { dir: dir.to_path_buf(), controller: Some(controller), device, delegation, meta, key_agreement: None })
    }

    /// The identity key, or [`Error::NoIdentityKey`] on a device that joined without it.
    pub fn identity_key(&self) -> Result<&KeyPair> {
        self.controller.as_ref().ok_or(Error::NoIdentityKey)
    }

    /// The identity's delegation of `device` (another device joining it, §7.4), with the capabilities this device's own
    /// delegation grants, for D-Delegation (30 days, the longest; 2.0, spec-gap 231): signed by the identity key, so
    /// only a device holding it gives one, and gives the next before this one runs out (a device that joined cannot
    /// renew its own). `mls_key`
    /// is the joining device's ML-DSA-44 public key ([`KeyPair::mls_public`]), which it gives with its DID when it
    /// asks to be delegated: a delegation granting `dsip.messaging` names it, and without it none is issued
    /// ([`Error::NoMlsKey`]).
    ///
    /// Spec: §7.4 (2.0, spec-gap 203).
    pub fn delegate_device(&self, device: &str, mls_key: Option<&[u8]>, now: i64) -> Result<Envelope> {
        let key = self.identity_key()?;
        let caps = self.capabilities();
        let caps_ref: Vec<&str> = caps.iter().map(String::as_str).collect();
        if caps_ref.contains(&MESSAGING_CAPABILITY) && mls_key.is_none_or(|k| k.len() != dsip_core::delegation::MLS_KEY_LEN) {
            return Err(Error::NoMlsKey);
        }
        Ok(issue(key, &self.identity_kid(), &self.meta.identity, device, &caps_ref, mls_key, now - 60, longest_expiry(now - 60)))
    }

    /// The key records this device presents with what it signs (§7.2), unpadded base64url: its identity's, as the
    /// delegation's own header presents it (a `did:dsip` identity's), then its own. What a peer that is told of this
    /// device some other way than an envelope from it needs to verify it and to seal to its identity.
    pub fn key_records(&self) -> Vec<String> {
        let presented = dsip_core::b64::decode(&self.delegation.protected)
            .and_then(|raw| dsip_core::envelope::ProtectedHeader::parse(&raw).ok())
            .map(|h| h.key_records())
            .unwrap_or_default();
        presented.get_b64(&self.meta.identity).into_iter().chain([self.device.record_b64()]).collect()
    }

    /// The capabilities this device's delegation grants (its payload is our own, already trusted).
    fn capabilities(&self) -> Vec<String> {
        use base64::Engine as _;
        let payload: serde_json::Value = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&self.delegation.payload)
            .ok()
            .and_then(|b: Vec<u8>| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        payload["capabilities"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect()
    }

    /// A device joining `identity` (§7.4): its own key `device`, the identity's delegation of it, and the identity's
    /// key agreement key, kept in `dir`. It holds no identity key: it opens what is sealed to the identity with the key
    /// agreement key (§7.3), and signs as its device. The delegation must name `device` and be the identity's.
    ///
    /// Spec: §7.3, §7.4.
    pub fn join(dir: &Path, identity: &str, display_name: &str, device: KeyPair, delegation: Envelope, key_agreement: KeyAgreement) -> Result<Identity> {
        use base64::Engine as _;
        let p: serde_json::Value = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&delegation.payload)
            .ok()
            .and_then(|b: Vec<u8>| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        if p["subject"] != identity || p["device"] != device.did().as_str() {
            return Err(Error::Envelope(Some(dsip_core::RejectCode::DelegationInvalid)));
        }
        file(dir, std::fs::create_dir_all(dir))?;
        let meta = IdentityMeta { identity: identity.into(), device: device.did(), display_name: display_name.into() };
        write_key(&dir.join("device.key"), &device)?;
        write(&dir.join("delegation.json"), delegation.frame())?;
        write(&dir.join("identity.json"), serde_json::to_string_pretty(&meta)?)?;
        let mut id = Identity { dir: dir.to_path_buf(), controller: None, device, delegation, meta, key_agreement: None };
        id.keep_key_agreement(key_agreement)?;
        Ok(id)
    }

    /// `(issued_at, expires_at)` of this device's delegation; `None` when it cannot be read.
    ///
    /// Spec: §7.4.
    pub fn delegation_times(&self) -> Option<(i64, i64)> {
        dsip_core::delegation::times(&self.delegation)
    }

    /// When this device's delegation is due for renewal: at half its lifetime. A delegation whose times cannot be read
    /// is due now.
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — renewing at half its lifetime is RECOMMENDED.
    pub fn delegation_renewal_due_at(&self) -> i64 {
        self.delegation_times().map(|(issued, expires)| renewal_due_at(issued, expires)).unwrap_or(i64::MIN)
    }

    /// Renew this device's own delegation when it is due at `now` ([`Identity::delegation_renewal_due_at`]), or when it
    /// lasts longer than D-Delegation (one issued before the bound, which verifiers now refuse): the same
    /// capabilities, issued at `now` − 60 for D-Delegation, signed by the identity key, written to `delegation.json`
    /// and held. Returns the new delegation, or `None` when none was due. A device that joined without the identity
    /// key cannot renew its own ([`Error::NoIdentityKey`], whether or not one is due): it needs a new delegation from
    /// a device that holds the key ([`Identity::delegate_device`], then [`Identity::adopt_delegation`]).
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — a device that holds its identity's controller key renews its own.
    /// Impl: whoever holds this identity re-publishes what carries the delegation (its `hello`, its hint's credential
    /// bundle, its MLS leaves); `dsip_transport::Agent::renew_delegation` and the `dsip-messenger` facade do.
    pub fn renew_delegation(&mut self, now: i64) -> Result<Option<Envelope>> {
        let key = self.identity_key()?.clone();
        let over = self.delegation_times().is_some_and(|(issued, expires)| expires > longest_expiry(issued));
        if !over && now < self.delegation_renewal_due_at() {
            return Ok(None);
        }
        let caps = self.capabilities();
        let caps_ref: Vec<&str> = caps.iter().map(String::as_str).collect();
        let renewed = issue(&key, &self.identity_kid(), &self.meta.identity, &self.device.did(), &caps_ref, Some(&self.device.mls_public()), now - 60, longest_expiry(now - 60));
        write(&self.dir.join("delegation.json"), renewed.frame())?;
        self.delegation = renewed.clone();
        Ok(Some(renewed))
    }

    /// Hold `delegation`, a renewal of this device's delegation that a device holding the identity key issued
    /// ([`Identity::delegate_device`]), in place of the one held: it must name this identity and this device, and be
    /// issued later than the one held, whichever ends later. Written to `delegation.json`. The delegation held already
    /// is kept as it is.
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — a device that does not hold the controller key needs a renewal
    /// from one that does; M§12.3 "Receiving" (2.0, spec-gap 256) — the later `issued_at` decides, as it does for a
    /// revocation (§7.4).
    /// Impl: this keeps a renewal and does not verify it: the messaging device that took it from the personal group did
    /// (`dsip-messenger`'s `Ui::DelegationRenewed`), and a host that has one from elsewhere does.
    pub fn adopt_delegation(&mut self, delegation: Envelope) -> Result<()> {
        if delegation == self.delegation {
            return Ok(());
        }
        let names = dsip_core::delegation::names(&delegation);
        let later = match (dsip_core::delegation::times(&delegation), self.delegation_times()) {
            (Some((new, _)), Some((held, _))) => new > held,
            (Some(_), None) => true,
            _ => false,
        };
        if names != Some((self.meta.identity.clone(), self.device.did())) || !later {
            return Err(Error::Envelope(Some(dsip_core::RejectCode::DelegationInvalid)));
        }
        write(&self.dir.join("delegation.json"), delegation.frame())?;
        self.delegation = delegation;
        Ok(())
    }

    /// Keep `ka` in `key-agreement.json` (its owner's alone), and hold it.
    fn keep_key_agreement(&mut self, ka: KeyAgreement) -> Result<()> {
        let path = self.dir.join("key-agreement.json");
        file(&path, crate::files::write_atomically_private(&path, serde_json::to_string_pretty(&ka)?.as_bytes()))?;
        self.key_agreement = Some(ka);
        Ok(())
    }

    /// Re-home this identity on `did:web` `did`: its controller key becomes the document's `#key-1`, the delegation is
    /// re-signed with that subject and kid, and `did.json` is written for the domain to serve. `also_known_as` lists
    /// aliases the document claims, e.g. `tel:+15551234567` for a bound number (Number Attestation N§3.3).
    ///
    /// Spec: §7.2 (did:web), §7.4 (the delegation names the identity), §8.1 (the document is authoritative).
    pub fn rehome_did_web(&mut self, did: &str, also_known_as: &[String]) -> Result<()> {
        if !did.starts_with("did:web:") {
            return Err(Error::NotDidWeb(did.to_string()));
        }
        let key = self.identity_key()?.clone();
        let kid = format!("{did}#key-1");
        // Keep the capabilities the current delegation grants.
        let caps = self.capabilities();
        let now = crate::now_s();
        let caps_ref: Vec<&str> = caps.iter().map(String::as_str).collect();
        self.delegation = issue(&key, &kid, did, &self.device.did(), &caps_ref, Some(&self.device.mls_public()), now - 60, longest_expiry(now - 60));
        self.meta.identity = did.to_string();
        write(&self.dir.join("delegation.json"), self.delegation.frame())?;
        write(&self.dir.join("identity.json"), serde_json::to_string_pretty(&self.meta)?)?;
        // a key agreement delegation names its subject: the new identity's is issued under it, for the same key
        if let Some(secret) = self.key_agreement.as_ref().map(|k| k.secret) {
            self.issue_key_agreement(secret, now)?;
        }
        let doc = self.did_web_document(None, None, also_known_as)?;
        write(&self.dir.join("did.json"), serde_json::to_string_pretty(&doc)?)?;
        Ok(())
    }

    /// The DID document a `did:web` identity serves (§7.2): its identity key as `#key-1`, a `JsonWebKey` holding the
    /// composite key as an AKP JWK; its X-Wing key agreement key under `keyAgreement` (the delegated one when it holds
    /// one, §7.3, else the identity key's own), since a document's is authoritative and senders never take a
    /// `did:web`'s from a hint (§8.1); a `DSIPSignaling` service for `relay` (§13.2) and a `DSIPMailbox` service for
    /// `mailbox` (`(DID, URI)`, M§4.2) when given; and `also_known_as`.
    ///
    /// Spec: §7.2, §7.3, §8.1, §13.2, M§4.2, M§6.9.
    /// It names the identity key, so only a device holding it makes one ([`Error::NoIdentityKey`]).
    pub fn did_web_document(&self, relay: Option<&str>, mailbox: Option<(&str, &str)>, also_known_as: &[String]) -> Result<serde_json::Value> {
        let identity_key = self.identity_key()?;
        let did = self.meta.identity.as_str();
        let kid = format!("{did}#key-1");
        let ka = dsip_core::hpke::xwing_public(&self.key_agreement_secret().ok_or(Error::NoIdentityKey)?);
        let mut doc = serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"],
            "id": did,
            "verificationMethod": [{"id": kid, "type": "JsonWebKey", "controller": did,
                                    "publicKeyJwk": dsip_core::did::jwk_sig(identity_key.public())}],
            "authentication": [kid],
            "assertionMethod": [kid],
            "keyAgreement": [{"id": format!("{did}#key-agreement-1"), "type": "JsonWebKey", "controller": did,
                              "publicKeyJwk": dsip_core::did::jwk_ka(&ka)}],
        });
        let mut services = vec![];
        if let Some(uri) = relay {
            services.push(serde_json::json!({"id": format!("{did}#dsip"), "type": "DSIPSignaling",
                                             "serviceEndpoint": {"uri": uri, "bindings": ["ws/2.0"]}}));
        }
        if let Some((mailbox_did, uri)) = mailbox {
            services.push(serde_json::json!({"id": format!("{did}#dsip-mailbox"), "type": "DSIPMailbox",
                "serviceEndpoint": {"uri": uri, "bindings": ["ws/2.0"], "mailbox": mailbox_did, "priority": 0,
                                    "profiles": ["messaging/2.0"], "accepts": ["text", "audio"]}}));
        }
        if !services.is_empty() {
            doc["service"] = serde_json::json!(services);
        }
        if !also_known_as.is_empty() {
            doc["alsoKnownAs"] = serde_json::json!(also_known_as);
        }
        Ok(doc)
    }

    /// Load an identity directory.
    pub fn load(dir: &Path) -> Result<Identity> {
        let read = |n: &str| file(dir.join(n), std::fs::read_to_string(dir.join(n)));
        let key = |n: &str| unhex::<128>(&read(n)?).map(|s| KeyPair::from_secret(&s)).ok_or_else(|| Error::BadKey(dir.join(n)));
        // a device that joined has none (§7.3)
        let controller = if dir.join("controller.key").exists() { Some(key("controller.key")?) } else { None };
        let device = key("device.key")?;
        let delegation = Envelope::from_frame(&read("delegation.json")?)?;
        let meta: IdentityMeta = serde_json::from_str(&read("identity.json")?)?;
        let key_agreement = match std::fs::read_to_string(dir.join("key-agreement.json")) {
            Ok(text) => {
                Some(serde_json::from_str(&text)?)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(Error::File { path: dir.join("key-agreement.json"), source: e }),
        };
        Ok(Identity { dir: dir.to_path_buf(), controller, device, delegation, meta, key_agreement })
    }

    /// The `kid` the identity signs its own credentials with: its did:dsip's `#sig`, or `#key-1` of a did:web it
    /// moved to.
    fn identity_kid(&self) -> String {
        match &self.controller {
            Some(k) if self.meta.identity == k.did() => k.kid(),
            _ => format!("{}#key-1", self.meta.identity),
        }
    }

    /// The `n`th replacement key agreement secret of this identity (an X-Wing seed), derived from its identity key:
    /// HMAC-SHA256 keyed by the key's 128 secret bytes ([`KeyPair::secret`]) over `dsip key agreement secret v1` and
    /// `n` (4 bytes, big-endian). It is not the key record's own `#ka` secret, and every device holding the identity
    /// key derives the same one, so a second device restored from a backup opens what the first does; `n` moves on
    /// when a key is replaced.
    ///
    /// Spec: §7.3. Impl: how an identity's devices come to hold the key agreement secret is the identity's own matter
    /// (§7.3, M§6.9); deriving it keeps a backup of the identity key enough.
    pub fn derived_key_agreement_secret(&self, n: u32) -> Result<[u8; 32]> {
        use hmac::Mac;
        let mut m = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(&self.identity_key()?.secret()).expect("an HMAC key");
        m.update(b"dsip key agreement secret v1");
        m.update(&n.to_be_bytes());
        Ok(m.finalize().into_bytes().into())
    }

    /// Sign the identity's delegation naming the X-Wing key of the seed `secret` (a year, the longest, §7.3), and keep
    /// both in `key-agreement.json` (its owner's alone): what is sealed to the identity from then on opens with it. A
    /// key held already is replaced: its secret is kept to open what was sealed to it, the new delegation's `issued_at`
    /// is later than the one before, and a key that was replaced is not named again ([`Error::KeyAgreementReplaced`]).
    ///
    /// Spec: §7.3 "A sender never goes back" (2.0, spec-gap 236).
    ///
    /// Spec: §7.3 (spec-gap 179). Impl: the credential's own header presents no key record: it travels in a
    /// credential bundle, whose `keys` serve it (DHT Hints Profile §2.1), and a verifier that is given it elsewhere
    /// holds the identity's record already.
    pub fn issue_key_agreement(&mut self, secret: [u8; 32], now: i64) -> Result<()> {
        let made = own_key_agreement::issue(self.key_agreement.as_ref(), &self.meta.identity, self.identity_key()?, &self.identity_kid(), secret, now);
        self.keep_key_agreement(made.ok_or(Error::KeyAgreementReplaced)?)
    }
    /// Replace the identity's key agreement key with a new one, made at random, that none of `revoked` (device →
    /// `revoked_at`) is given: what is sealed to the identity from now on opens with it alone, and what was sealed
    /// before still opens with the keys kept. Kept in `key-agreement.json` before it returns. A device that is not a DID
    /// is refused ([`Error::NotADevice`]) and nothing changes.
    ///
    /// Spec: §7.3 "After a device is revoked" (2.0, spec-gap 236).
    /// Impl (DSIP spec-gap 236): random, not derived from the identity key as [`Identity::derived_key_agreement_secret`]
    /// is: a revoked device may hold the identity key, and would derive it. So a restore of the identity key alone does
    /// not bring it back; this file, or another device of the identity, does.
    pub fn replace_key_agreement(&mut self, revoked: &[(String, i64)], now: i64) -> Result<()> {
        let secret: [u8; 32] = rand::random();
        let made = own_key_agreement::replace(self.key_agreement.as_ref(), &self.meta.identity, self.identity_key()?, &self.identity_kid(), secret, revoked, now);
        self.keep_key_agreement(made.map_err(|e| match e {
            NotReplaced::KeyReplaced => Error::KeyAgreementReplaced,
            NotReplaced::NotADevice(d) => Error::NotADevice(d),
        })?)
    }

    /// Revoke `device`, one of this identity's: the signed `delegation-revocation` with `reason`, and a new key
    /// agreement key ([`Identity::replace_key_agreement`]) that is not given to it. The host publishes both, the new
    /// key's delegation in its hint and, for a `did:web`, in the document ([`Identity::publish_in`]).
    ///
    /// Spec: §7.4 "Revocation", §7.3 "After a device is revoked" (2.0, spec-gap 236).
    /// Impl (DSIP spec-gap 236): the key is replaced whatever the reason. After `lost` and `compromised` it MUST be
    /// ([`dsip_schema::key_agreement::must_replace_after`]) and after any other it SHOULD.
    pub fn revoke_device(&mut self, device: &str, reason: &str, now: i64) -> Result<Envelope> {
        if device == self.device.did() {
            return Err(Error::OwnDevice);
        }
        if !dsip_core::did::is_schema_did(device) {
            return Err(Error::NotADevice(device.to_string()));
        }
        let dsip = dsip_core::version::version_block(&dsip_core::version::Supported::all_known(), &[]);
        let id = dsip_core::ulid::Ulid::generate_at(now as u64 * 1000).to_string();
        let p = dsip_core::delegation::revocation_payload(dsip, &id, &self.meta.identity, device, now, reason, now);
        let revocation = sign_presenting(&encode_payload(&p), self.identity_key()?, &self.identity_kid(), vec![], self.identity_records());
        self.replace_key_agreement(&[(device.to_string(), now)], now)?;
        Ok(revocation)
    }

    /// The identity's key record, when it is a `did:dsip` whose key this device holds (§7.2).
    fn identity_records(&self) -> Vec<String> {
        self.controller.iter().filter(|c| c.did() == self.meta.identity).map(|c| c.record_b64()).collect()
    }

    /// Hold `new`, a key agreement key another device of this identity made and passed on: it becomes the current one
    /// when its delegation is the later, and otherwise is kept to open what was sealed to it
    /// ([`dsip_schema::own_key_agreement::adopt`]). On [`Adopted::Current`] the host gives it to its engine
    /// (`Agent::adopt_key_agreement` does both). When the current key was then made without knowing of a device another
    /// one revoked, [`KeyAgreement::is_due`] says so, and a device that holds the identity key replaces it once more
    /// ([`Identity::replace_key_agreement`]). However it came: in the personal group (`dsip-messaging-device`), or with
    /// a code that enrols this device again.
    ///
    /// Spec: M§12.4 "Receiving" (2.0, spec-gap 251).
    pub fn adopt_key_agreement(&mut self, new: KeyAgreement, resolver: &dyn dsip_core::did::Resolver, now: i64) -> Result<Adopted> {
        // the identity's key record: its own key's, or the one its delegation of this device presents
        let mut carried = own_key_agreement::presented_records(&self.delegation);
        for r in self.identity_records() {
            carried.insert_b64(&r);
        }
        let mut held = self.key_agreement.clone();
        let adopted = own_key_agreement::adopt(&mut held, new, &self.meta.identity, resolver, &carried, now).map_err(Error::KeyAgreementDelegation)?;
        if let Some(ka) = held {
            self.keep_key_agreement(ka)?;
        }
        Ok(adopted)
    }

    /// Put `revocation` and the identity's current key agreement key in `doc`, the document its `did:web` serves: for
    /// such an identity the document is where both are published, and everything else in it stays.
    ///
    /// Spec: §7.4, §7.3 "After a device is revoked" (2.0, spec-gap 236), §8.1.
    pub fn publish_in(&self, doc: &mut serde_json::Value, revocation: Option<&Envelope>) {
        let Some(secret) = self.key_agreement_secret() else { return };
        dsip_core::did::set_key_agreement(doc, &self.meta.identity, &dsip_core::hpke::xwing_public(&secret));
        if let Some(r) = revocation {
            dsip_core::did::add_revocation(doc, r);
        }
    }

    /// The identity's X-Wing key agreement secret (§7.3), a 32-byte seed: its delegated key's, else the identity
    /// key's own (the `#ka` of its key record, §7.2); none on a device with neither.
    pub fn key_agreement_secret(&self) -> Option<[u8; 32]> {
        match (&self.key_agreement, &self.controller) {
            (Some(k), _) => Some(k.secret),
            (None, Some(c)) => Some(c.ka_seed()),
            (None, None) => None,
        }
    }

    /// Every X-Wing secret what is sealed to the identity may open with: the delegated key's first, then those of the
    /// keys it replaced (what was sealed to them still opens; §7.3 "After a device is revoked"), then the key record's
    /// own `#ka`, which a sender that has not seen the delegation still seals to (only a device holding the identity
    /// key opens that).
    pub fn key_agreement_secrets(&self) -> Vec<[u8; 32]> {
        let own = self.controller.as_ref().map(|c| c.ka_seed());
        self.key_agreement.iter().flat_map(KeyAgreement::secrets).chain(own).collect()
    }
}

#[cfg(test)]
mod key_agreement_tests {
    use super::*;

    #[test]
    fn an_identity_issues_a_key_agreement_key_and_its_hint_carries_the_credential() {
        let dir = std::env::temp_dir().join(format!("dsip-identity-ka-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut id = Identity::init(&dir, "Ann", None, None).unwrap();
        let derived = id.identity_key().unwrap().ka_seed();
        assert_eq!(id.key_agreement_secrets(), vec![derived], "none issued: the key record's own key alone");

        let now = crate::now_s();
        let secret = id.derived_key_agreement_secret(0).unwrap();
        assert_ne!(secret, derived, "not the key record's own key agreement secret");
        assert_ne!(secret, id.derived_key_agreement_secret(1).unwrap(), "the next one differs");
        id.issue_key_agreement(secret, now).unwrap();
        let ka = id.key_agreement.clone().unwrap();
        assert_eq!(id.key_agreement_secret(), Some(ka.secret));
        assert_eq!(id.key_agreement_secrets(), vec![ka.secret, derived], "the delegated key first");

        // kept: loaded back as issued; the file its owner's alone
        let back = Identity::load(&dir).unwrap();
        assert_eq!(back.key_agreement.as_ref().map(|k| (k.secret, k.delegation.frame())), Some((ka.secret, ka.delegation.frame())));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join("key-agreement.json")).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // the credential verifies as the identity's (§7.3), naming the key
        let resolver = dsip_core::did::StaticResolver::default();
        let ctx = dsip_core::envelope::Context::new(now, &resolver);
        let cred: serde_json::Value = serde_json::from_str(&ka.delegation.frame()).unwrap();
        // it presents no key record of its own: a verifier holds the identity's, here from the device's delegation
        assert!(dsip_schema::key_agreement::verify(&cred, &ctx, Some(&id.meta.identity)).is_err());
        let mut holding = dsip_core::did::StaticResolver::default();
        holding.insert_record(id.identity_key().unwrap().record());
        let ctx = dsip_core::envelope::Context::new(now, &holding);
        let v = dsip_schema::key_agreement::verify(&cred, &ctx, Some(&id.meta.identity)).unwrap();
        assert_eq!(v.public, ka.public());

        // a device's hint whose bundle carries it passes a node's check (DHT Hints Profile §2.1, §4)
        let endpoints = [dsip_dht::record::Endpoint::signaling("wss://relay.example.com/dsip")];
        let hint = crate::hints::reachability_with(&id.meta.identity, &id.device, &id.delegation, &endpoints, now, 3600, Some(&ka.delegation));
        let bundle = hint.credentials.text.clone().into_bytes();
        assert!(bundle.len() <= dsip_dht::record::BUNDLE_MAX_BYTES, "the bundle is {} bytes", bundle.len());
        assert!(hint.frame().len() <= dsip_dht::record::HINT_MAX_BYTES, "the hint is {} bytes", hint.frame().len());
        let e = dsip_dht::record::evaluate_with(&hint.frame(), &ctx, None, &|name| (name == hint.credentials.name).then(|| bundle.clone()));
        assert!(e.verdict.ok(), "{:?}", e.verdict);
        let h = e.hint.unwrap();
        assert_eq!(h.key_agreement, Some(cred), "a reader takes the key agreement delegation from the bundle");
        assert_eq!(h.keys.len(), 2, "and the identity's and the device's key records");
        // without the bundle a node does not hold the hint
        assert_eq!(dsip_dht::record::evaluate(&hint.frame(), &ctx, None).verdict.code, Some(dsip_core::RejectCode::CredentialsMissing));
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_key_files_are_their_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("dsip-identity-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let made = Identity::init(&dir, "Ann", None, None).unwrap();
        for f in ["controller.key", "device.key"] {
            assert_eq!(std::fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777, 0o600, "{f}");
        }
        assert_eq!(Identity::load(&dir).unwrap().device.did(), made.device.did(), "and still read back");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_device_holding_the_identity_key_renews_its_delegation_at_half_its_lifetime() {
        // §7.4 "Lifetime" (2.0, spec-gap 231)
        let base = std::env::temp_dir().join(format!("dsip-identity-renew-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut id = Identity::init(&base.join("first"), "Ann", None, None).unwrap();
        let (issued, expires) = id.delegation_times().unwrap();
        assert_eq!(expires - issued, dsip_core::delegation::DELEGATION_MAX_LIFETIME_S, "issued for D-Delegation, 30 days");
        let half = issued + 15 * 86_400;
        assert_eq!(id.delegation_renewal_due_at(), half);
        let first = id.delegation.frame();
        // not before half its lifetime
        assert!(id.renew_delegation(issued + 60).unwrap().is_none());
        assert!(id.renew_delegation(half - 1).unwrap().is_none());
        assert_eq!(id.delegation.frame(), first);
        // at half: a new one, issued then for D-Delegation, with the capabilities and the MLS key of the one before
        let renewed = id.renew_delegation(half).unwrap().expect("due");
        assert_ne!(renewed.frame(), first);
        assert_eq!(id.delegation.frame(), renewed.frame(), "held");
        assert_eq!(id.delegation_times(), Some((half - 60, half - 60 + dsip_core::delegation::DELEGATION_MAX_LIFETIME_S)));
        assert_eq!(dsip_core::delegation::capabilities(&renewed), ["dsip.signaling", "dsip.media.interactive", "dsip.messaging"]);
        assert_eq!(dsip_core::delegation::mls_key(&renewed), Some(id.device.mls_public()));
        assert_eq!(Identity::load(&base.join("first")).unwrap().delegation.frame(), renewed.frame(), "and kept in delegation.json");
        // it verifies as the identity's of this device at that time
        let resolver = dsip_core::did::StaticResolver::default();
        let ctx = dsip_core::envelope::Context::new(half, &resolver);
        assert!(dsip_core::delegation::verify_delegation(&renewed, &id.meta.identity, &id.device.did(), &ctx).ok());
        // and is not renewed again until half of its own lifetime
        assert!(id.renew_delegation(half + 86_400).unwrap().is_none());
        assert!(id.renew_delegation(half + 15 * 86_400).unwrap().is_some());

        // one issued for longer than the bound (before the rule) is renewed at once
        let key = id.identity_key().unwrap().clone();
        let now = crate::now_s();
        id.delegation = issue(&key, &key.kid(), &id.meta.identity, &id.device.did(), &["dsip.signaling", "dsip.messaging"], Some(&id.device.mls_public()), now - 60, now + 365 * 86_400);
        let within = id.renew_delegation(now).unwrap().expect("over the bound: due");
        assert_eq!(dsip_core::delegation::times(&within), Some((now - 60, now - 60 + dsip_core::delegation::DELEGATION_MAX_LIFETIME_S)));
        assert_eq!(dsip_core::delegation::capabilities(&within), ["dsip.signaling", "dsip.messaging"]);

        // a device that joined holds no identity key: it cannot renew its own, and takes a renewal from one that does
        let device = KeyPair::generate();
        id.issue_key_agreement(id.derived_key_agreement_secret(0).unwrap(), now).unwrap();
        let given = id.delegate_device(&device.did(), Some(&device.mls_public()), now).unwrap();
        assert_eq!(dsip_core::delegation::times(&given).map(|(i, e)| e - i), Some(dsip_core::delegation::DELEGATION_MAX_LIFETIME_S));
        let mut joined = Identity::join(&base.join("second"), &id.meta.identity, "Ann", device.clone(), given.clone(), id.key_agreement.clone().unwrap()).unwrap();
        assert!(matches!(joined.renew_delegation(now + 20 * 86_400), Err(Error::NoIdentityKey)));
        assert_eq!(joined.delegation.frame(), given.frame());
        let next = id.delegate_device(&device.did(), Some(&device.mls_public()), now + 15 * 86_400).unwrap();
        joined.adopt_delegation(next.clone()).unwrap();
        assert_eq!(Identity::load(&base.join("second")).unwrap().delegation.frame(), next.frame());
        joined.adopt_delegation(next.clone()).expect("the one it holds");
        assert!(joined.adopt_delegation(given).is_err(), "not one issued before");
        // M§12.3 (2.0, spec-gap 256): the later `issued_at` decides, not the later end
        let at = now + 15 * 86_400 - 60;
        let of = |issued: i64, expires: i64| {
            let key = id.identity_key().unwrap();
            issue(key, &key.kid(), &id.meta.identity, &device.did(), &["dsip.signaling", "dsip.messaging"], Some(&device.mls_public()), issued, expires)
        };
        assert!(joined.adopt_delegation(of(at - 1, at + 86_400 * 29)).is_err() && joined.adopt_delegation(of(at, at + 86_400)).is_err(), "nor at the same time");
        let shorter = of(at + 1, at + 86_400);
        joined.adopt_delegation(shorter.clone()).expect("issued later, though it ends sooner");
        assert_eq!(joined.delegation.frame(), shorter.frame());
        let other = KeyPair::generate();
        assert!(joined.adopt_delegation(id.delegate_device(&other.did(), Some(&other.mls_public()), now + 16 * 86_400).unwrap()).is_err(), "nor another device's");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_did_web_document_names_the_relay_the_mailbox_and_the_delegated_key_agreement_key() {
        let dir = std::env::temp_dir().join(format!("dsip-identity-web-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut id = Identity::init(&dir, "Ann", None, None).unwrap();
        let secret = id.derived_key_agreement_secret(0).unwrap();
        id.issue_key_agreement(secret, crate::now_s()).unwrap();
        id.rehome_did_web("did:web:ann.example.com", &[]).unwrap();
        let ka = id.key_agreement.clone().unwrap();
        assert_eq!(ka.secret, secret, "the same key, re-issued for the new subject");
        let doc = id.did_web_document(Some("wss://relay.example.com/dsip"), Some(("did:web:mbx.example.com", "wss://mbx.example.com/dsip")), &[]).unwrap();
        let parsed: dsip_core::did::DidDocument = serde_json::from_value(doc).unwrap();
        assert_eq!(parsed.id, "did:web:ann.example.com");
        assert_eq!(parsed.signaling_uri().as_deref(), Some("wss://relay.example.com/dsip"));
        assert_eq!(parsed.xwing_key_agreement(), Some(ka.public()), "the delegated key, not the identity key's own");
        assert_eq!(parsed.signing_key("did:web:ann.example.com#key-1", "key-1").as_deref(), Some(id.identity_key().unwrap().public()));
        assert!(parsed.service.iter().any(|s| s.service_type == "DSIPMailbox"));
        // rehome wrote one too, with the key agreement key and no services
        let written: dsip_core::did::DidDocument = serde_json::from_str(&std::fs::read_to_string(dir.join("did.json")).unwrap()).unwrap();
        assert_eq!(written.xwing_key_agreement(), Some(ka.public()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_device_joins_without_the_identity_key_and_opens_with_the_key_agreement_key() {
        let base = std::env::temp_dir().join(format!("dsip-identity-join-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut first = Identity::init(&base.join("first"), "Ann", None, None).unwrap();
        let now = crate::now_s();
        first.issue_key_agreement(first.derived_key_agreement_secret(0).unwrap(), now).unwrap();

        // the new device makes its key; the first delegates it and hands over the key agreement key
        let device = KeyPair::generate();
        // §7.4: the new device gives its MLS key with its DID; without it no messaging delegation is issued
        assert!(matches!(first.delegate_device(&device.did(), None, now), Err(Error::NoMlsKey)));
        let delegation = first.delegate_device(&device.did(), Some(&device.mls_public()), now).unwrap();
        assert_eq!(dsip_core::delegation::mls_key(&delegation), Some(device.mls_public()));
        let ka = first.key_agreement.clone().unwrap();
        let joined = Identity::join(&base.join("second"), &first.meta.identity, "Ann", device.clone(), delegation.clone(), ka.clone()).unwrap();
        assert!(!base.join("second").join("controller.key").exists(), "no identity key on the new device");

        // loaded back: no identity key, the delegated key agreement key only
        let id = Identity::load(&base.join("second")).unwrap();
        assert!(id.controller.is_none());
        assert_eq!((id.meta.identity.as_str(), id.device.did()), (first.meta.identity.as_str(), device.did()));
        assert_eq!(id.key_agreement_secret(), Some(ka.secret));
        assert_eq!(id.key_agreement_secrets(), vec![ka.secret], "it opens only what is sealed to the delegated key");
        assert_eq!(joined.delegation.frame(), delegation.frame());
        // the delegation verifies as the identity's of this device (§7.4), with the first's capabilities
        let resolver = dsip_core::did::StaticResolver::default();
        let ctx = dsip_core::envelope::Context::new(now, &resolver);
        let ver = dsip_core::envelope::verify_raw(&delegation, &ctx, false).unwrap();
        assert_eq!((ver.signer_did.as_str(), ver.payload["device"].as_str()), (first.meta.identity.as_str(), Some(device.did().as_str())));
        assert_eq!(ver.payload["capabilities"], serde_json::json!(["dsip.signaling", "dsip.media.interactive", "dsip.messaging"]));

        // what needs the identity key, it cannot do
        let stranger = KeyPair::generate();
        assert!(matches!(id.delegate_device(&stranger.did(), Some(&stranger.mls_public()), now), Err(Error::NoIdentityKey)));
        assert!(matches!(id.derived_key_agreement_secret(0), Err(Error::NoIdentityKey)));
        let mut id = id;
        assert!(matches!(id.rehome_did_web("did:web:ann.example.com", &[]), Err(Error::NoIdentityKey)));
        // a delegation of another device is refused
        let other = first.delegate_device(&stranger.did(), Some(&stranger.mls_public()), now).unwrap();
        assert!(Identity::join(&base.join("third"), &first.meta.identity, "Ann", KeyPair::generate(), other, ka).is_err());
        std::fs::remove_dir_all(base).unwrap();
    }
}
