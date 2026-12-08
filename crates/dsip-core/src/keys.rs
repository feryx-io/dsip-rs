//! Key material: the composite signature `ML-DSA-65-Ed25519` and a DSIP key pair.
//!
//! Spec: §10.2 — `ML-DSA-65-Ed25519` is the one signature algorithm: the RFC 10073 composite of ML-DSA-65 and
//! Ed25519, both halves over `Prefix ‖ Label ‖ 0x00 ‖ SHA-512(M)`, the ML-DSA context being the label. §7.2 — a
//! `did:dsip` is the hash of a key record holding that signing key and an independent X-Wing key agreement key.
//! §7.3 separates identity controller keys from device keys, which is a matter of *which* key signs, not of key
//! type.

use std::sync::Arc;

use ed25519_dalek::{Signer, Verifier};
use ml_dsa::MlDsa65;
use sha2::{Digest, Sha256, Sha512};

use crate::{b64, did, hpke};

/// The `alg` of every DSIP-JOSE envelope.
///
/// Spec: §10.2.
pub const ALG: &str = "ML-DSA-65-Ed25519";

/// RFC 10073's signature prefix, 32 octets.
const SIG_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073's label for this pair, 30 octets; also the ML-DSA context.
const SIG_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// Length of an ML-DSA-65 public key.
const MLDSA_PUB: usize = 1952;
/// Length of an ML-DSA-65 signature.
const MLDSA_SIG: usize = 3309;
/// Length of the composite public key: ML-DSA-65 (1,952) then Ed25519 (32).
///
/// Spec: §10.2.
pub const SIG_PUB_LEN: usize = MLDSA_PUB + 32;
/// Length of the composite signature: ML-DSA-65 (3,309) then Ed25519 (64).
///
/// Spec: §10.2.
pub const SIG_LEN: usize = MLDSA_SIG + 64;

/// What both component algorithms sign: `Prefix ‖ Label ‖ 0x00 ‖ SHA-512(data)` (the application context is empty).
///
/// Spec: §10.2 (RFC 10073).
pub fn signed_message(data: &[u8]) -> Vec<u8> {
    [SIG_PREFIX, SIG_LABEL, &[0u8], Sha512::digest(data).as_slice()].concat()
}

/// Verify a composite signature: both halves verify, or it is invalid. Lengths are exact.
///
/// Spec: §10.2.
pub fn verify(public: &[u8], data: &[u8], sig: &[u8]) -> bool {
    if public.len() != SIG_PUB_LEN || sig.len() != SIG_LEN {
        return false;
    }
    let m = signed_message(data);
    let Ok(enc) = public[..MLDSA_PUB].try_into() else { return false };
    let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc);
    let Ok(s) = ml_dsa::Signature::<MlDsa65>::try_from(&sig[..MLDSA_SIG]) else { return false };
    let Ok(ed_pub) = <[u8; 32]>::try_from(&public[MLDSA_PUB..]) else { return false };
    let Ok(ek) = ed25519_dalek::VerifyingKey::from_bytes(&ed_pub) else { return false };
    let Ok(es) = ed25519_dalek::Signature::from_slice(&sig[MLDSA_SIG..]) else { return false };
    vk.verify_with_context(&m, SIG_LABEL, &s) && ek.verify(&m, &es).is_ok()
}

/// `N` bytes of OS randomness: keys, nonces and encapsulation seeds for callers that make no [`KeyPair`].
pub fn random<const N: usize>() -> [u8; N] {
    use rand::RngCore;
    let mut b = [0u8; N];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

/// The four 32-byte seeds a DSIP key pair is made of. Treat as secret.
///
/// Spec: §7.2 — the signing key and the key agreement key are independent; M§6.1 — the MLS leaf key is a third.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Seeds {
    /// Ed25519 seed.
    pub ed25519: [u8; 32],
    /// ML-DSA-65 seed (FIPS 204 `ξ`).
    pub ml_dsa: [u8; 32],
    /// X-Wing seed (the decapsulation key).
    pub x_wing: [u8; 32],
    /// ML-DSA-44 seed of the device's MLS leaf key (M§6.1); unused by an identity key.
    pub mls: [u8; 32],
}

impl Seeds {
    /// The seeds as 128 bytes, in the order of the fields (for storage).
    pub fn to_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        for (i, s) in [self.ed25519, self.ml_dsa, self.x_wing, self.mls].iter().enumerate() {
            out[i * 32..(i + 1) * 32].copy_from_slice(s);
        }
        out
    }

    /// The inverse of [`Seeds::to_bytes`].
    pub fn from_bytes(b: &[u8; 128]) -> Seeds {
        let s = |i: usize| -> [u8; 32] { b[i * 32..(i + 1) * 32].try_into().expect("32") };
        Seeds { ed25519: s(0), ml_dsa: s(1), x_wing: s(2), mls: s(3) }
    }
}

struct Inner {
    seeds: Seeds,
    ml_dsa: ml_dsa::SigningKey<MlDsa65>,
    ed25519: ed25519_dalek::SigningKey,
    public: Vec<u8>,
    ka_public: Vec<u8>,
    record: Vec<u8>,
    did: String,
}

/// A private DSIP key: the composite signing key, the X-Wing key agreement key, and the `did:dsip` of their key
/// record. Cheap to clone.
///
/// Spec: §7.2, §7.3, §10.2. Impl: `next`, the record's commitment to a successor, is 32 zero octets: 2.0 defines no
/// succession. Recovery keys (§7.6) are out of scope; they would be ordinary [`KeyPair`]s with a different role.
#[derive(Clone)]
pub struct KeyPair {
    inner: Arc<Inner>,
}

impl KeyPair {
    /// Generate a fresh key from OS randomness.
    pub fn generate() -> KeyPair {
        use rand::RngCore;
        let mut b = [0u8; 128];
        rand::thread_rng().fill_bytes(&mut b);
        KeyPair::from_seeds(Seeds::from_bytes(&b))
    }

    /// The key made of four given seeds.
    pub fn from_seeds(seeds: Seeds) -> KeyPair {
        let ml_dsa = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seeds.ml_dsa.into());
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&seeds.ed25519);
        let public = [ml_dsa.expanded_key().verifying_key().encode().as_slice(), ed25519.verifying_key().as_bytes()].concat();
        let ka_public = hpke::xwing_public(&seeds.x_wing);
        let record = did::key_record(&public, &ka_public, &did::NO_NEXT).expect("fixed lengths");
        let did = did::did_from_record(&record);
        KeyPair { inner: Arc::new(Inner { seeds, ml_dsa, ed25519, public, ka_public, record, did }) }
    }

    /// Deterministic key from one 32-byte seed.
    ///
    /// Impl: each of the four seeds is `SHA-256("dsip-key:" ‖ label ‖ ":" ‖ seed)`, the labels being `ed25519`,
    /// `ml-dsa`, `x-wing` and `mls`. How a holder derives its keys is local: nothing on the wire depends on it.
    pub fn from_seed(seed: [u8; 32]) -> KeyPair {
        let d = |label: &str| -> [u8; 32] { Sha256::digest([format!("dsip-key:{label}:").as_bytes(), &seed].concat()).into() };
        KeyPair::from_seeds(Seeds { ed25519: d("ed25519"), ml_dsa: d("ml-dsa"), x_wing: d("x-wing"), mls: d("mls") })
    }

    /// The vector-suite fixture derivation: the Ed25519 seed is SHA-256(`"dsip-vector:" + name`), and the ML-DSA-65,
    /// X-Wing and MLS seeds the same over the name with `:ml-dsa`, `:x-wing` and `:mls` appended.
    ///
    /// Spec: none (infrastructure) — see `impl/vectors/README.md` "Fixed fixtures".
    pub fn from_fixture_name(name: &str) -> KeyPair {
        let d = |suffix: &str| -> [u8; 32] { Sha256::digest(format!("dsip-vector:{name}{suffix}").as_bytes()).into() };
        KeyPair::from_seeds(Seeds { ed25519: d(""), ml_dsa: d(":ml-dsa"), x_wing: d(":x-wing"), mls: d(":mls") })
    }

    /// The four seeds (for storage). Treat as secret.
    pub fn seeds(&self) -> Seeds {
        self.inner.seeds
    }

    /// The seeds as 128 bytes (for storage); [`KeyPair::from_secret`] is the inverse. Treat as secret.
    pub fn secret(&self) -> [u8; 128] {
        self.inner.seeds.to_bytes()
    }

    /// The key stored by [`KeyPair::secret`].
    pub fn from_secret(secret: &[u8; 128]) -> KeyPair {
        KeyPair::from_seeds(Seeds::from_bytes(secret))
    }

    /// The seeds as 256 hex characters: the form a key is kept in ([`KeyPair::from_hex`] reads it). Treat as secret.
    ///
    /// Impl: every place this code keeps a private key (key files, an identity's JSON) keeps these 128 bytes, however
    /// the key was made; nothing on the wire depends on it.
    pub fn secret_hex(&self) -> String {
        self.secret().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A key from its kept form: the 256 hex characters of [`KeyPair::secret_hex`], or the 64 hex characters of one
    /// 32-byte seed, expanded as [`KeyPair::from_seed`] does (how a caller names a key it wants made from a seed).
    /// `None` for anything else.
    pub fn from_hex(text: &str) -> Option<KeyPair> {
        let text = text.trim();
        if !text.is_ascii() || (text.len() != 64 && text.len() != 256) {
            return None;
        }
        let bytes: Vec<u8> = (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()).collect::<Option<_>>()?;
        match bytes.len() {
            32 => Some(KeyPair::from_seed(bytes.try_into().expect("32"))),
            _ => Some(KeyPair::from_secret(&bytes.try_into().expect("128"))),
        }
    }

    /// The composite public signing key, 1,984 bytes.
    pub fn public(&self) -> &[u8] {
        &self.inner.public
    }

    /// The X-Wing encapsulation key, 1,216 bytes.
    ///
    /// Spec: §7.2, §10.4.
    pub fn ka_public(&self) -> &[u8] {
        &self.inner.ka_public
    }

    /// The X-Wing seed: what opens a value sealed to [`KeyPair::ka_public`]. Treat as secret.
    pub fn ka_seed(&self) -> [u8; 32] {
        self.inner.seeds.x_wing
    }

    /// The key record: `0x02 ‖ sig_pub ‖ ka_pub ‖ next`, 3,233 bytes.
    ///
    /// Spec: §7.2.
    pub fn record(&self) -> &[u8] {
        &self.inner.record
    }

    /// The key record as unpadded base64url, the form `dsip_keys` carries.
    ///
    /// Spec: §7.2.
    pub fn record_b64(&self) -> String {
        b64::encode(&self.inner.record)
    }

    /// The `did:dsip` of this key's record.
    pub fn did(&self) -> String {
        self.inner.did.clone()
    }

    /// The verification-method DID URL of the signing key: `<did>#sig`.
    ///
    /// Spec: §7.2.
    pub fn kid(&self) -> String {
        format!("{}#sig", self.inner.did)
    }

    /// The device's MLS leaf key: its ML-DSA-44 public key, 1,312 bytes, what a delegation's `mls_key` names.
    ///
    /// Spec: §7.4, M§6.1.
    pub fn mls_public(&self) -> Vec<u8> {
        ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&self.inner.seeds.mls.into()).expanded_key().verifying_key().encode().to_vec()
    }

    /// Sign with the MLS leaf key: a pure ML-DSA-44 signature (FIPS 204, empty context), 2,420 bytes, which is what
    /// the MLS suite's signature scheme is.
    ///
    /// Spec: M§6.1, M§6.2 — the leaf key signs MLS content and nothing else; the core signs nothing with it.
    /// Impl: FIPS 204's deterministic form, as [`KeyPair::sign`] uses.
    pub fn mls_sign(&self, data: &[u8]) -> Vec<u8> {
        let key = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&self.inner.seeds.mls.into());
        key.expanded_key().sign_deterministic(data, &[]).expect("an empty context").encode().to_vec()
    }

    /// The ML-DSA-44 seed of the MLS leaf key. Treat as secret.
    pub fn mls_seed(&self) -> [u8; 32] {
        self.inner.seeds.mls
    }

    /// Sign arbitrary bytes: 3,373 bytes.
    ///
    /// Spec: §10.2. Impl: the ML-DSA-65 half is FIPS 204's deterministic form (`rnd` of 32 zero octets). It is a
    /// signature any verifier accepts, it needs no randomness at signing time, and it reproduces the vectors.
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        let m = signed_message(data);
        let a = self.inner.ml_dsa.expanded_key().sign_deterministic(&m, SIG_LABEL).expect("context is 30 octets");
        [a.encode().as_slice(), &self.inner.ed25519.sign(&m).to_bytes()].concat()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let alice = KeyPair::from_fixture_name("alice");
        let sig = alice.sign(b"x");
        assert_eq!((alice.public().len(), sig.len(), alice.record().len()), (SIG_PUB_LEN, SIG_LEN, 3233));
        assert!(verify(alice.public(), b"x", &sig));
        assert!(!verify(alice.public(), b"y", &sig));
        // either half alone is not a signature
        let other = alice.sign(b"y");
        assert!(!verify(alice.public(), b"x", &[&sig[..MLDSA_SIG], &other[MLDSA_SIG..]].concat()));
        assert!(!verify(alice.public(), b"x", &[&other[..MLDSA_SIG], &sig[MLDSA_SIG..]].concat()));
        assert_eq!(KeyPair::from_secret(&alice.secret()).did(), alice.did());
    }
}
