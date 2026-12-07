//! HPKE (RFC 9180) base mode, single shot, over X-Wing: X-Wing, HKDF-SHA256, AES-256-GCM.
//!
//! Spec: §10.4 (sealed bodies, extension `sealed-body/1.0`), §19.4 and M§6.9, M§14.1 (sealed introductions) — the
//! one suite DSIP seals with, to an identity's X-Wing key agreement key (§7.2). X-Wing is the KEM with HPKE
//! identifier `0x647a`: ML-KEM-768 and X25519 combined by SHA3-256.
//!
//! Impl: the key schedule is implemented from the RFC's definition so that vectors can pin it byte for byte; the
//! KEM is the `x-wing` crate. Anchored by `messaging/hpke-open-xwing-known-answer`. It lives in `dsip-core` because
//! sealed bodies are opened at stage 12b (`dsip-schema`), below the messaging profile.

use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use aes_gcm::Aes256Gcm;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use x_wing::{Decapsulate, Decapsulator, DecapsulationKey, EncapsulationKey, KeyExport};

/// The only sealing algorithm of 2.0.
///
/// Spec: §10.4, §19.4, M§6.9.
pub const ALG: &str = "hpke-base-xwing-sha256-aes256gcm";

/// Length of an X-Wing encapsulation key: ML-KEM-768 (1,184) then X25519 (32).
///
/// Spec: §10.4, §7.2.
pub const KA_PUB_LEN: usize = 1216;
/// Length of an X-Wing ciphertext, HPKE's `enc`: ML-KEM-768 (1,088) then X25519 (32).
///
/// Spec: §10.4.
pub const ENC_LEN: usize = 1120;

const KEM_ID: u16 = 0x647a;
const KDF_ID: u16 = 0x0001;
const AEAD_ID: u16 = 0x0002;

fn hpke_suite() -> Vec<u8> {
    [b"HPKE".as_slice(), &KEM_ID.to_be_bytes(), &KDF_ID.to_be_bytes(), &AEAD_ID.to_be_bytes()].concat()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8], suite: &[u8]) -> [u8; 32] {
    let zero = [0u8; 32];
    hmac(if salt.is_empty() { &zero } else { salt }, &[b"HPKE-v1", suite, label, ikm])
}

fn labeled_expand(prk: &[u8], label: &[u8], info: &[u8], n: usize, suite: &[u8]) -> Vec<u8> {
    let labeled = [&(n as u16).to_be_bytes()[..], b"HPKE-v1", suite, label, info].concat();
    let (mut out, mut t, mut i) = (Vec::new(), Vec::new(), 1u8);
    while out.len() < n {
        t = hmac(prk, &[&t, &labeled, &[i]]).to_vec();
        out.extend_from_slice(&t);
        i += 1;
    }
    out.truncate(n);
    out
}

fn key_schedule(shared: &[u8], info: &[u8]) -> ([u8; 32], [u8; 12]) {
    let suite = hpke_suite();
    let ctx = [&[0u8][..], &labeled_extract(&[], b"psk_id_hash", &[], &suite), &labeled_extract(&[], b"info_hash", info, &suite)].concat();
    let secret = labeled_extract(shared, b"secret", &[], &suite);
    let key = labeled_expand(&secret, b"key", &ctx, 32, &suite).try_into().expect("32");
    let nonce = labeled_expand(&secret, b"base_nonce", &ctx, 12, &suite).try_into().expect("12");
    (key, nonce)
}

/// The 1,216-byte X-Wing encapsulation key of a 32-byte seed.
///
/// Spec: §10.4, §7.2 — the seed is the decapsulation key.
pub fn xwing_public(seed: &[u8; 32]) -> Vec<u8> {
    DecapsulationKey::from(*seed).encapsulation_key().to_bytes().to_vec()
}

/// A fresh 64-byte encapsulation seed from OS randomness, for [`hpke_seal`].
pub fn fresh_eseed() -> [u8; 64] {
    use rand::RngCore;
    let mut e = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut e);
    e
}

/// HPKE base-mode single-shot seal with the encapsulation randomness supplied: `(enc, ct)`, or `None` when `pk_r`
/// is not an X-Wing encapsulation key.
///
/// Spec: §10.4, M§6.9. Impl: `eseed` is X-Wing's `EncapsulateDerand` input (ML-KEM's message, then the X25519
/// ephemeral secret); callers pass [`fresh_eseed`], vectors a fixed one.
pub fn hpke_seal(pk_r: &[u8], info: &[u8], aad: &[u8], pt: &[u8], eseed: &[u8; 64]) -> Option<(Vec<u8>, Vec<u8>)> {
    if pk_r.len() != KA_PUB_LEN {
        return None;
    }
    let ek = EncapsulationKey::try_from(pk_r).ok()?;
    let (enc, shared) = ek.encapsulate_deterministic(&(*eseed).into());
    let (key, nonce) = key_schedule(&shared, info);
    let ct = Aes256Gcm::new(&key.into()).encrypt(Nonce::<Aes256Gcm>::from_slice(&nonce), Payload { msg: pt, aad }).ok()?;
    Some((enc.to_vec(), ct))
}

/// HPKE base-mode single-shot open with the recipient's X-Wing seed; `None` when it does not open.
///
/// Spec: §10.4, M§6.9.
pub fn hpke_open(enc: &[u8], seed: &[u8; 32], info: &[u8], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    if enc.len() != ENC_LEN {
        return None;
    }
    let c: x_wing::Ciphertext = enc.try_into().ok()?;
    let shared = DecapsulationKey::from(*seed).decapsulate(&c);
    let (key, nonce) = key_schedule(&shared, info);
    Aes256Gcm::new(&key.into()).decrypt(Nonce::<Aes256Gcm>::from_slice(&nonce), Payload { msg: ct, aad }).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_opens_and_binds_info_and_aad() {
        let seed = [7u8; 32];
        let pk = xwing_public(&seed);
        assert_eq!(pk.len(), KA_PUB_LEN);
        let (enc, ct) = hpke_seal(&pk, b"info", b"aad", b"hello", &[9u8; 64]).expect("seals");
        assert_eq!(enc.len(), ENC_LEN);
        assert_eq!(hpke_open(&enc, &seed, b"info", b"aad", &ct).as_deref(), Some(&b"hello"[..]));
        assert!(hpke_open(&enc, &seed, b"other", b"aad", &ct).is_none());
        assert!(hpke_open(&enc, &seed, b"info", b"other", &ct).is_none());
        assert!(hpke_open(&enc[1..], &seed, b"info", b"aad", &ct).is_none());
        assert!(hpke_seal(&pk[1..], b"", b"", b"", &[0u8; 64]).is_none());
    }
}
