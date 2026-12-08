# vendor/

Crates carried here because dsip-rs needs a change in them that upstream has not released. Each is the published
crate with the change named below and nothing else; `[patch.crates-io]` in the workspace `Cargo.toml` puts it in
place of the registry's.

## openmls_traits 0.6.0 (MIT, github.com/openmls/openmls, `traits/`)

One change, in `src/types.rs`: the ciphersuite `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` has the
value `0x0020`, where 0.6.0 has `0x0052` (the enum discriminant and the `TryFrom<u16>` arm).

Why: Messaging Profile 2.0 M§6.1 (spec-gap 203) names the suite by the value draft-ietf-mls-pq-ciphersuites-08
gives it, `0x0020`. OpenMLS 0.9 implements the same suite under an earlier provisional value. The value is inside
every KeyPackage and every GroupContext, so it is signed and hashed: it cannot be rewritten outside the library,
and a group can never leave the value it was created under.

A `[patch]` applies only to the workspace that declares it: a workspace that takes dsip-rs's crates as dependencies
(an app) must carry the same patch, or it makes its groups under `0x0052` and cannot share one with a build that has
it.

Drop this directory and the patch when an OpenMLS release carries `0x0020` for the suite.
