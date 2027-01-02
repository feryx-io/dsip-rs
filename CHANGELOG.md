# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Releases follow `RELEASING.md`:
CalVer workspace tags over per-crate [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2027-01-01] — workspace release

A device that was away so long that its mailbox gave up its place goes on with its conversations when it is back, one that has run out of
one-time KeyPackages no longer misses those it is added to, and a profile card may carry a line of text for when nobody answers. A host needs no
change for the first two. **Upgrade a mailbox** that gives up idle places (`release_idle`): a conversation whose hub it is needs its part of the first. No
relay has a reason to upgrade. DSIP spec: `poc-v2.0.10`. The browser client is `dsip-web` 0.6.2.

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.4.0 |
| `dsip-cli` | 0.6.0 |
| `dsip-core` | 0.12.0 (was 0.11.0) |
| `dsip-dht` | 0.5.0 |
| `dsip-endpoint` | 0.17.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.4.0 |
| `dsip-kt` | 0.1.0 (the workspace's) |
| `dsip-mailbox` | 0.12.1 (was 0.12.0) |
| `dsip-media` | 0.8.0 |
| `dsip-messaging-device` | 0.14.0 (was 0.13.0) |
| `dsip-messaging` | 0.14.0 (was 0.13.0) |
| `dsip-messenger` | 0.14.0 |
| `dsip-mls` | 0.6.0 (was 0.5.0) |
| `dsip-node` | 0.3.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.22.0 |
| `dsip-push` | 0.3.0 |
| `dsip-recording` | 0.1.0 (the workspace's) |
| `dsip-relay` | 0.8.0 |
| `dsip-schema` | 0.8.0 |
| `dsip-session` | 0.9.0 |
| `dsip-testkit` | 0.7.0 |
| `dsip-transport` | 0.26.0 |
| `dsip-wake` | 0.7.0 |
| `dsip-wasm` | 0.12.1 (was 0.12.0) |
| `dsip-webrtc-binding` | 0.4.0 |

No breaking changes.

### Added

- A line of text for when nobody answers (DSIP spec-gap 276; core §19.4, M§13.4): a profile card may carry `greeting`, `{"text": …}` of 1 to 280
  characters. `dsip-core`: `take_card` takes it, ignoring one that breaks its rule by itself, and `take_introduction_card` leaves it out: it is
  for contacts, so no introduction carries or gives one. `dsip-messaging`: `voicemail_offer` hands the `greeting` it is given back with an
  offer, and offers a voicemail to a caller who ends a call that was ringing (`outcome.rang`; M§13.2).
- `dsip-mls`: `Device::last_resort_key_package`, a KeyPackage to upload as `last_resort`.

### Fixed

- A device whose one-time KeyPackages were used up joined one group with its `last_resort` one and none after it, though the mailbox serves it
  to everyone (M§5.5, M§6.7; DSIP spec-gap 277): the further conversations did not appear. `dsip-messaging-device` uploads one that the device
  keeps, which says so with the MLS `last_resort` extension (0x000A). Whoever adds the device needs no upgrade.
- A device whose place at its mailbox had ended (idle for the retention time, or by the operator; M§4.1) had a new one as soon as it connected, but
  the mailbox took nothing for the conversations it was already in, in either direction, and nobody was told. `dsip-messaging-device` now
  registers its groups again when the mailbox no longer knows its cursor, as it does at a mailbox it moves to (DSIP spec-gap 278).
  `dsip-messaging`: `Resume` emits `register` for it.
- `dsip-mailbox`: a mailbox that is also the hub of a conversation took what it had to deliver to a member whose place there had ended as delivered,
  and the member did not get it after coming back. It refuses the delivery now (`transport.unknown-recipient`), so the hub keeps it and tries again.

## [2026-12-31] — workspace release

A grant that is withdrawn is withdrawn at the mailbox too. A host that runs a phone and a messenger has to pass the one's list to the other; the
browser client does. No relay and no mailbox has a reason to upgrade. DSIP spec: `poc-v2.0.9`. The browser client is `dsip-web` 0.6.1.

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.4.0 |
| `dsip-cli` | 0.6.0 |
| `dsip-core` | 0.11.0 |
| `dsip-dht` | 0.5.0 |
| `dsip-endpoint` | 0.17.0 (was 0.16.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.4.0 |
| `dsip-kt` | 0.1.0 (the workspace's) |
| `dsip-mailbox` | 0.12.0 |
| `dsip-media` | 0.8.0 |
| `dsip-messaging-device` | 0.13.0 (was 0.12.1) |
| `dsip-messaging` | 0.13.0 |
| `dsip-messenger` | 0.14.0 |
| `dsip-mls` | 0.5.0 |
| `dsip-node` | 0.3.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.22.0 (was 0.21.0) |
| `dsip-push` | 0.3.0 |
| `dsip-recording` | 0.1.0 (the workspace's) |
| `dsip-relay` | 0.8.0 |
| `dsip-schema` | 0.8.0 |
| `dsip-session` | 0.9.0 |
| `dsip-testkit` | 0.7.0 |
| `dsip-transport` | 0.26.0 (was 0.25.0) |
| `dsip-wake` | 0.7.0 |
| `dsip-wasm` | 0.12.0 (was 0.11.0) |
| `dsip-webrtc-binding` | 0.4.0 |

**Breaking changes** (#202):
- `dsip-messaging-device`: `held_grants::Told` has a variant `Revoked`.

### Added

- A grant that is withdrawn is withdrawn at the mailbox too (M§5.7 `revoked_grants`, M§14.2). The relay was told, the mailbox was not, and
  went on serving KeyPackages by it until its `valid_until`. `dsip-messaging-device`: `Messenger::note_revoked_grants`, said to the mailbox
  before its other lists and again to one that lost them; `held_grants::Told::Revoked`. `dsip-endpoint` and `dsip-transport`:
  `revoked_grants`. `dsip-phone`: `Phone::revoked_grants`, those withdrawn now and as they change, the ones a grant had followed among them.
  `dsip-wasm`: `note_revoked_grants`; the browser client calls it. A host that runs a phone and a messenger passes the one to the other, as
  it does for the grants held. What was withdrawn before the upgrade and has not ended is said too.

## [2026-12-30.1] — workspace release

The sound of a call starts sooner after it is answered, most of all for the one who answers. It is the phone's side that changed: no server and
no browser client has a reason to upgrade, and a phone gains from it whatever the other side runs. DSIP spec: `poc-v2.0.9`. The browser client
is `dsip-web` 0.6.0.

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.4.0 |
| `dsip-cli` | 0.6.0 |
| `dsip-core` | 0.11.0 |
| `dsip-dht` | 0.5.0 |
| `dsip-endpoint` | 0.16.0 (was 0.15.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.4.0 |
| `dsip-kt` | 0.1.0 (the workspace's) |
| `dsip-mailbox` | 0.12.0 |
| `dsip-media` | 0.8.0 (was 0.7.0) |
| `dsip-messaging-device` | 0.12.1 |
| `dsip-messaging` | 0.13.0 |
| `dsip-messenger` | 0.14.0 |
| `dsip-mls` | 0.5.0 |
| `dsip-node` | 0.3.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.21.0 (was 0.20.0) |
| `dsip-push` | 0.3.0 |
| `dsip-recording` | 0.1.0 (the workspace's) |
| `dsip-relay` | 0.8.0 |
| `dsip-schema` | 0.8.0 |
| `dsip-session` | 0.9.0 |
| `dsip-testkit` | 0.7.0 |
| `dsip-transport` | 0.25.0 |
| `dsip-wake` | 0.7.0 |
| `dsip-wasm` | 0.11.0 (was 0.10.0) |
| `dsip-webrtc-binding` | 0.4.0 |

**Breaking changes** (#200):
- `dsip-endpoint`: `MediaResult::Candidates` has an `end` field, whether these candidates are the last. In JSON it may be left out.

### Added

- `dsip-phone`: `Call::connected`, whether what this side sends can reach the other yet: an application that wants to can keep what is said before.
- `dsip-media`: `MediaLeg::prepare`, a leg's sockets, candidates and TURN allocation before there is an offer to answer.

### Changed

- **Sound starts sooner after a call is answered.** A phone makes its side of the media ready while the call rings (nothing of it reaches the
  caller before the answer), and sends the candidates it gathered in as few messages as it can, leaving out those its answer already carries.
  Each one went in a signed and sealed `info` of its own, some 30 KB, and the phone did nothing else until the last was sent.

## [2026-12-30] — workspace release

A phone that sleeps is shown as reachable, not as offline, for as long as a call can still wake it. It takes the phone, its relay and whoever
watches it: **a relay has to be upgraded for it**, and the browser client with it to show it. A mailbox, a push gateway and a node have no
reason to upgrade. DSIP spec: `poc-v2.0.9` (was `poc-v2.0.8`). The browser client is `dsip-web` 0.6.0 (was 0.5.0).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.4.0 (was 0.3.0) |
| `dsip-cli` | 0.6.0 (was 0.5.2) |
| `dsip-core` | 0.11.0 (was 0.10.0) |
| `dsip-dht` | 0.5.0 |
| `dsip-endpoint` | 0.15.0 (was 0.14.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.4.0 |
| `dsip-kt` | 0.1.0 (the workspace's) |
| `dsip-mailbox` | 0.12.0 |
| `dsip-media` | 0.7.0 |
| `dsip-messaging-device` | 0.12.1 |
| `dsip-messaging` | 0.13.0 |
| `dsip-messenger` | 0.14.0 |
| `dsip-mls` | 0.5.0 |
| `dsip-node` | 0.3.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.20.0 (was 0.19.0) |
| `dsip-push` | 0.3.0 |
| `dsip-recording` | 0.1.0 (the workspace's) |
| `dsip-relay` | 0.8.0 (was 0.7.0) |
| `dsip-schema` | 0.8.0 (was 0.7.0) |
| `dsip-session` | 0.9.0 |
| `dsip-testkit` | 0.7.0 |
| `dsip-transport` | 0.25.0 (was 0.24.0) |
| `dsip-wake` | 0.7.0 (was 0.6.0) |
| `dsip-wasm` | 0.10.0 (was 0.9.0) |
| `dsip-webrtc-binding` | 0.4.0 |

**Breaking changes** (#198):
- `dsip-broadcast`: `KeptKey` has a `Resting` variant; `PresenceRecord`, `Subscription`, `Accepted` and `Kept::Accepted` have a `resting` field.
- `dsip-core`: `RejectCode` has a `PresenceRestingInvalid` variant.

### Added

- **A phone that sleeps is shown as reachable** (DSIP Presence Profile P§13, `presence/0.3`; spec-gap 275), where it went `offline` a minute after its
  screen locked. A phone registered to be woken for calls leaves a *resting* record with its relay (`Phone::set_resting`,
  `Phone::relay_keeps_resting`), up to a day long, which the relay shows its watchers while it holds no ordinary record of the phone. The relay drops it
  with the registration. `dsip-relay` keeps them wherever it wakes devices, and says so in its `hello` (`presence.resting`). Phones, the
  browser client and `dsip subscribe` ask for them; a watcher that does not goes on seeing `offline`.
- `dsip-broadcast`: `Publisher::resting`; `Authority::only_wakeable` and the `wake` events. `KeptKey` has a `Resting` variant, and `Accepted` says
  whether the record was a resting one; `PresenceRecord`, `Subscription` and `Kept::Accepted` have a `resting` field.

### Fixed

- `dsip-web`: the messages of a conversation stay in place when the page draws them again, every few seconds, with nothing new. A press on
  "Load from …" under a voice message was lost when the page did so before the button was let go; the thread went back to its end
  while an older message was being read; and a voice message being played could stop.

## [2026-12-29.1] — workspace release

A call can be put on hold, with something of one's own to hear meanwhile, by a phone, by the browser client and through the gateway. A phone
that is refused somebody's presence asks for it less and less often. On a server only the browser client changed: a relay, a mailbox, a push
gateway and a node have no reason to upgrade. DSIP spec: `poc-v2.0.8` (was `poc-v2.0.7`). The browser client is `dsip-web` 0.5.0 (was 0.4.1).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.3.0 |
| `dsip-cli` | 0.5.2 (was 0.5.1) |
| `dsip-core` | 0.10.0 (was 0.9.0) |
| `dsip-dht` | 0.5.0 |
| `dsip-endpoint` | 0.14.0 (was 0.13.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.4.0 (was 0.3.0) |
| `dsip-kt` | 0.1.0 (the workspace's) |
| `dsip-mailbox` | 0.12.0 |
| `dsip-media` | 0.7.0 (was 0.6.0) |
| `dsip-messaging-device` | 0.12.1 |
| `dsip-messaging` | 0.13.0 |
| `dsip-messenger` | 0.14.0 |
| `dsip-mls` | 0.5.0 |
| `dsip-node` | 0.3.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.19.0 (was 0.18.2) |
| `dsip-push` | 0.3.0 |
| `dsip-recording` | 0.1.0 (the workspace's) |
| `dsip-relay` | 0.7.0 |
| `dsip-schema` | 0.7.0 (was 0.6.0) |
| `dsip-session` | 0.9.0 (was 0.8.0) |
| `dsip-testkit` | 0.7.0 |
| `dsip-transport` | 0.24.0 |
| `dsip-wake` | 0.6.0 |
| `dsip-wasm` | 0.9.0 (was 0.8.0) |
| `dsip-webrtc-binding` | 0.4.0 (was 0.3.0) |

**Breaking changes** (#195):
- `dsip-session`, `dsip-endpoint`: `LocalEvent::Update` and `Command::Update` have `hold` and `hold_audio`; `CallCommand`, `CallEvent` and
  `MediaRequest` have new variants. A host with media of its own has to stop sending on `MediaRequest::DevicesOff`: one that ignores it goes on
  sending to somebody who holds the call.

### Added

- **Holding a call** (DSIP 2.0 §12.8 "Hold", spec-gap 270). A party that holds says so with `hold: true` in every media descriptor; its devices send
  nothing from that moment, whatever the other side answers, and it may play something of its choice. `dsip-session`: `hold` and `hold_audio` of
  `LocalEvent::Update`, `Message::hold`, the media commands `devices_off`, `devices_on`, `hold_audio_start` and `hold_audio_stop`, the `held` and `held_end`
  events. `dsip-endpoint`: `CallCommand::Hold` and `Resume`, `CallEvent::Hold`, `MediaRequest::DevicesOff`, `DevicesOn` and `HoldAudio`. `dsip-media`:
  `MediaLeg::play`, `stop_playing` and `listen`. `dsip-schema`: `hold` in the media descriptor. `dsip-phone`: `Call::hold`, `resume` and `hold_state`, `Phone::set_hold_audio`. A camera that was on stays off when
  the hold ends, until its user turns it on.
- `dsip-gateway` carries a hold between SIP and DSIP, either way (G§6).
- The browser client has a Hold button, and says when the other side holds.

### Fixed

- `dsip-media`: a camera turned on again in a call goes on with the packet numbers of the one before. It began at a new number, and the far end took every
  packet for an old one when that was the lower: about one time in four its picture did not come.
- `dsip-media`: a leg that sends again after it was held does not send first what its feed kept meanwhile.
- The browser client in Chrome and other Chromium browsers: a camera offered in a call after an earlier offer of it was refused is seen. Its picture did not
  come.

### Changed

- `dsip-phone`: a watch of somebody's presence that is refused or not answered is asked again after 60 s, then after twice as long
  each time: up to 15 minutes where they have granted us nothing, up to 5 where they have. It is still asked at once when the
  phone's relay binds it again, and now also when a grant of theirs is taken while it waits.

## [2026-12-29] — workspace release

People whose name is a domain's (`did:web`) are reached where their document says, by those who use other servers too. Everything
here is on the device's side: nothing changed in a relay, a mailbox, a push gateway or a node, and a server has no reason to upgrade. DSIP spec:
`poc-v2.0.7`. The browser client is `dsip-web` 0.4.1 (was 0.4.0): it keeps a first request from such a person until their document is there.

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.3.0 |
| `dsip-cli` | 0.5.1 |
| `dsip-core` | 0.9.0 |
| `dsip-dht` | 0.5.0 |
| `dsip-endpoint` | 0.13.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.3.0 |
| `dsip-kt` | 0.1.0 (the workspace's) |
| `dsip-mailbox` | 0.12.0 |
| `dsip-media` | 0.6.0 |
| `dsip-messaging-device` | 0.12.1 (was 0.12.0) |
| `dsip-messaging` | 0.13.0 |
| `dsip-messenger` | 0.14.0 (was 0.13.0) |
| `dsip-mls` | 0.5.0 |
| `dsip-node` | 0.3.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.18.2 (was 0.18.1) |
| `dsip-push` | 0.3.0 |
| `dsip-recording` | 0.1.0 (the workspace's) |
| `dsip-relay` | 0.7.0 |
| `dsip-schema` | 0.6.0 |
| `dsip-session` | 0.8.0 |
| `dsip-testkit` | 0.7.0 (was 0.6.0) |
| `dsip-transport` | 0.24.0 (was 0.23.0) |
| `dsip-wake` | 0.6.0 |
| `dsip-wasm` | 0.8.0 |
| `dsip-webrtc-binding` | 0.3.0 |

**Breaking changes**: none.

### Fixed

- `dsip-transport`, `dsip-phone`: a call to a `did:web` identity, and a watch of its presence, goes through the relay its DID document
  names (core §8.1 rule 4). It went to the caller's own relay, which knows nobody of another. The document is looked up for every call,
  also when the callee's key is held (`callee::look_up`, `Callee::relay`).
- `dsip-messaging-device`: an introduction or a grant from a `did:web` identity whose document is not held is kept, and judged once the
  host has fetched it (`Messenger::documents_wanted`, `add_document`, `tick`). It was dropped. At most 64 are kept, for a day at most,
  with the device's state (DSIP spec-gap 274).
- `dsip-phone`: `Phone::adopt_key_agreement` on a `did:web` identity fetches the identity's own document first, which the key's delegation
  is verified with.

### Added

- `dsip-messenger`: `Messenger::document_of`, for what a host reads in an identity's document, such as whether it takes voicemail.
- `dsip-testkit`: `Network::with_documents`, a relay that `did:web` identities can bind to.

## [2026-12-28] — workspace release

People whose name is a domain's (`did:web`) can be in conversations with people who never looked them up, and what a device
fetches without its user comes from its own mailbox alone. On a server `dsip-mailbox` and the browser client changed. DSIP spec: `poc-v2.0.7`
(was `poc-v2.0.6`). The browser client is `dsip-web` 0.4.0 (was 0.3.0).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.3.0 |
| `dsip-cli` | 0.5.1 |
| `dsip-core` | 0.9.0 (was 0.8.0) |
| `dsip-dht` | 0.5.0 |
| `dsip-endpoint` | 0.13.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.3.0 |
| `dsip-kt` | 0.1.0 (the workspace's) |
| `dsip-mailbox` | 0.12.0 (was 0.11.0) |
| `dsip-media` | 0.6.0 |
| `dsip-messaging-device` | 0.12.0 (was 0.11.0) |
| `dsip-messaging` | 0.13.0 (was 0.12.0) |
| `dsip-messenger` | 0.13.0 (was 0.12.0) |
| `dsip-mls` | 0.5.0 (was 0.4.0) |
| `dsip-node` | 0.3.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.18.1 |
| `dsip-push` | 0.3.0 |
| `dsip-recording` | 0.1.0 (the workspace's) |
| `dsip-relay` | 0.7.0 |
| `dsip-schema` | 0.6.0 |
| `dsip-session` | 0.8.0 |
| `dsip-testkit` | 0.6.0 |
| `dsip-transport` | 0.23.0 |
| `dsip-wake` | 0.6.0 |
| `dsip-wasm` | 0.8.0 (was 0.7.0) |
| `dsip-webrtc-binding` | 0.3.0 |

**Breaking changes**:
- `dsip-messenger`: `Start::MailboxesInUse` is `Start::OwnMailbox` (#189).
- `dsip-messaging-device`: `Outcome::Unresolved` and `Ui::DocumentsWanted` are new variants, and `Inbound::gap_timeouts` takes
  the groups that wait (#190).

### Changed
- `dsip-messenger` (breaking): `Start::MailboxesInUse` is `Start::OwnMailbox`. What is fetched without the user comes from
  this identity's own mailbox alone; the hub of the conversation, which a member chose, waits to be asked for like any other
  host (M§8.4, M§15.1). An attachment over 25 MiB waits too, and so does any once 250 MiB were written within a day
  (`Downloads::unasked_blob_bytes`, `Downloads::unasked_day_bytes`).
- `dsip-messenger`, `dsip-mls`: on Unix, the device's database and the attachments' files are their owner's alone (0600, the
  folder 0700), and what is deleted from the database is overwritten.
- Browser client: a voice message comes unasked from our own mailbox alone, as above. What the page has to say shows on
  every screen, and what failed stays until it is dismissed; text that was not sent is still there to send again. The log
  keeps its last 2,000 lines.
- `dsip-messaging-device`, `dsip-mls`, `dsip-messenger`, browser client: a member whose name is a domain's (`did:web`) and
  whose DID document this device does not hold is no longer taken for one who did not sign their delegation. The document is
  fetched; until it is there the invitation, the group change or the message waits, with what follows it in the group, for a
  day at most (M§6.2, spec-gap 269). For a host of the engine: `Messenger::documents_wanted`, `Ui::DocumentsWanted`;
  `Outcome::Unresolved` is new, and `Inbound::gap_timeouts` takes the groups that wait (breaking).
- `dsip-mailbox`: the hub fetches the documents a group change needs, and answers `mailbox.member-unresolved` with
  `retry_after` when it cannot have one.

### Fixed
- `dsip-messenger`: a device whose own name is a domain's can join a conversation.
- Browser client: a voice message is known by its conversation, sender and id, not by its id alone, which its sender chose.
- Browser client: importing an identity removes the conversations of the one before from the browser, after asking.

### Added
- `dsip-messenger`: `Messenger::forget_message` and `Messenger::forget_thread` delete the attachments' files with the
  messages, and give up their downloads.

## [2026-12-27.1] — workspace release

A device that a commit removes and adds again gets its welcome, both cameras come on when both ends ask at once, and a host can
count unread messages. On a server only `dsip-mailbox` changed. DSIP spec: `poc-v2.0.6` (was `poc-v2.0.5`). The browser client is `dsip-web` 0.3.0.

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.3.0 |
| `dsip-cli` | 0.5.1 |
| `dsip-core` | 0.8.0 |
| `dsip-dht` | 0.5.0 |
| `dsip-endpoint` | 0.13.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.3.0 |
| `dsip-kt` | 0.1.0 (the workspace's) |
| `dsip-mailbox` | 0.11.0 (was 0.10.0) |
| `dsip-media` | 0.6.0 |
| `dsip-messaging-device` | 0.11.0 (was 0.10.0) |
| `dsip-messaging` | 0.12.0 (was 0.11.0) |
| `dsip-messenger` | 0.12.0 (was 0.11.1) |
| `dsip-mls` | 0.4.0 |
| `dsip-node` | 0.3.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.18.1 (was 0.18.0) |
| `dsip-push` | 0.3.0 |
| `dsip-recording` | 0.1.0 (the workspace's) |
| `dsip-relay` | 0.7.0 |
| `dsip-schema` | 0.6.0 |
| `dsip-session` | 0.8.0 (was 0.7.0) |
| `dsip-testkit` | 0.6.0 |
| `dsip-transport` | 0.23.0 |
| `dsip-wake` | 0.6.0 |
| `dsip-wasm` | 0.7.0 |
| `dsip-webrtc-binding` | 0.3.0 |

**Breaking changes**: none.

### Fixed
- `dsip-messaging`: a hub sends a `welcome` for every device a commit adds, also when the same commit removed the device
  first (spec-gap 267, M§6.5). It sent none, and the device could not follow the group.
- `dsip-phone`: when both ends of a call ask for video at the same moment, both cameras come on. One of the two updates is
  refused `session.glare` (§12.8 rule 3), and its sender took that for the other's no.
- `dsip-messaging-device`: who has received, played and read what is kept over a restart (M§10); it was forgotten, and
  receipts for messages from before the restart were passed over. A policy change keeps it too.

### Added
- `dsip-messenger`: `ScheduleUpload` and `Messenger::hint_schedule_part` send a hint schedule message by message, so that
  a host does its other work in between.
- `dsip-messaging-device`: `Messenger::unread`, the messages of others after what the identity has read (M§10.3).
- `dsip-session`: `Direction` is exported.

## [2026-12-27] — workspace release

A call may wait longer for a phone that has to be woken. No service changed since `v2026.12.26.1`: there is nothing to
upgrade on a server. DSIP spec: `poc-v2.0.5`. The browser client is `dsip-web` 0.3.0.

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.3.0 |
| `dsip-cli` | 0.5.1 |
| `dsip-core` | 0.8.0 |
| `dsip-dht` | 0.5.0 |
| `dsip-endpoint` | 0.13.0 (was 0.12.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.3.0 |
| `dsip-kt` | 0.1.0 (the workspace's) |
| `dsip-mailbox` | 0.10.0 |
| `dsip-media` | 0.6.0 |
| `dsip-messaging-device` | 0.10.0 |
| `dsip-messaging` | 0.11.0 |
| `dsip-messenger` | 0.11.1 |
| `dsip-mls` | 0.4.0 |
| `dsip-node` | 0.3.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.18.0 (was 0.17.0) |
| `dsip-push` | 0.3.0 |
| `dsip-recording` | 0.1.0 (the workspace's) |
| `dsip-relay` | 0.7.0 |
| `dsip-schema` | 0.6.0 |
| `dsip-session` | 0.7.0 |
| `dsip-testkit` | 0.6.0 |
| `dsip-transport` | 0.23.0 (was 0.22.0) |
| `dsip-wake` | 0.6.0 |
| `dsip-wasm` | 0.7.0 |
| `dsip-webrtc-binding` | 0.3.0 |

**Breaking changes**: none.

### Added
- `dsip-phone`: `PhoneBuilder::establish_timeout`, how long a call placed waits for the callee's phone to say anything
  (T-Establish, §12.9): 5 to 60 seconds, 15 when unset, as before. The call's invite is valid as long as the wait when that
  is longer than 30 seconds, so a relay holds it, and wakes the phone it is for, until then (W§5.1).
- `dsip-endpoint`, `dsip-transport`: `Core::set_invite_validity` and `Agent::set_invite_validity`, how long an invite is valid
  (§12.9): 30 seconds unless told, as before, and up to 60.

## [2026-12-26.1] — workspace release

DSIP Core 2.0 (draft) as it stands after spec-gaps 260 to 265: how long a mailbox keeps a KeyPackage, what a commit may carry,
and whose a `group-record` and a gateway's number claim are. What a device keeps holds over a restart, a busy database and a
second browser tab. DSIP spec: `poc-v2.0.5` (was `poc-v2.0.4`). The browser client is `dsip-web` 0.3.0 (was 0.2.0).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.3.0 |
| `dsip-cli` | 0.5.1 (was 0.5.0) |
| `dsip-core` | 0.8.0 (was 0.7.0) |
| `dsip-dht` | 0.5.0 |
| `dsip-endpoint` | 0.12.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.3.0 |
| `dsip-kt` | 0.1.0 (the workspace's) |
| `dsip-mailbox` | 0.10.0 (was 0.9.0) |
| `dsip-media` | 0.6.0 |
| `dsip-messaging-device` | 0.10.0 (was 0.9.0) |
| `dsip-messaging` | 0.11.0 (was 0.10.0) |
| `dsip-messenger` | 0.11.1 (was 0.11.0) |
| `dsip-mls` | 0.4.0 (was 0.3.0) |
| `dsip-node` | 0.3.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.17.0 |
| `dsip-push` | 0.3.0 |
| `dsip-recording` | 0.1.0 (the workspace's) |
| `dsip-relay` | 0.7.0 |
| `dsip-schema` | 0.6.0 |
| `dsip-session` | 0.7.0 |
| `dsip-testkit` | 0.6.0 |
| `dsip-transport` | 0.22.0 |
| `dsip-wake` | 0.6.0 |
| `dsip-wasm` | 0.7.0 (was 0.6.0) |
| `dsip-webrtc-binding` | 0.3.0 |

**Before you upgrade a service**

- **The mailbox rewrites its state when it first starts, and 0.9.0 does not read it afterwards.** Copy the state directory
  before you upgrade: it is the only way back.
- **Upgrade every mailbox that hosts groups.** An earlier one refuses a commit that removes a member together with a device
  whose delegation has run out, which devices of this release make.
- **Browser client:** one tab at a time runs. A tab opened before the upgrade does not know of it: ask people to reload.
- The settings for clients of `v2026.12.20` and earlier (`delegation_lifetime`, `hello_uri`, `grant_claims`) are as in
  `v2026.12.26`.

**Breaking changes**

- `dsip-core`: `trust::tel_caller_line` takes the signing identity; the same in `dsip-wasm` (#183).
- `dsip-mls`: `HubView::group_info_signer` takes no GroupInfo bytes: it answers for the one the view was made from (#182).
- `dsip-messaging-device`: `identity_leaves` takes no `Context` and returns the lapsed leaves too (#182).
- `dsip-mailbox`: `add_key_packages` takes when they end and how many to keep (#181).

### Changed
- `dsip-mailbox`, `dsip-messaging`: a hub orders no commit that carries a proposal the profile has no use for, or changes a
  group extension other than `dsip_conversation` (M§6.5; spec-gap 261), and none that brings a third identity into a direct
  conversation (M§7.2; spec-gap 263): `policy.blocked`.
- `dsip-messaging-device`: a device that cannot process an ordered commit re-joins, from the next GroupInfo when it has none
  that is later than its own state (M§6.5; spec-gap 261); one whose gap did not fill tries again with the next when it could
  not join from the one it had. It joins no direct conversation of three identities (M§7.2; spec-gap 263). A `group-record`
  counts while the device that sent it is in the personal group, and the others send theirs again when one is removed (M§6.8;
  spec-gap 264). A member whose delegation has run out no longer keeps those who are added from joining (M§6.2; spec-gap 265).
- `dsip-core`, `dsip-cli`, `dsip-wasm`, `dsip-web`: a gateway's `tel` claim counts when the gateway signed what it came in (G§5;
  spec-gap 262). `trust::tel_caller_line` takes the identity.
- `dsip-mailbox`, `dsip-messaging`: a KeyPackage is kept and served until its MLS lifetime or the delegation in it ends, and
  no longer (M§5.5; spec-gap 260). Past a hundred one-time KeyPackages of a device the oldest give way to the new ones, where
  the new ones were dropped. An upload with one that has ended, does not verify or is not the device's own is refused whole,
  `policy.blocked`. When those of an earlier state end is read from them as it opens.
- `dsip-mls`: `Device::key_package` makes a KeyPackage that lasts no longer than the device's delegation (M§6.7).

### Added
- `dsip-mls`: `verify_uploaded_key_package`, `stored_key_package_end`. `dsip-messaging`: `Mailbox::key_packages_held`, and
  `until` in a mailbox's `kp_upload`.
- `dsip-messaging-device`: `Messenger::inbound_kept`, which stores what a frame did and the state after it in one transaction
  before the caller sends any of it, `Messenger::keep_state` and `Messenger::reopen`; `Store` has `begin`, `commit`,
  `rollback`, `failed` and `again`, each with a default. `dsip-mls`: the same of `SqliteProvider`. `dsip-messaging`:
  `GapTracker::resumed`, `GapTracker::set_timeout`.

### Fixed
- `dsip-messenger`, `dsip-messaging-device`: a frame's items, and the state after them, are stored before they are
  acknowledged (M§5.4) and before `delivered` is sent (M§10.2). A database that is locked, full or cannot be written leaves
  the frame unacknowledged: the device goes back to what is stored and syncs again, where it took the item it was at for
  one that cannot be processed and went on without it. A device that starts again while a `seq` gap is open keeps
  counting its time and releases what it holds when the gap fills (M§6.5).
- `dsip-messaging-device`: a Welcome that cannot be processed, or is refused, no longer has the next one for its
  group taken for a duplicate.
- `dsip-mls`: a transaction whose commit fails is rolled back.
- `dsip-mls`, `dsip-messaging-device`, `dsip-mailbox`: an MLS object is the whole of the bytes it came in; bytes after it
  refuse it. The signer of a GroupInfo is read from the object.
- `dsip-mls`, `dsip-messaging-device`, `dsip-mailbox`: removing a member removes every device of theirs, one whose delegation
  has run out too, and members and hub hold a commit to that (M§7.3).
- `dsip-web`: one tab at a time uses what the browser keeps. Another says so, goes on when that one is closed, and can have it
  give way.
- `dsip-mailbox`: a state from 0.8.2 or earlier may hold more one-time KeyPackages of a device than the mailbox counts and
  serves (it stored every upload whole). Past 4 MiB of them, 0.9.0 refused that device's uploads
  `mailbox.quota-exceeded`, its last-resort KeyPackage with them. The mailbox drops what is past the count when it opens
  the state, and keeps the newest.

## [2026-12-26] — workspace release

DSIP Core 2.0 (draft) as it stands after spec-gaps 217 to 259, in every service, library and client: how long a device's
delegation lasts and how it is renewed, what a `hello` names, what a mailbox, a hub, a relay and a hints node take and keep,
and when a call goes out unsealed. The services bound what one device, identity or address takes of them. DSIP spec:
`poc-v2.0.4` (was `poc-v2.0.3`). The browser client is `dsip-web` 0.2.0 (was 0.1.1).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.3.0 (was 0.2.0) |
| `dsip-cli` | 0.5.0 (was 0.4.1) |
| `dsip-core` | 0.7.0 (was 0.6.0) |
| `dsip-dht` | 0.5.0 (was 0.4.0) |
| `dsip-endpoint` | 0.12.0 (was 0.11.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.3.0 (was 0.2.1) |
| `dsip-kt` | version.workspace = true |
| `dsip-mailbox` | 0.9.0 (was 0.8.2) |
| `dsip-media` | 0.6.0 (was 0.5.0) |
| `dsip-messaging-device` | 0.9.0 (was 0.8.0) |
| `dsip-messaging` | 0.10.0 (was 0.9.0) |
| `dsip-messenger` | 0.11.0 (was 0.10.0) |
| `dsip-mls` | 0.3.0 (was 0.2.0) |
| `dsip-node` | 0.3.0 (was 0.2.1) |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.17.0 (was 0.16.1) |
| `dsip-push` | 0.3.0 (was 0.2.2) |
| `dsip-recording` | version.workspace = true |
| `dsip-relay` | 0.7.0 (was 0.6.4) |
| `dsip-schema` | 0.6.0 (was 0.5.0) |
| `dsip-session` | 0.7.0 (was 0.6.0) |
| `dsip-testkit` | 0.6.0 (was 0.5.0) |
| `dsip-transport` | 0.22.0 (was 0.21.0) |
| `dsip-wake` | 0.6.0 (was 0.5.0) |
| `dsip-wasm` | 0.6.0 (was 0.5.0) |
| `dsip-webrtc-binding` | 0.3.0 |

**Before you upgrade a service**

- **Clients of `v2026.12.20` and earlier are refused by default.** While they are in use, set `delegation_lifetime =
  "optional"` on the relay, the mailbox, the hints node and the push gateway, `hello_uri = "optional"` on the relay and the
  mailbox, and `"delegation_lifetime": "optional"` and `"grant_claims": "omitted"` in the browser client's `config.json`.
  `configure --older-clients` does it for a one-host setup. Take them out again later.
- **Copy the mailbox's state directory first.** It is laid out anew at the first start, and an earlier release does not
  read it afterwards.
- **Mailbox**: set `blob_disk_bytes` to what the disk has (100 GiB if you do not), and `hub_for = "any"` if it hosts groups
  for people of other mailboxes.
- **`serve_uri`**, which `configure` now writes: clients that dial another name than those given are refused.
- **coturn from the one-host recipe**: open 49160–49999/udp before you run `configure` or `./init` again.
- A `did:web` host, push gateway or other mailbox with a private address needs `private_addresses = "allow"`.
- **Order**: hints nodes, then relays and mailboxes, then clients. Upgrade the browser client with its relay and ask people
  to reload: a page of the earlier client left open may publish its address without its mailbox until it does so again.

**Breaking changes**, beside new fields in the configuration structs and new variants in the event enums:

- `dsip-phone`: `Phone::call` and `video_call` give `Error::KeyNotFound` when the callee's key was not found (#172);
  `IncomingCall::accept` on a video call no longer starts the camera (#171). Apps that call people on earlier releases need
  `PhoneBuilder::delegation_lifetime` (#173).
- `dsip-endpoint`, `dsip-transport`, `dsip-wasm`, `dsip-cli`: bodies are always sealed; `seal`, `set_seal`, `ResentInClear`
  and `--seal` are removed (#126).
- `client_hello` and `hello_frame` take the dialled URL, and `verify_profile_frame` the receiver's DIDs (#127) and the
  delegation lifetime (#139).
- `dsip-messaging-device`: `Messenger::external_join` returns events (#128).
- `dsip-mls`: `commit_leaves`, `roster_change`, `describe_group_info` and `lapsed_leaves` take the keys retired (#138).
- `dsip-session`: `RelayAction::Bind` takes `until` (#143).
- `dsip-dht`: `Handle::publish` may return `Error::Superseded` (#145).
- `dsip-transport`: `Wakes::hold` takes a `Caller` and `Wakes::store` takes `solicited` (#147);
  `own_key_agreement::replace` returns a `Result` (#162); `resolver::web_documents` takes an `Addresses` (#161).
- `dsip-core`, `dsip-messaging`: `wire::contains_float` and `checks::has_float` are removed; a number a host gives outside
  ±(2^53-1) is refused before it is sent (#159).
- Browser client: `window.dsip` is not in the client as served (#167).

### Added

- **A client can go on calling and writing to people who have not updated theirs** (§7.4 "Lifetime", DSIP spec-gap 231). Clients
  up to v2026.12.20 issue device delegations that last a year, which this release refuses past 30 days. The services had a
  transition setting for that and the clients had none: an updated client refused whoever was still on an older one, and a
  conversation the two had stayed broken after both had updated, since the commit that renews a member's delegation was
  refused with the rest. **Set it in every client released while older ones are in use**, and take it out later:
  - `dsip-phone`, for apps, needed: `PhoneBuilder::delegation_lifetime(DelegationLifetime::Optional)`, which holds for its
    hints client too. `dsip-messaging-device`, for apps, needed: `Messenger::set_delegation_lifetime`, at every start before
    anything else; `HintsClient::with_delegation_lifetime` for the messenger's hints client.
  - Browser client, for operators, needed: `"delegation_lifetime": "optional"` in `config.json`.
  - `dsip call` and `answer`, `dsip-msg`, `dsip-gateway`: `--delegation-lifetime optional`.
  - `dsip-endpoint`: `CoreConfig::delegation_lifetime`. `dsip-transport`: `AgentConfig::delegation_lifetime`,
    `Records::winner_under`. `dsip-core`: `Context::with_delegation_lifetime`. `dsip-wasm`: `delegation_lifetime` in the
    endpoint's configuration, `Messenger.set_delegation_lifetime`, and a last argument of `hint_select`.
  - The default is the rule, everywhere. What a client issues itself lasts 30 days at most either way. With the setting on, a
    revocation is held for 366 days, as long as a delegation from before the rule can last.
  - `web/test/upgrade.sh` updates two people one at a time from v2026.12.20, in both browsers; CI runs it.

### Changed

- **A call to somebody whose key was not found is no longer placed unasked.** What sets a call up (the caller's name and
  numbers, network addresses, the media offered) is sealed to the callee's key agreement key (§10.4). When that key was not
  found, the invite went out in clear without a word. It is now not sent, unless the user chooses so for that one call
  (2.0, spec-gap 257). A callee known to have no such key (a `did:web` whose document names none) is called as before.
  - `dsip-phone`, for apps, needed: `Phone::call` and `video_call` give `Error::KeyNotFound(did)`, with nothing sent. Ask
    the user: call again to look again, `Phone::call_in_clear(to, video)` when they choose it, for that call only.
    Without a hints node (`PhoneBuilder::hints`) or the callee's key record (`Phone::hold_key_records`), every call to a
    `did:dsip` ends this way.
  - `dsip-phone`, for apps, needed: `Call::bodies_sealed()`, a watch: show a notice while it is `Some(false)`.
  - `dsip-phone` fetches the DID document of a `did:web` callee before the call, so that the call is sealed to the key it
    names; it did not before, and such calls went out in clear.
  - `dsip-endpoint`: `Core::recipient_key(did, now)` says `RecipientKey::Held`, `None` or `NotFound`; `Invite` has
    `clear_without_key`; placing a call gives `Error::KeyNotFound` before anything is signed, or media asked for.
    `CoreEvent::Bodies` and `Core::bodies_sealed` say whether a session's bodies are sealed; `sealing` holds the rule.
  - `dsip-transport`: `HintsClient::look_up` tells a found hint from no record and from no answer (`Lookup`), and
    `look_up_patiently` asks again after `429`, `502`, `503`, `504` and no answer, for 8 seconds in all, honoring
    `Retry-After`; `lookup` is as it was. `callee::look_up` gets what a call needs. `Agent` passes on `recipient_key`,
    `bodies_sealed` and `AgentEvent::Bodies`; `Agent::place` and `place_via` give the same error.
  - `dsip-wasm`: `Endpoint.recipient_key(did, now)` (`held`, `none`, `not-found`), `Endpoint.bodies_sealed(session)`, the
    `bodies` event, and `clear_without_key` in `place`'s invite and in `place_call`.
  - `dsip-testkit`: a `Device` holds the key records of the identities its network made when it calls; `Network::key_records`
    gives them for a phone.
  - Browser client: when the key was not found a dialog says so before anything is sent, with "Try again", "Call anyway"
    and "Cancel"; the call screen of a call whose start was not sealed says that for as long as it lasts.
  - `dsip call`: `--hints-node` and `--key-record` give it the callee's key, `dsip identity records` prints an identity's;
    without one it ends with an error, or calls in clear with `--send-clear-without-key`.
  - For operators: `dsip-gateway` answers a call to a DSIP user whose key was not found with SIP `503`. It looks keys up
    on its `--tn-node`s; `--send-clear-without-key` sends such calls in clear, off by default.
- **Lengths for URIs, DIDs and group ids in messages** (M§5.1, DSIP spec-gap 258). A URI or a DID over 2,048 characters, a
  URI with a character RFC 3986 does not allow, and a group id over 128 are refused as any other malformed message. What
  clients send today is far shorter.
  - `dsip-mailbox`: an item that fits no envelope of a hop, or was stored before these limits and breaks them, is left out
    of a page and dropped from a member's queue, and what comes after it is delivered. It held up everything after it.
  - `dsip-messaging`: `wire::fit_items` may return a page with fewer items, or none; new `wire::within_limits` and
    `wire::deliverable`.
- **A device that holds the identity's key renews the delegations of the identity's other devices** (§7.4, M§12.3, DSIP
  spec-gap 256). A delegation lasts 30 days at most, and a device added by pairing holds no controller key: it stopped then,
  unless it was enrolled again. Now a sibling that holds the key sends it the next delegation in the personal group, in the
  new object `delegation-renewal`, from half the lifetime of the one before, unasked and one at a time for a device.
  - `dsip-messaging`: the object's schema, refused outside the personal group; new `delegation_renewal` (the
    `delegation-renewal` and `delegation-renewal-send` vectors). `dsip-mls`: `leaf_delegations`, `leaf_standing_at`.
    `dsip-core`: `delegation::{renewal_of, renewal_warning_at}`.
  - `dsip-messaging-device`: with the controller key in the identity it is opened with, the engine looks at the personal
    group's leaves once it has caught up with its mailbox and on its ticks, and sends what is due (`Ui::DelegationRenewalSent`,
    which a client shows its user). None goes to a device that is revoked or whose delegation has run out. One sent before
    the device joined the personal group again does not count, since the device cannot read it: another is sent. The device a
    renewal names takes it (`Ui::DelegationRenewed`), uploads new KeyPackages and commits an Update in every group; one
    issued ahead of its clock is kept and taken at its time (`Ui::DelegationRenewalWaiting`, `Engine::take_kept_renewals`).
    `Engine::delegation` is the delegation held. The state keeps all of it; one saved before opens.
  - `dsip-messenger`: `hello` is said again to the mailbox with the renewal, and `Config::delegation` follows. A renewal is
    saved before it is sent.
  - **`Identity::adopt_delegation` takes the delegation issued later, not the one that ends later**, and the one held already
    without an error. `Agent::adopt_delegation` is followed by `AgentEvent::DelegationRenewed`. `dsip-phone`:
    `Phone::adopt_delegation`, which an app gives what `Engine::delegation` holds after `Ui::DelegationRenewed`, and at start.
  - `DelegationExpiring`, of the agent and of the engine, comes from the last week on where the device does not hold the
    key (from half the lifetime, and a day after it, before): it asks for a device that holds the key to come online.
  - `dsip-msg` and the browser client do the same. `dsip-wasm`: `adopt_delegation`, `Messenger::delegation`,
    `Messenger::take_kept_renewals`, `warn_at` in `delegation_status`.
  - Configuration: no new keys. Order of deployment: none; a client from before ignores the object. Every device of an
    identity needs this before the services it uses refuse delegations that last longer than 30 days.
  - `spec/` moves to the DSIP commit with the spec-gap 256 vectors (3,360); the build needs its `delegation-renewal` schema.
- **An invite never replaces a call the device already has** (§12.4, DSIP spec-gap 259). One whose id is that of a session
  held is answered `session.invalid-state`, or ignored once the session has ended, before first contact, the ringing limits
  or glare are looked at. `dsip-session`, and with it every client.
  - `dsip-endpoint`: `CoreEvent::MediaKeys` follows only an answer the call took. An answer from somebody who is no party
    to it could come first, after which the right one said nothing.
- **What a messenger downloads is bounded** (M§5.6, M§6.4, M§8.4). `dsip-messenger` fetched attachments and ratchet trees
  whatever their size, for as long as they took, followed redirects, and did so inside the host's loop.
  - An attachment is read up to the size its content declares, a tree up to its reference's, within 30 s and a second for
    every 125,000 bytes. One that declares over 100 MiB (a tree: 32 MiB) is not asked for. No redirect is followed, and
    three downloads are under way at once, two to one host.
  - A host that somebody else named is asked only at a public address; this identity's own mailbox may be anywhere.
  - An attachment is fetched as it arrives from the mailboxes in use, this identity's own (for its copy, M§8.4 rule 5) and
    the hub of the conversation, when somebody in the conversation is known. Any other waits: `Output::BlobWaits` says at
    which host it is and how large, and `Messenger::fetch_blob` fetches it.
  - Downloads run beside the host's loop. What they came to is an output of a later `tick` or `settle`; `settle` does not
    wait for them. One under way when the device stops is made again after the restart.
  - New: `Downloads`, `Start`, `Messenger::{with_downloads, fetch_blob, downloads_under_way}`, `Output::BlobWaits`,
    `Host::knows` (the host's contacts), `Engine::has_dealt_with`, `time_for`, `outbound::Client::put`. No signature changed.
    A host on a private network says `addresses: Addresses::Any`; `start: Start::Everything` fetches every attachment as
    before, which `dsip-msg` does.
  - An upload to the device's mailbox has the same time limit, and an answer another identity's mailbox does not give is
    waited for 20 s (`peer_exchange`), also when it keeps the connection alive.
  - `dsip-transport`: the hints nodes' and the relay's `/turn` answers are read up to 1 MiB and 64 KiB, and a redirect is
    not followed there either.
- **Received files are kept apart by who sent them.** The name of a fetched attachment has sixteen more digits after the
  content's id, of the conversation, the sender and the file's own digest: `<id>-<digits>-<name>`. Two contents with the
  same id and name were written to the same file. Files fetched before keep their names, and `Output::Blob` gives the path as
  it did.
  - `dsip-messaging-device`: `blob::file_name` takes the group and the sender too. The name is kept to 120 bytes, not
    characters, so that long names in any script can be written.
- **Calls: added media asks, every media leg ends with its call, and what is kept for calls is bounded.** Video that the
  far end adds to a call waits for the person's yes, a camera starts only when its owner turns it on, a call that is
  declined, cancelled or never answered closes its media leg, and an endpoint holds a bounded number of everything a call
  or a message can leave behind.
  - `dsip-phone`, for apps, needed: show what the far end asks to add (`Call::added_media`, a watch) and answer it with
    `Call::accept_media`, `accept_media_with_video` or `decline_media`. An app that does nothing takes nothing: the
    request lapses after a minute and the call stays as it was. `PhoneBuilder::added_media` decides without asking:
    `AddedMedia::Receive`, `Exchange` (as before: both ways) or `Refuse`; `Ask` when unset.
  - `dsip-phone`, for apps, needed: `IncomingCall::accept` on a video call no longer starts this phone's camera; use
    `IncomingCall::accept_with_video`, or `Call::add_video` later. `IncomingCall::media` and `IncomingCall::video()` say
    what the call offers: show it before it is answered. A phone that answers by policy sends its video only with
    `AddedMedia::Exchange`. `Call::sends_video()` says whether this phone's own video goes out; `Call::video()` is true
    also for a call it only watches.
  - `Call::add_video` on a call that is only watched turns the camera on. An answer may take a minute: `VideoAsk::Asked`
    until then. While the far end's request waits, or before the call is answered, it does nothing.
  - `dsip-endpoint`: `CallEvent::UpdateOffered` has `adds`, the media (`OfferedMedia`) the update adds; one with none is
    to be answered as it comes. `CallCommand::RejectUpdate` says `user.declined` when it adds media, `media.unsupported`
    otherwise. An update that adds media may be answered for 60 s, any other for 30 s (`Command::Update` has `validity`).
    The descriptors of an offer or answer say the direction its SDP has, and an answer's follow the live sections of
    the offer, also when one that is off stands between them (B§2.1). `MediaRequest::Close` now comes for every call
    whose host was asked for an offer or answer, once, also when the call was never answered.
  - `dsip-media`: `MediaLeg::add_video` gives a section that only receives a source; `MediaLeg::drop_camera`.
  - Bounds, each explained where it is defined: 16 calls ringing at once, 8 of them from people who are no contacts and 4
    from one identity (more are rejected `endpoint.unavailable`; `Agent::set_ringing_limits`, 512 in `dsip-gateway`);
    ended sessions for 5 minutes and 1,000 at most; 256 introductions waiting, 4 of one identity; the links and keys of
    512 devices, 16 of one identity; 100 ICE candidates of each side per description. The oldest that nobody waits for
    goes first, never a call that is up. Contact files load as before.
  - `dsip-core`: `Context` has `seen`, a store of ids asked in place (`SeenStore`); code that builds a `Context` without
    `Context::new` adds `seen: None`.
  - Browser client: the incoming screen says when a call offers video, with "Answer with my video" beside "Answer";
    accepting their video leaves the camera off; the camera goes off again when the far side does not take it, and the
    microphone when the call ended while the browser was asking for it.
- **A revoked device loses its mailbox at once** (§7.4, M§12.4). Revoking a device in the browser client told the relay and
  not the mailbox, which went on serving the device until its delegation ended.
  - Browser client: the revocation goes to the mailbox too, and every `hello` to it presents this identity's revocations.
  - Browser client: it reads why a mailbox refuses its `hello`, says so, and stops when the key or the delegation is not
    accepted. It asked again every fifteen seconds without a word.
  - Browser client: what is sent between a `hello` and its answer waits for the answer. A grant with new presence keys sent
    in that moment was taken for lost, the next one followed the grant before it, and the contact, who no longer held that
    one, could not read our presence.
  - `dsip-messaging-device`: `Messenger::revoke_device` and `set_revocations`; `dsip-wasm` has the same two. `dsip-messenger`
    presents what `set_revocations` was given.
  - `dsip-mailbox`: a revocation in a `mailbox-config` ends every connection of the device, as one in a `hello` did, not
    only the one that had synced live.
  - `dsip-mailbox`: a connection closed because its device did not read is always counted as that; now and then it was
    logged as an ordinary close.
- **`dsip-relay` keeps taking calls and revocations when it is full.** An invite past the memory set aside for calls under way
  is delivered to the devices that are there, and only not kept for one that binds later; it was refused. At the bound on
  grant revocations the identity that holds most gives up the one whose grant ends first (`dsip-broadcast`:
  `Authority::make_room_for_revocation`); every new one was refused.
- **The one-host recipe sets `serve_uri`.** For operators, before running `configure` or `./init` again: the relay and the
  mailbox then accept clients only under `--name` or a `--host` name, on the ports given (`docs/one-host.md`). Clients that
  dial an IP address or another name are refused.
  - `configure --older-clients`, and `DSIP_OLDER_CLIENTS` with compose, write the settings that let clients of `v2026.12.20`
    or earlier go on working; without it they are taken back.
- **What the browser client fetches from addresses others name is bounded.** DID documents, attachments, ratchet trees,
  hints, numbers and `/turn` are asked over `https` only, without following a redirect, without cookies or a referrer,
  within a time limit and up to a size; the numbers are in `web/README.md`.
  - An attachment that lies neither at your mailbox nor at the conversation's hub, or in a conversation with nobody you
    know, is no longer fetched when the message is shown: the message names the host and the size, with a button. One
    declared larger than 32 MiB is not opened.
  - A `did:web` under an IP address, `localhost`, a name without a dot, `.local`, `.internal` or `.home.arpa` is not
    fetched by the client, so such an identity cannot be verified in it unless its document is held (Settings). A page
    served from a loopback host still asks loopback hosts.
  - For operators: a hints node or a relay's `/turn` that answers with a redirect is not followed.
- **Dependencies updated within their versions**: `tokio`, `quinn-proto`, `quinn-udp`, `url`, `rustix`, `curve25519-dalek` 5,
  `hickory` 0.26, `serde`, and `chacha20` and `pin-project-lite`, whose locked releases had been withdrawn.
- **The client's origin tells the browser what the page may do.** Everything the relay answers over HTTP now carries a
  `Content-Security-Policy` made for the browser client (its own script and WebAssembly only, nothing inline, no frames;
  connections over `https:` and `wss:` anywhere, since relays, mailboxes and `did:web` documents are), with
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin` and a
  `Permissions-Policy` that keeps the camera, the microphone and the screen to the origin. Answers passed on from the hints
  node carry them too.
  - For operators: a page of your own under `www` is held to the same policy (no inline script or style, nothing loaded
    from elsewhere), and no page can be shown in another site's frame. An HTTP proxy in front must pass the headers on.
  - The client in a browser reaches a hints node over `https:` only; an `http://` one on the loopback, set by hand, is
    refused now. Use `node_proxy`.
  - New key `hsts_max_age` (`--hsts-max-age`, seconds; `configure --hsts-max-age` on one host): `Strict-Transport-Security`,
    off by default. See `docs/one-host.md` before turning it on.
  - `dsip-relay`: `www::Routes` has `hsts_max_age_s`; `www::BROWSER_POLICY`.
- **The browser client keeps its records encrypted.** The identity with its keys, messages, contacts, links and settings
  are stored in IndexedDB under AES-256-GCM, with a key the browser makes and does not hand to script. `web/README.md`,
  "What the browser keeps", says what that protects and what it does not (script on the origin, a copy of the whole
  profile).
  - For someone using it: nothing to do. At the first load the records in clear are moved; other tabs with the earlier
    client have to be closed, and the page says so. Export the identity (Settings) if you have not.
  - A window that cannot keep a key (some private windows) now stores nothing and says so; before, the identity was
    written to localStorage in clear.
  - A record that cannot be read is reported and left as it is; no new identity takes its place. A write that fails is
    reported, and what depends on it is not sent.
  - For operators: going back to an earlier client is not a downgrade path for its users. The earlier page cannot open the
    store and shows the welcome screen; the records stay, and are there again when this client is served.
- **A contact link asks first.** Opening one shows the identity's whole DID and the name the link suggests, to be changed;
  the contact is added and the introduction sent only when the person agrees. A link does not change the name of a contact
  there is already. Before, opening it did both at once.
- **A contact's status is shown as text.** The label of an audience in a contact's row was put into the page as markup.
- **`window.dsip` is gone from the client as served.** It was there for the headless tests, which now add it to a copy of
  the page (`web/test/page.sh`); `packaging/build.sh dsip-web` refuses to make a release with it. A script of your own
  that used it has nothing to call.
- **A mailbox bounds what one device, identity, address or other mailbox takes of it** (M§4.4, M§5.5, M§5.6, M§6.5,
  M§14.3). `dsip-mailbox`; nothing on the wire is new. Each key is a flag too, and `0` turns a limit off.
  - To check before upgrading:
    - **The state is laid out anew at the first start, and an earlier release does not read it afterwards: copy the state
      directory first.** Nothing is left out, and a start that fails half way leaves the old layout.
    - **A mailbox that is a hub for groups of other mailboxes' identities needs `hub_for = "any"`.** The default, `served`,
      takes a new group only from a device of an identity it serves, or one that moves there with a member it serves;
      others are refused `policy.blocked`. The groups it is the hub of already stay.
    - **`blob_disk_bytes` (100 GiB)** is what the blobs of all owners may take: set it to what the disk has. A mailbox that
      holds more takes no new ones.
    - Other mailboxes, hubs and blob endpoints with a private or loopback address are asked only with `private_addresses =
      "allow"`, or with `ca` or `did_web_ca` given.
    - Behind a TCP forwarder with a public address, set `max_unbound_per_address` and `max_bound_per_address` to 0.
  - Hubs: `max_hub_groups_per_identity` (2,000), `max_group_devices` (1,024, `policy.blocked`), and for what waits for
    members' mailboxes `hub_quota_bytes` (1 GiB, all the groups of one identity) and `hub_group_bytes` (256 MiB, one
    group), past which a deposit is refused `mailbox.quota-exceeded` with `retry_after`; commits have an eighth more.
    A group that moved to another hub does not count once its last items are delivered; there may be ten times as many of
    those.
  - Blobs: a blob is copied from another mailbox, and a ratchet tree fetched, from public addresses, without redirects, no
    larger than its manifest says, in a bounded time, eight at once and two from one host, and only while an item its owner
    has here names it. An owner's quota counts its own blobs and what is being uploaded or copied for it. A blob named as
    a tree is let go only for the identity that named it so. An upload is written as it arrives, to a file that is removed
    if it does not end; past the disk's bound it is `507`.
  - Tables: what a mailbox keeps for its owner has a number (10,000 grants, blocks or groups in a configuration, 1,024
    introductions, 1,024 registered devices, 4 MiB of KeyPackages a device). The hub endpoint an owner registers for a
    group is that owner's only. An identity not served here changes nothing here: its archive is `mailbox.not-served`.
    `key_package_fetches_per_hour` (120, of one identity's by one other).
  - Rates: `envelopes_per_minute` (3,000), `identity_rate_factor` (4) and `service_rate_factor` (20, for a hub whose groups
    are joined here, and for a mailbox that forwards deposits of members of groups hubbed here). Past them a connection is
    read more slowly and nothing is refused; a deposit that another mailbox forwards is refused `mailbox.quota-exceeded`
    with `retry_after`, which its device keeps and deposits again. An identity brings 1,000 first-contact deposits of others
    an hour.
  - Connections: `max_connections` (20,000), `max_unbound_per_address` (256), `max_bound_per_address` (10,000),
    `max_devices_per_identity` (256), `send_queue_bytes` (32 MiB). TLS, the upgrade and the `hello` each have the time a
    `hello` has, and a write 90 s. A connection to another mailbox is closed after a minute with nothing on it.
  - A frame is saved as what it changed, not as the whole service, and frames are verified and blobs read and written with
    the service unlocked.
  - A change is on disk before it is answered `accepted`. An introduction, a grant, a `mailbox-config` and KeyPackages were
    accepted before even when the disk took nothing; they are refused then, as a deposit is, with `mailbox.quota-exceeded`
    and `retry_after`. What the refused configuration said stays in force, a revocation too.
  - A welcome for a group its recipient has already no longer changes where that group's hub is; a hub's new address comes
    from the owner's devices.
  - `/status`: `limits`, `connections.open`, `refused`, `cut_off`, `waiting_bytes`, `storage.blob_disk_bytes`,
    `hubs.fanout_bytes`. `/metrics`: `dsip_mailbox_blob_disk_bytes`, `_fanout_bytes`, `_connections`, `_send_queue_bytes`,
    `_connections_refused_total`, `_cut_off_total`.
  - Library: `MailboxConfig` has the keys above; `Error::LimitReached`, `NotRead`, `NotAnswered`. `limits` and the held
    revocations moved from `dsip-relay` to `dsip-transport` (`dsip_relay::limits` is still there);
    `Connection::connect_to`. `dsip-messaging`: `Hub::{checkpoint, roll_back, has_ordered, is_member}`,
    `Mailbox::uncount`.
- **An object names each member once** (§10.2, §10.3, §19.4, M§12.2, DSIP spec-gap 255). A text in which an object, at any
  depth, names a member twice is refused, whether or not the values are equal: names are compared with their escapes
  decoded, nothing folded or normalized. Before, the last of the two counted.
  - A payload is `payload-not-json` then, a protected header `header-invalid`, an envelope's own text `envelope-shape`
    before a signature is computed, and a sealed plaintext, a sealed presence state, the presence keys of a grant and a
    credential bundle what they are when they are not JSON. A delegation or revocation that does it names nothing.
  - `dsip-core`: new `wire::members_once`, the reader all of these use; it reads in one pass, with serde_json's limit on
    nesting. `Envelope::from_frame` and `Envelope::from_value` take an object only: an array of three strings was taken
    for one.
  - An introduction's cap is of the text received, whitespace included. `verify_frame` of `dsip-wasm` and `dsip verify`
    did not ask for it and do now, and a messaging device passes over a delivered introduction over it.
  - An archive record a device has opened is read as it is, whatever numbers it holds, as before; now pinned by a test.
  - Files and stores of earlier releases open: nothing here wrote a member twice. Configuration: no new keys. Order of
    deployment: none is needed.
  - `spec/` moves to the DSIP commit with the spec-gap 255 vectors (3,300).
- **The object that carries a replaced key agreement key** (M§8.1, M§12.4, DSIP spec-gap 251). The object of the entry
  below, `key-agreement-key`, is registered, and the rules for it are the specification's.
  - It is checked against its schema, whose `key` is exactly 32 bytes of base64url, and refused outside the personal
    group and from another identity's leaf.
  - The delegation of the key held is not verified again when another arrives: an identity that signs with another key
    since does not go back to an older key agreement key.
  - Two copies of one key are joined: the later delegation, and every device either excludes, with the later time for a
    device in both. An unaccounted device (`KeyAgreement::due`) is kept until a current key accounts for it, or for the
    30 days a delegation its revocation covers can last (`KeyAgreement::is_due`).
  - What a key excludes is kept for as long as the key: a leaf of a device revoked long ago, its delegation expired or
    not, still holds the object back.
  - `dsip-schema`: `own_key_agreement::{may_send, excluded}`, `KeyAgreement::{is_due, to_object, from_object}`; `later`
    takes the time; the `own-key` and `own-key-send` vectors. `adopt` takes the older keys and the unaccounted devices of
    the state it is given too, as from a code that enrols a device again.
  - `AgentEvent::KeyAgreementChanged` is said, and `Phone::key_agreement` follows, also when the key stays and the rest of
    the state changes: a host stores it.
  - A key left due to be replaced once more, by a stop between taking it and replacing it, is replaced when the agent (so
    the phone) or the page starts again with the identity key; the page also takes then what its messaging device held and
    the identity did not. `dsip-wasm`: `key_agreement_due`.
  - A revoked device that is not a DID, a `did:dsip` in its one spelling, is refused before anything is stored or sent:
    **`own_key_agreement::replace` returns `Result<_, NotReplaced>`**, `Error::NotADevice` in `dsip-transport`, an error
    from `replace_key_agreement` and `revocation_frame` in `dsip-wasm` and from `revoke-device` in `dsip-msg`.
    `dsip-core`: `did::is_schema_did`.
  - `spec/` moves to the DSIP commit with the spec-gap 251 vectors (3,278); the build needs its `key-agreement-key` schema.
- **A device has one binding at a relay, its newest, whatever the identity** (§13.2, P§3, DSIP spec-gap 250). When a
  device says `hello` for another identity, on a new connection or on the one it has, its binding for the earlier one
  ends then, as if that connection had closed: what comes for that identity is held as for any that is offline, its
  watchers are told, and its retention window and the grace of its presence records begin. Before, a relay went on
  listing the device under both identities, and refused such a `hello` on the same connection
  (`transport.hello-rejected`). A device stays a leg of the attempts it was forked to.
  - `dsip-session`: `RelayAction::Bind` ends another identity's binding; `Unbind` naming an identity the device is not
    bound for does nothing.
  - `dsip-broadcast`: the same for `Binding`. The grace of presence records is per identity and device. **A `Bind` no
    longer says whose messages a device's are: a host calls `Authority::learn_identity`** before it gives one, as the
    relay does.
  - `dsip-relay`: a wake registration made for the earlier identity stays, until the delegation it was made under ends;
    while the device is bound, for whichever identity, it is not woken (W§5.1). `dsip-transport`:
    `waker::Wakes::delegation` takes the identity.
  - **A client that serves two identities at one relay uses a device key for each.** A mailbox is not a relay here: it
    keeps a device's second connection beside the first, and refuses a `hello` for another identity on one.
  - Configuration: no new keys. Order of deployment: none is needed.
  - `spec/` moves to the DSIP commit with the spec-gap 250 vectors (3,245).
- **How long a presence target counts as seen** (§9.3, §13.3, DSIP spec-gap 249). A grant admits a watcher to a target
  the authority has seen: one bound there now, or one whose last binding ended no more than `offline_retention_s` ago,
  across a restart too. Before, dsip-rs's authority counted every identity whose device had ever bound to it, or only
  sent it something, for as long as the process ran.
  - `dsip-broadcast`: new `Authority::offline_retention` (`OFFLINE_RETENTION_S`, 86,400, unless the host sets it) and
    `Authority::restore_seen`. `Authority::learn_identity` no longer makes the identity a target; those given to
    `Authority::new` are targets from the start, as before.
  - `dsip-relay`: the authority has the relay's `offline_retention_s`, and takes the times it needs from the recipients
    the store keeps (Impl): no new table. A state written by an earlier release loads.
  - **At a relay with no store (`offline_retention_s: 0`) a contact's presence can be watched only while the contact is
    bound**: a `subscribe`, a renewal too, is answered `policy.blocked` while it is away, and a watcher asks again. A
    target the operator lists as public (`presence_public`) is known without a binding.
  - Configuration: no new keys. Order of deployment: none is needed.
  - `spec/` moves to the DSIP commit with the spec-gap 249 vectors (3,240).
- **A revoked device and the identity's key agreement key** (§7.3, §10.4, M§6.9, M§12.4, P§12.1, P§12.5, DSIP spec-gap
  236). A sender that learned an identity's delegated key agreement key keeps to it: a later delegation replaces it, an
  earlier one, an expired one's end or a source that names none does not take the sender back, to an older key or to the
  `#ka`. A client that revokes a device replaces the identity's key agreement key, changes every presence key at once
  and follows the grants that carried them; an audience goes on under its new tag, which the grants that follow name
  (before, they named the old one).
  - A device is revoked with `Agent::revoke_device`, `Phone::revoke_device`, or `Identity::revoke_device` where no agent
    runs. The new key is random, never derived (Impl), and replaced whatever the reason (Impl; a MUST for `lost` and
    `compromised`). It is kept before anything is sent, and what a stop leaves undone is done at the next start.
  - The identity's other devices get it in the personal group, as an object `key-agreement-key`, once no device it is
    withheld from has a leaf there; a device without a personal group is given it by its host, with
    `adopt_key_agreement`. Two devices that revoke at the same time end with one key that neither revoked device has.
  - `dsip-schema`: `own_key_agreement` (`KeyAgreement`, `Adopted`); `key_agreement::{hold, current, verify_undated,
    must_replace_after}`; the `after-revocation` vectors.
  - `dsip-transport`: **`KeyAgreement` gains `retired`, `withheld` and `due`**: make it with `KeyAgreement::new`. A host
    that keeps the secrets itself keeps these too. `Identity::{replace_key_agreement, revoke_device,
    adopt_key_agreement, publish_in}`; **`issue_key_agreement` refuses a key the identity replaced**
    (`Error::KeyAgreementReplaced`); `Agent::{revoke_device, replace_key_agreement, adopt_key_agreement,
    key_agreement, replaced_audience_tags}`; **`AgentEvent::KeyAgreementChanged`**, on which a host publishes its hint
    again and stores the state.
  - A grant of such a change that never went out is passed over: the next one follows the grant the contact holds
    (`ContactFile::grants_unsent`, `Core::{grant_sent, unsent_grants}`). A host that delivers `IssuedGrant`s at a mailbox
    says so with `Agent::grant_delivered` or `Phone::grant_delivered`.
  - `dsip-messenger`: new `Output::GrantDelivered`, when a grant that `deposit_grant` kept is accepted later: a host tells
    its calling engine then (`Phone::grant_delivered`), as it does after `true`. Of two grants kept for one grantee that
    follow the same message only the later is deposited (Impl): the earlier has keys and an audience tag of the key
    agreement key before.
  - `dsip-messaging-device`: the delegation of an identity the user has dealt with, or one a held or queued grant names,
    is kept after it expired, as that of a group's member is.
  - `dsip-phone`: `Phone::{revoke_device, adopt_key_agreement, key_agreement}`, the last a `watch::Receiver` to follow.
  - `dsip-endpoint`: **`PresenceSealing` gains `audiences`**, the labels sealed; without it an audience keeps its old
    tag when the key changes. `Core::{set_key_agreement, hold_earlier_secrets, repeat_presence_change,
    sealed_audience_tags, replaced_audience_tags, presence_change_waits}`. `dsip-broadcast`: `Publisher::rename`.
  - `dsip-messenger`: **`engine_identity_with` takes the `KeyAgreement`**, not its 32 bytes. `dsip-messaging-device`:
    `Messenger::{key_agreement, set_key_agreement, devices_to_remove}`; **events `key_agreement_key` and
    `key_agreement_key_sent`**: on the first a host stores the state and gives it to its calling engine.
  - `dsip-wasm`: `replace_key_agreement`, `adopt_key_agreement`; the identity JSON gains `key_agreement`; `Endpoint` and
    `Messenger` gain `set_key_agreement`, and `Messenger` `remove_device`. `did_document` and `hint_frame` name the
    delegated key. The browser client's **Revoke** does all of the above and removes the device from its groups.
  - `dsip-msg`: `revoke-device <did> [reason]` replaces the key and names it in the identity's document.
  - Files written by earlier releases open. An earlier release opens the new ones, uses the current key and drops the
    earlier ones and the record of what is withheld when it writes the identity: what was sealed to an earlier key does
    not open there. A device of an earlier release ignores `key-agreement-key` and goes on with the key it has: update
    an identity's devices before one of them revokes another.
  - `spec/` moves to the DSIP commit with the spec-gap 236 vectors (3,238).
- **What a service fetches from, and sends to, a host that someone else named is bounded** (§8.1, §8.4, W§2.1, W§5.3; no
  wire change). A `did:web` names the host its document is on, and a device's registration names the push gateway the
  relay and the mailbox ask. The spec leaves the bounds open; all of them are this implementation's (Impl).
  - `dsip-transport`: new `outbound`. These requests are `https` to the host that was named: no redirect is followed, no
    proxy is taken from the environment, a URL with user information is refused, and only a `200` counts. An answer is
    read in pieces up to a cap: 262,144 bytes for a document (the largest of the vectors has 8.5 KB; a listed revocation
    takes about 5 KB) and 65,536 for a gateway's answer.
  - **The relay, the mailbox and the push gateway ask public addresses only**, unless `private_addresses` says otherwise.
    The addresses a name resolves to are judged as the connection is made. A client still asks any
    (`DidWebResolver::new`, `WakeClient::new`): its user's own servers are often on the network it is on. New
    `with_addresses` on both.
  - `dsip-core`: new `did::did_web_url`, which reads a `did:web` strictly: a DNS name (no IP address, as the method says),
    an optional `%3A` and port, and path segments that are not empty, not dot segments, and hide no separator. Any other
    `did:web` has no URL and is not fetched.
  - `dsip-core`: `did::missing_web_dids` names a document only when it could make the frame verify: not when the
    signer's key is known and its signature does not hold, nor for a delegation of another device.
  - `dsip-transport`: at most 32 documents are fetched at once, 4 from one host, others waiting within the 5 s. At most
    4,096 documents and 32 MiB are held, and 4,096 failures. `WebDocuments::CONCURRENT` is gone.
  - `dsip-transport`: new `resolver::Fetches`. A `hello` has at most two documents fetched for it and no other first frame
    has any; a bound connection has 60 at once and one a second after that. On a relay's they are for the bound device's
    own frames. Past that a frame is verified with what is held.
  - `dsip-endpoint` (`Core`): asks for no document for a frame that has expired or is for someone else, nor, with
    `first_contact_required`, for an `invite` from an identity it does not admit, which it refuses either way; an
    `introduction` still has its sender's fetched. At most `RESOLVE_MAX_DOCUMENTS` (512) fetched documents are held.
  - `dsip-transport`: a waker has at most 128 requests to gateways under way, 16 to one, and 1,024 waiting, each while its
    wake is of use and a minute at most. With `wake_gateway`, kept registrations of a gateway that is no longer listed
    are dropped at start.
  - `dsip-push`: a request is judged by its size, its address's rate, its times and its id before a document is fetched for
    it or a signature is checked, and none of that holds up another request. New bounds besides those per handle and per
    waker: per platform token, per public address, on enrolments, on connections, and on how long a request may take. A
    token that is not hex is not sent to APNs, and one FCM calls invalid ends its handle as an unregistered one does.
  - `dsip-push`: new `waker` (repeatable): the relays and mailboxes it pushes for. Unset, any, as before.
  - API: `resolver::web_documents` takes an `Addresses`; `dsip_push::GatewayConfig` has `wakers`, and `Limits` new
    fields; `Error::Fetch::source` is an `outbound::Failure`.
  - Configuration, all optional. Relay, mailbox and push gateway: `private_addresses` (`allow` or `refuse`; unset, `allow`
    when `did_web_ca` is set and `refuse` when not). Push gateway: `per_token` (60 a minute), `per_address` (6000),
    `enrolments_per_address` (300), `max_connections` (4096), `max_connections_per_address` (64), `waker`.
  - **To check before upgrading**: (1) a relay, mailbox or push gateway whose `did:web` users, wakers or push gateways have
    private addresses, with certificates of the public web PKI: set `private_addresses = "allow"`. A gateway in
    `wake_gateway` needs nothing. (2) A `did:web` host that redirects to its document must serve it itself. (3) A
    service that reached the internet through `HTTPS_PROXY` needs a direct way out. (4) A push gateway behind a proxy on
    the same host: the proxy must append the client's address to `X-Forwarded-For`; without it, all requests are taken as
    the proxy's and have no bound per address. Behind a proxy with a public address, all count as that one: raise
    `per_address` and `max_connections_per_address`. A proxy that reaches it from a private address that is not loopback
    (a container network) is not asked for the header, and its requests have no bound per address either.
  - Order of deployment: none is needed.
- **A mailbox release takes effect 604,800 s after it is asked for, and any device of the identity cancels it** (M§4.1,
  M§4.3, M§5.7, DSIP spec-gap 237). `mailbox-config` `release: true` deleted everything the mailbox held for the identity
  at once, on the word of one device. Now it is answered `accepted` and waits; the identity is served as before
  meanwhile and keeps its place; `release: false` cancels; a second `release: true` does not move the time. The operator's
  `dsip-mailbox admin release` still acts at once.
  - `dsip-messaging`: `Enrolment::release` emits `accepted` alone, and `Enrolment::advance` the `released` that follows.
    New: `Enrolment::cancel_release`, `release_at`, `releases`, `restore_releases`, `enrolment::T_RELEASE_S`,
    `wire::release_at`.
  - `dsip-mailbox`: a waiting release is saved with the state, and one that came due while the service was down takes
    effect when it opens. The `hello` to a device of the identity says when (`capabilities.mailbox.release_at`). When a
    release begins to wait or is cancelled, the connections of the identity's other devices are ended once, so that they
    bind again and learn of it (Impl). A device whose delegation has ended is refused `policy.blocked` for a release too.
    `admin enrolments` and `/status` (`releases_waiting`) show what waits.
  - `dsip-messaging-device`: new `Messenger::mailbox_hello` (the host gives it what the mailbox's `hello` said, at every
    binding), `cancel_release`, `release_at`, `release_due`; new events `Ui::ReleaseWaiting` and `Ui::ReleaseOver`. The
    device tells its user and does not cancel by itself (Impl).
  - `dsip-messenger`: new `Messenger::release` and `cancel_release`. **A host that sent `engine_mut().release()` and then
    called `hold_offline()` calls `Messenger::release` instead**; it stays offline by itself once the release took effect.
  - `dsip-transport`: `Connection::hello_answer` takes `&mut self`: a `hello` said again replaces what the first said.
  - `dsip-msg`: `release` waits; new command `release-cancel`. Browser client: a waiting release is shown under Messages,
    with a button that cancels it.
  - Configuration: no new keys. Order of deployment: mailboxes before the clients that ask for a release: one on
    `v2026.12.20` deletes at once and takes `release: false` for nothing. A state written by an earlier release loads with
    no release waiting, and an earlier release that opens this one's state forgets those that wait.
  - `spec/` moves to the DSIP commit with the spec-gap 237 vectors (3,220).
- **A number in a payload is an integer from -(2^53-1) to 2^53-1, written with digits only** (§10.3, DSIP spec-gap 247):
  `0`, or an optional `-`, a digit from 1 to 9 and further digits. A fraction, an exponent, `-0` and anything outside the
  range are refused as written, whatever value a parser gives them, in a member nothing reads too. Before, 2^53, 2^64 - 1
  and the like were taken in a payload, and any number at all in a protected header.
  - `dsip-core`: `wire::parse_payload` reads the text's numbers (one pass over the bytes, nothing copied) and answers
    `payload-float`; `1e400`, which serde_json calls a syntax error, is `payload-float` too. `ProtectedHeader::parse`
    answers `header-invalid`. `delegation::names`, `times`, `mls_key`, `capabilities` and `revocation_unchecked` read
    nothing from a credential that parse refuses, and `did::missing_web_dids` nothing from such a header. New:
    `wire::numbers_are_integers` (a text), `wire::holds_only_integers` (a value), `wire::MAX_INTEGER`. Removed:
    `wire::contains_float`.
  - With it, by the same parse: a sealed body and a sealed introduction, card or wake hint (`sealed-plaintext-invalid`), a
    credential bundle (`credentials-invalid`), a `key-rotation` record, a leaf's delegation.
  - `dsip-messaging`, `dsip-mls`, `dsip-messaging-device`: the plaintext of an MLS application message is read by that
    parse (dropped as `payload-float`), and so is `dsip_conversation` wherever it is read: a Welcome whose
    `dsip_conversation` is no such JSON object is dropped and leaves no group behind, a commit that would set one is
    refused. New: `dsip_mls::conversation_value`, `dsip_messaging::wire::read_payload`. Removed:
    `dsip_messaging::checks::has_float`.
  - **What a host gives to send is held to it before it is signed**: `dsip_endpoint::Core::sign_payload` and
    `Core::command` (an invite's `claims` and `patch`, an `info`'s `data`) return the new `Error::NumberRange`, and
    `dsip_messaging_device::Messenger::send` an error, where such a message was sent and refused by every receiver. A
    page's clock with a fraction (`Date.now() / 1000`) stays fine: times are cut to seconds before they are written.
  - Configuration: no new keys. Order of deployment: none is needed; nothing released writes such a number of its own.
  - `spec/` moves to the DSIP commit with the spec-gap 247 vectors (3,216).
- **The one-host recipe's coturn relays to public addresses and its own clients only** (`packaging/one-host`, both
  `configure` and the compose's `init`). Private, shared, link-local, loopback and multicast peers are refused, and
  there are no TCP relay addresses. One client address may hold 24 allocations, of 8 Mbit/s each way.
  - **Open 49160–49999/udp in the firewall before running `configure` or `./init` again**: the relayed ports were
    49160–49200. A TURN server set up by hand needs the same settings (docs/one-host.md §4).
  - `dsip-relay`: the username minted at `/turn` is `<expiry>:dsip-<tag>` and no longer `<expiry>:dsip`, with a keyed
    tag of the client's address, by which coturn counts `user-quota`. `Routes::turn_credentials` takes that address.
  - `dsip-transport`: a device takes at most four servers from a relay's `/turn`, for at most a day. `TurnServer` and
    `dsip-media`'s `TurnConfig` print without their password.
- **A grant may wait 7 days for its grantee** (§19.4 "Validity of a grant's delivery", §12.9, M§14.1, DSIP spec-gap 254).
  A grant is signed with an `expires_at` 604,800 s after `issued_at`, or at its `valid_until` if that comes first; it was
  30 s, so a requester who was offline when its introduction was answered never got the answer. `expires_at` bounds only
  the delivery: a grant received in time is held until its `valid_until`, as before.
  - `dsip-core`: envelope stage 9 takes a `grant` of any age until its `expires_at`, and no more than 300 s in the future;
    `expires_at - issued_at` over `GRANT_MAX_VALIDITY_S` (new, 604,800) is `RejectCode::GrantValidity`
    (`grant-validity`).
  - `dsip-endpoint` (`verify_frame`), and with it every endpoint and the relay: a grant's id is tracked until its
    `expires_at`, across a restart where ids are kept. A relay with no store keeps none: it may pass a grant on a second
    time, and the endpoint refuses it (§12.9). A mailbox tracks the ids of deposits, not of what they carry: a grant
    deposited again is accepted (M§14.1), and the device ignores the copy.
  - `dsip-endpoint` (`Core`) and `dsip-messaging-device` (`Messenger::grant`, and the grant a device gives a successor's
    creator) sign the longer `expires_at`: answers, renewals, changed shares and cards, re-grants for a rotated key.
  - `dsip-messenger`: `Messenger::deposit_grant` keeps trying for as long. The wait between two deposits doubles to an
    hour, past the 60 s it stopped at; after the messenger has connected again, what had no answer is tried at once. A
    refusal `policy.rate-limited` with `retry_after` is waited out, no longer final. At most 256 grants are kept, the one
    that expires first giving way (`Output::GrantUndelivered`), and 8 are deposited a tick (all Impl).
  - A grant kept is not deposited any more once a grant that follows it is given to `deposit_grant`, once its grantee is
    blocked (`set_blocked`; `deposit_grant` to a blocked identity is an error), or once the host says it was withdrawn.
    **A host that revokes a grant says so**: new `dsip_messenger::Messenger::withdraw_grant` and `withdraw_grants_to`
    (`dsip-messaging-device`: the same, and `grants_reconnected`).
  - A relay holds a queued grant for `offline_retention_s` (a day by default) or until its `expires_at`, whichever comes
    first. It counts in the queue's bounds as an envelope of any other type, and does not give way.
  - Configuration: no new keys. Order of deployment: none is needed. An endpoint on `v2026.12.20` refuses a grant older
    than 300 s that a relay delivers (`replay-window`), and takes one of any age from its mailbox. A mailbox on it holds
    a grant until its `expires_at` once it has it, but refuses the deposit of one older than 300 s: the messenger then
    says `Output::GrantUndelivered`. A grant signed for 30 s by such an endpoint is taken as before.
  - `spec/` moves to the DSIP commit with the spec-gap 254 vectors (3,197).
- **A hint is also put beside the credential bundle it names** (DHT Hints Profile §3, §4, DSIP spec-gap 252). In an
  overlay of more than 20 nodes the nodes closest to a hint's key and those closest to its bundle's differ. The
  bundle's nodes held no hint that names it and dropped it after 300 s, and a reader then found the hint and nothing to
  verify it with. Now whoever puts a hint puts the bundle first, and then the hint at the nodes closest to its own key
  and at those closest to the bundle's: a node that a client publishes through, and every node for what it holds.
  Measured with 80 nodes in one process, for 20 identities a run: 48 to 88 of 160 lookups found a hint that verifies
  301 s after it was put; now 160 of 160.
  - `dsip-dht`: a put that fails, in part or whole, does not stop the others. The bundle's puts have ended before the
    hint's begin; they ran at once before. A hint that a newer one overtakes meanwhile is not put:
    `Handle::publish` returns `Error::Superseded` (HTTP: 409).
  - `dsip-dht`: `PublishOutcome::acknowledged` (HTTP: `acknowledged`) counts the nodes of both places, each once: up to
    40, 20 before. In an overlay of 20 nodes or fewer nothing changes: each node is sent a hint once.
  - `dsip-dht`: a node stores a record however many nodes it knows to be nearer to its key. libp2p's record lifetime,
    which made it acknowledge and drop such a record, is off: a hint carries its own.
  - `dsip-dht`: the paced pass goes round a store of a few records in one `republish_interval`; one of two records took
    half as long again. At most `node::MAX_PUTTING_AGAIN` (1,024) hints are put again at a time (Impl). A
    `republish_interval` over `node::MAX_REPUBLISH_S` (1,200 s) is used, with a warning at start.
  - `dsip-dht`: new `record::puts`, `Put`, `PutKind` and `run_puts_vector`; `dsip vectors run` runs `check: "puts"`.
  - Cost, in an overlay of more than 20 nodes: a hint takes two lookups, as before, and 60 requests in place of 40; up
    to 40 nodes hold it with its bundle and put it again, 20 before. A reader asks for nothing more.
  - Configuration: no new keys; keep `[overlay] republish_secs` at 1200 or less. Order of deployment: none is needed.
    A node on `v2026.12.20` drops some of the hints put beside a bundle, so the gain is whole once the nodes are upgraded.
- **A full hints store sheds the farthest hints, and does not refuse new ones** (DHT Hints Profile §4, DSIP spec-gap
  245). The store is bounded in bytes. At the bound the hint farthest from the node's own id goes, with the bundle it
  names; it is as far as the nearer of its own key and its bundle's (spec-gap 252). A new hint is dropped only when it is
  the farthest itself. Before, a store at its bound refused every
  new key, so that whoever came first kept everyone else out.
  - `dsip-node`: new `[overlay] max_store_mb` / `--max-store-mb`, default 4096: about 100,000 hints with their bundles.
    `max_records` has no default any more. A config that sets it still starts, and is bounded by it too: the store sheds
    at whichever bound it comes to first. A store written by an earlier release is measured once when it is opened (30 s
    for 100,000 records, before the node serves); one that is over the bound comes down by about 250 hints a second.
  - Hints and the bundles they name have fifteen sixteenths of the store, bundles that no held hint names the last one,
    so that these never take a hint's place (Impl). What is past its time goes first.
  - `POST /dsip/v1/hints` at a node that has no place for the hint: `202` with the new field `held: false` when a peer
    took it, `503` with `Retry-After` when none did. `POST /dsip/v1/credentials`: `503` when there is no place. `held` is
    `true` otherwise.
  - A node limits what it accepts in 1200 s (Impl): from one overlay peer four times `max_store_mb` and at least 16 GiB
    (`[limits] accept_per_peer_mb`; what is put again unchanged does not count), and from one HTTP client 20,000 records
    (`[limits] http_accepted_per_ip`, `429` beyond). `0` turns either off.
  - `/dsip/v1/node` and `/metrics`: `bytes`, `max_bytes`, `shed`, `no_room`. The store is flushed after every 64 MB
    written besides once a minute, so that the file does not grow far past what it holds.
  - `dsip-dht`: new module `room` (`Bounds`); `DiskStore::open` takes the node's id as an `Option` and `Bounds`; new
    `DiskStore::place`, `Placed`, `bytes`, `bounds`, `shed`, `has_place`, `keep_books`, `trim`; `max_records` and
    `DEFAULT_MAX_RECORDS` are gone, for `DEFAULT_MAX_BYTES`. `NodeConfig`: new `max_store_bytes`,
    `accept_per_peer_bytes`; `max_records` is an `Option`. New `Error::NoRoom`, `PublishOutcome::held`. `dsip-node`: new
    `Limits::accepted_per_ip`.
- **A relay bounds what one device, sender, identity or address takes of it** (§13.2, §13.3). Nothing on the wire is new.
  `dsip-relay`; each key is a flag too, and `0` turns a limit off.
  - The `rate_limit` in the relay's `hello` is enforced, and says what is configured: `envelopes_per_minute` (600) and
    `invites_per_minute` (30) for a device, a minute's worth at once and the rate after that, and `identity_rate_factor`
    (4) times as much for an identity's devices together. Every frame counts before it is verified, a `hello` too; an
    `invite` counts again once it is. Each one refused is answered `transport.rate-limited` with `retry_after`; past a
    quarter as many refusals in a minute the connection is closed. Before, the numbers were advertised and not applied.
    **A gateway is one device: raise `invites_per_minute` on the relay of a busy one.**
  - `send_queue_bytes` (32 MiB): when more waits to be written to a device, its connection is closed, and what comes for
    it is held as for any device that is offline (§13.3). What a device gets from the queue when it binds does not count,
    however much it is. Every write has 90 s, and a write that is stuck does not keep the relay from seeing that the
    connection is silent.
  - An envelope that was held, and that a connection ended without delivering, is held on in its old place. Before, it was
    gone once the device had bound. An `answer`, `progress` or `reject` for a caller that is away for the moment, and a
    `cancel` for a callee that is, are held for the device too (or refused, by a relay that holds nothing).
  - `queue_sender_bytes` (an eighth of `queue_budget_bytes`, at least 1 MiB): one sender identity's share of the
    store-and-forward budget. Past it that sender is refused `transport.routing-refused`, and an introduction is dropped
    silently (§19.4). Attempts under way and publications have each a budget of the same size, with the same share.
  - A frame is kept in memory only while its envelope is queued or its invite may still go to a device that binds.
    Before, every frame was kept until it expired.
  - `max_connections` (20,000), and for one public IPv4 address or IPv6 /64 `max_unbound_per_address` (256) and
    `max_bound_per_address` (2,000). Loopback, private, shared (100.64.0.0/10) and link-local addresses count in the
    total only: a proxy may be behind them. `max_devices_per_identity` (256). A `hello` past one of them is refused
    `transport.rate-limited`.
  - The authority takes at most 256 publications of one publisher, 16 statements about a publication, 128 presence records
    and 1,000 subscriptions of one device, and 200,000 revoked grants in all (Impl; `transport.routing-refused` beyond).
    A publication that is over is forgotten a day after its record expired, and so is the identity of a device the relay
    does not know any more.
  - The proxy to the hints node (`node_proxy`) forwards the requests a node serves and no other (404, 405), with a body no
    larger than the node takes (413) and of one clear length (400, 411), and gives up on a client or a node that does not
    go on. `/metrics` of the node is not reachable through it, as before. Files are read off the async workers.
  - `/status`: `limits`, `connections.open`, `refused`, `cut_off` and `waiting_bytes`, `queues.sender_bytes` and
    `attempt_bytes`. `/metrics`: `dsip_relay_connections`, `dsip_relay_connections_refused_total`,
    `dsip_relay_cut_off_total`.
  - The status port (relay and mailbox) answers a request only when its `Host` is `localhost`, a loopback address or an
    address of the port, or absent from an HTTP/1.0 request, else 403; and it outlives a connection it could not accept.
    **A scraper that reaches it by a name must use the address.**
  - Library: `RelayConfig::rates`, `connections`, `send_queue_bytes`, `queue_sender_bytes`; new module `limits`; new
    `Error::LimitReached`, `TooFast`, `NotRead`. `dsip-session` (`Relay`): `hold`, `may_add_legs`,
    `outcome_may_come_from`, `undecided`. `dsip-broadcast` (`Authority`): `forget_identity`, `forget_publications`,
    `revocations_held`, `record_ids`, `audiences_of`.
- **The limit on introductions for one recipient bounds what is held, and is not answered** (§19.4, §13.3, M§14.1, DSIP
  spec-gap 240). Only a sender over its own limit is answered `policy.rate-limited`. At the recipient's limit
  (`intro_limit` within `intro_window`) and at the hold bound (`inbox_cap`) a new introduction is accepted as any other
  and takes the place of the oldest one held for that recipient, for good: it does not come back after a restart.
  Before, the first few in a window kept everyone else out: refused at the limit, not held at the bound.
  - The inbox is the recipient identity's: what is sent `to` one of its devices is counted and held with what is sent
    `to` the identity. A relay takes the devices it knows, a mailbox those registered with it; a mailbox did not hold
    first contact `to` a device before.
  - Mailbox: a grant nobody asked for is held in the same bound and gives way like an introduction. An answer the owner
    asked for, and what follows a grant it holds, are in no count and do not give way. The item that goes and the one
    that comes are one transaction. A sender's budget is still counted over the whole service, and answered.
  - Mailbox: `accepted` for first contact carries no `cursor` (M§14.1). There was one only when the item was held, and it
    counted the owner's items. Senders on `v2026.12.20` do not read it.
  - Mailbox: what the owner's quota counts of first contact (spec-gap 241, below) is in no count of the inbox's, so what
    gives way never changes the bytes used.
  - `dsip-messaging-device`: a device takes a delivered introduction or grant that is `to` its identity, `to` itself, or
    `to` another device of its identity, which it tells by a leaf of it in a group they share (its personal group) whose
    delegation verifies. Before, only what was `to` the identity; anything else is dropped as before. New:
    `first_contact::received_by`, and `Grant::to`; `received` and `received_with` are as they were. A grant `to` a device
    does not take the place of one held `to` the identity, which is the one a mailbox admits (Impl). `introduce` with a
    device this device shares a group with lists, and seals to, the identity it acts for (§19.4).
  - Relay: at `inbox_cap` an envelope of any other type takes the place of the oldest introduction in its recipient's
    queue, for good, and nobody is told; it is refused `transport.routing-refused` only when that queue holds none. Before,
    introductions could fill the queue and have a contact's `invite` refused. The queue is the one that is full: an
    identity's and each device's are bounded each by itself (Impl). An envelope that is refused for another reason (it
    does not fit in `queue_budget_bytes`, or the recipient is not known) takes nobody's place.
  - Relay: nothing but an introduction gives way. `inbox_cap` is, for an introduction, over the
    queues of the identity and its devices together. Where nothing held can give way, or the new one does not fit in
    `queue_budget_bytes`, it is dropped silently. Introductions delivered to a bound device count toward the limit too
    (Impl). The relay follows 200,000 senders and as many recipients at once, each by itself; past that a new sender is
    answered `policy.rate-limited`, as before, and a new recipient's inbox is at its limit (Impl).
  - An introduction with a `contact_token` is counted like any other: neither service can tell a valid token (Impl).
    `dsip-messaging` takes `token: true` in a `first_contact` event from a host that can.
  - `dsip-messaging` (`Mailbox`): a state of an earlier release loads. The introductions in it count and can give way;
    grants in it do not, since it does not say which were asked for (Impl). A limit of 0 is answered with the whole
    window; it ended the connection before. The senders with nothing left in the window are looked for once in an eighth
    of it, not at every deposit.
  - `dsip-session` (`Relay`): `inbox_identity`, `held_for`, `oldest_introduction`.
  - Configuration: no new keys, and the defaults are as they were. Order of deployment: none is needed.
  - `spec/` moves to the DSIP commit with the spec-gap 240 vectors (3,187).
- **A mailbox takes a cursor only as it issued it** (M§5.4, DSIP spec-gap 253). `since` and `ack_through` are compared as
  text: another spelling of an issued cursor's number (upper case, a sign), and the number 0, are refused
  `mailbox.cursor-invalid`, with nothing acknowledged, deleted or bound. Before, they were taken for the cursor. An
  `ack_through` beyond every cursor issued was refused already, and a lower one took nothing back. A device that sends
  back the cursor it was given sees no difference; on the refusal it syncs from `null`, without `ack_through`, as before.
  - `dsip-messaging`: `mailbox::cursor_num` is `None` for what `mailbox::cursor` does not produce.
- **A mailbox goes by the limits it is configured with, also after a restart** (§19.4, M§7.4, M§6.5). One with saved
  state went on with `intro_limit`, `intro_window`, `inbox_cap`, `handover_wait` and `mls_retention` (for the groups it
  hubs) as they were when the state was first made: a changed setting reached only the owners and the groups that came
  after it. Now the configuration holds for every owner, configured or enrolled, for the first contact of those not served
  here, and for every hub, a state of an earlier release included.
  - A lowered first-contact limit removes nothing by itself: what is held stays until the next introduction needs the
    room, and then the oldest go until the bound is kept to. With `inbox_cap` 0 nothing new is held, and what is held
    stays for its owner. A shorter `mls_retention` counts for what a hub has queued already, as M§6.5 has it: a member
    that has acknowledged nothing for longer loses its queues when the hub's clock next runs.
  - `admit` is as it was: the owner's, set with `mailbox-config` (M§5.7), and the configured one is what a new owner
    starts with. An owner served before a change of the configured one keeps what it had (Impl: a state does not say
    whether the owner chose it).
  - `retry_after` of a sender over a limit that was lowered says when there is room for it again.
  - **Before updating, check these settings**: one changed since the mailbox first ran takes effect with this release.
  - `dsip-messaging`: `Mailbox::set_limits`, `Hub::set_retention`.
- **What an existing contact sends next is not counted as first contact at the mailbox** (M§5.7 `grants_held`, M§14.1,
  DSIP spec-gap 241). A device lists the grants it holds, each with the identity that issued it. A `grant` deposit from
  that identity that follows a listed one (a renewal, a changed share or card, a re-grant for a rotated key) is stored
  whatever the first-contact limits have taken, the service-wide budget among them, and its own id takes the entry's
  place, so the one after it is too. From another identity it is counted and limited as before, and the entry stays.
  The mailbox enters one itself: the grant that answers an introduction listed with the identity it was sent to
  (`introductions`). The answer to an entry of `introductions_sent` alone it does not.
  A grant deposited again after a lost `accepted` passes too, while its own id is entered from its identity; it is stored
  as a further item. When the user blocks an identity its entries go (`mailbox-config` `dropped_contacts`), and what it
  sends next is first contact again.
  - `dsip-messaging` (`Mailbox`): `mailbox-config` `grants_held: [{id, from}]`, durable and added to. At most
    `GRANTS_HELD_KEPT` (512; the spec asks for no fewer than 256) an owner, the one listed longest ago making room, and
    an id has one entry however often it is listed (Impl). `solicited` is true of such a grant too;
    `answers_introduction` is what it was before. A `first_contact` event may carry `grant`, the grant's own id beside
    the deposit's.
  - `dsip-messaging` (`Mailbox`): `dropped_contacts: [identity]` removes the `grants_held` entries from, and the
    `introductions` entries to, each identity, with an `introductions_sent` entry of the same id, before the lists
    of the same message are added. No record is kept.
  - `dsip-messaging-device`: `Messenger::set_blocked` (the block list it had) now also has the mailbox told to drop the
    identities newly blocked, until it accepted; no grant of a blocked identity is listed, and those still held when it
    is unblocked are listed again. A second copy of a grant held is ignored: no second `Granted`.
  - `dsip-mailbox`: the entry's replacement is saved in one transaction with the item. A state of an earlier release
    loads. A device registered `callers: granted` is not woken for such a grant: it answers no introduction (W§5.1;
    Impl).
  - `dsip-mailbox`: the sender of a `grant` deposit is the identity its signer acts for, also when the grant names the
    device in `from`, as every grant a calling engine issues does. Before, the device was compared with `introductions`,
    so such an answer was not the one asked for (since spec-gap 239), and the limits counted it by device.
  - `dsip-messaging-device`: the messenger lists the grants it holds, once it has caught up and
    on its ticks: at most 256 a message, each once, also one the mailbox has entered (Impl), and
    all of them again at another mailbox, or at one that answers `mailbox.cursor-invalid` or released the identity. New:
    `Messenger::note_grants`, every grant the calling engine holds; `set_grants` notes those it is given.
  - `dsip-messaging-device`: a grant that came through the mailbox unasked, from an identity the user has not dealt with, is
    held as before and not listed, so that the grants of many strangers do not put the contacts' entries out of the
    mailbox's 512 (M§5.7, spec-gap 240). It is listed once the user deals with that identity: an introduction or a grant
    made for or queued to it, a conversation opened with it, or content this identity sent in a direct one (Impl). New:
    `Messenger::dealt_with` (also in `dsip-wasm`), for what the user did on the calling side; the web client says whom it
    granted, introduced itself to, or holds a grant from. The 4,096 identities dealt with last are kept (Impl). A
    grant said by `note_grants` or `set_grants` that the messenger does not hold counts as asked for; one it holds stays
    what it was. A state of v2026.12.20 loads, and says only by the content sent whom the user dealt with, so its host
    calls `dealt_with` for the others.
  - `Messenger::grant` and `Messenger::accept_request` take `&mut self`.
    `Messenger::release` takes `&mut self`.
  - What an existing contact sends counts toward the owner's quota (M§4.4): a grant that follows a held one, or is
    deposited again, is refused `mailbox.quota-exceeded` past it, with nothing changed, so its retry passes once there is
    room. The answer to an introduction and unsolicited deposits are not counted, as before. Grants stored by an
    earlier release count as 0 bytes (Impl); they are held no longer than their `expires_at`.
  - `dsip-messenger`: `Messenger::deposit_grant` deposits a grant this identity issued and keeps one the mailbox could not
    store, or that had no answer, with the device's state: deposited again on `tick` until its `expires_at` (Impl: a
    mailbox takes the same envelope no longer), then `Output::GrantUndelivered`. Before, a host had to do this itself
    with `first_contact_frame`, which stays. `dsip-messaging-device`: `grant_outbox`, `Messenger::queue_grant`,
    `grants_due`, `grant_answered`, `grants_undelivered`.
  - The list goes in a `mailbox-config` of its own. So does `dropped_contacts`. A mailbox from before
    this refuses either (`schema-invalid`) and nothing else: the messenger says so as a `drop`, and sends the next a day
    later, or when another identity is blocked (Impl).
  - `dsip-endpoint`: `Core::held_grants`. `dsip-transport`: `Agent::held_grants`. `dsip-phone`: `Phone::held_grants`, the
    signed grants held, now and as they change. `dsip-wasm`: `Messenger.note_grants`; the browser client calls it.
  - **Order of deployment: mailboxes before clients.** A client that is first loses nothing but the lists.
  - `spec/` moves to the DSIP commit with the spec-gap 241 vectors (3,181).
- **Which credential bundles a hints node keeps** (DHT Hints Profile §4, DSIP spec-gap 244). The bundle that the held,
  unexpired hint of a subject names is kept, whatever else arrives. One that no held hint names is kept 300 s from when
  it was put or stopped being named; there are at most four of those a subject, and a fifth takes the place of the one
  unnamed longest. Before, a node kept a bundle at least an hour after it was last stored and four a subject in all, and
  a fifth could take the place of the named one. Putting a bundle again no longer extends its time.
  - What is due is judged by time: a bundle past its time is not returned and no hint is verified with it, also before
    the paced pass deletes it. A hint that has expired or whose bundle is not held is not stored.
  - A publisher that posts the bundle and the hint again at `424` needs no change; every client and waker here does,
    and those of `v2026.12.20` do.
  - The paced pass puts a held hint's bundle just before the hint, so that a peer which dropped it holds it when the
    hint comes; before, the two went out at different times in the pass (Impl). A hint published through a node and
    since replaced there by a newer one is no longer put again by it, which put the older one back in its own store.
  - A bundle's revocations are verified when it is stored if a hint of its subject is held, so they are kept even when
    no hint of the subject is verified before the bundle goes (Hints Profile §4 step 2; Impl).
  - Store: a new table, `bundle-state`, holds the order of puts and the times; `bundles` stays as it was. A store
    written by an earlier release opens as it is, without a pass over it: the bundle its held hint names is named, and
    any other counts from when that release last stored it, so those older than 300 s are gone at once. An earlier release
    opens a store this one wrote and keeps what this one would. A record held already is no longer written again, and a
    record and its bundles' times are one transaction rather than two.
  - `dsip-dht`: new module `bundles` (`SubjectBundles`, `T_BUNDLE_S`, `MAX_PROVISIONAL_BUNDLES`), which the store and the
    conformance runner both use. `DiskStore::bundle` and `bundles_of` take the time. `store::MAX_BUNDLES_PER_SUBJECT`,
    `store::BUNDLE_GRACE_S` and `DiskStore::is_idle_bundle` are gone, and `DiskStore` no longer implements `HeldBundles`.
  - `spec/` moves to the DSIP commit with the spec-gap 244 vectors (3,161).
- **Ending a waker's permission at the gateway** (Wake Profile W§5.3, W§9, DSIP spec-gap 243). A device sends the push
  gateway `wake-revoke`, signed by the handle's wake key, for one waker of the handle or for every one. From then, and
  for W-Registration + 300 s (30 days and 5 minutes) after it came, the gateway answers that waker's wakes for the handle
  `wake.registration-ended`, also under a registration signed later; the relay or mailbox then ends the registration, as
  before. **A device that returns to a waker it revoked enrols again** and registers the new handle.
  - The gateway holds a registration to the times a waker asks for: at most 30 days, `issued_at` before `expires_at` and
    at most 300 s ahead. Any other is `wake.not-authorized`; before, only `expires_at` was read.
  - Push gateway: revocations are in `<state>/revoked.redb`, on disk before the device is answered, and dropped once
    over. A gateway that cannot read the file does not start; one that cannot write to it answers `503`, and the device
    sends again. One process at a time has the file open. The state of an earlier release opens as it is.
    `GatewayConfig::revocations` (`dsip_push::Revocations`): an embedder that gives none has a gateway that takes no
    `wake-revoke` (`transport.routing-refused`) (Impl).
  - Impl: one wake key has at most 64 live revocations and a gateway at most 1,000,000. Repeating one takes no more
    room, and one for every waker takes the place of those that name one. Past a bound the gateway answers
    `transport.rate-limited` with `retry_after` and drops none it holds.
  - `dsip-wake`: `check_revoke`, `Revocation`, `revoke_message`, `REGISTRATION_ENDED`; `check_wake` takes `revoked`.
  - `dsip-transport`: `wake::revoke` and `wake::Stopped`. `Phone::wake_stop` and `Messenger::wake_stop` send `remove` to
    the waker and `wake-revoke` to the gateway together, each whatever becomes of the other. `wake_remove` is unchanged.
  - Order of deployment: none is needed. A gateway from before this answers `wake-revoke` `transport.routing-refused`,
    and `remove` alone ends the registration there. Relays and mailboxes on `v2026.12.20` end a registration at
    `wake.registration-ended`, and the registrations that release signs last exactly 30 days from the device's clock,
    which the gateway takes. A gateway put back to an earlier release honours no revocation while it runs.
  - `spec/` moves to the DSIP commit with the spec-gap 243 vectors (3,148).
- **Whom a waker wakes a device for** (Wake Profile W§4.2, W§5.1 "Whose call", §19.4, DSIP spec-gap 242). A device
  says with `callers` in its `wake-register` whom it is woken for: `any`, as when it says nothing, or `granted`. An
  unknown token is kept and read as `granted`. An `invite` presents the signed grant it is sent under in `claims`.
  - Relay: a device registered `granted` gets a `call` wake only for an invite that presents a grant which admits its
    caller: signed by a device that acts for the invited identity, to the caller's identity, with `dsip.invite`, live,
    and not revoked here. Any other invite is held and delivered as before, and its caller is told nothing. The
    grant is verified only when such a device could be woken, with what the relay holds: no document is fetched for
    it. A grant whose own delegation has run out still counts when its device is bound here for that identity or holds
    a wake registration here made for it (Impl).
  - Mailbox: a device registered `granted` gets no `message` wake for a stored `introduction`, nor for a `grant` that
    answers no introduction its owner sent; both wait for its next sync, and neither starts the 60 s count.
  - Endpoint, native and browser: every `invite` sent under a held grant carries that grant as it was signed, and up to
    three more the caller holds from the same identity, the latest first (Impl: a grantee is not told of a
    revocation). A grant kept without its signed form is named by its id only, as before.
  - `callers` is kept in `wake-registrations.json`; a registration kept by an earlier release loads and is `any`.
  - `dsip-wake`: `register_message` takes `callers`; `Waker::register` takes it, `Waker::hold` takes `admitted` and
    `Waker::store` takes `solicited`; `Waker::asks_who_calls`, `caller_admitted`, `CALLERS_ANY`, `CALLERS_GRANTED`.
  - `dsip-transport`: `Wakes::hold` takes a `waker::Caller`; `Wakes::store` takes `solicited`;
    `Wakes::asks_who_calls` and `Wakes::acts_for`. `dsip-core`: `grant::credential_of`. `dsip-broadcast`:
    `Authority::grant_revoked`.
  - `dsip-phone`: `Phone::wake_register` takes `callers`. `dsip-messenger`: `Messenger::wake_register` takes `callers`.
    `None` registers as before. The app registers `granted` only when its policy admits no caller without a grant.
  - Whether an invite presents the signed grants is a host's setting, `GrantClaims`: `presented`, the default, or
    `omitted`, for the time callees or relays on `v2026.12.20` or earlier are in use. With `omitted` an invite carries
    the grant's id alone, as before, and a callee registered `granted` is not woken by it; `subscribe` is unchanged
    (Impl). `CoreConfig::grant_claims`, `Core::set_grant_claims`, `Agent::set_grant_claims`,
    `PhoneBuilder::grant_claims`; `grant_claims` in the browser `Endpoint`'s configuration and in the client's
    `config.json`; `--grant-claims` of `dsip call` and `dsip-gateway`. `AgentConfig` is unchanged; a `CoreConfig`
    written out in full gains the field.
  - Order of deployment: an earlier release refuses both new members as `schema-invalid`. A relay or a callee from
    before this refuses an `invite` that carries `claims`, so relays move first, then clients that are called, and a
    client that calls contacts on earlier releases last, or omits them until then (above). A relay or a mailbox from
    before this refuses a `wake-register` that carries `callers` (`transport.routing-refused`), and the registration
    it holds stays. Earlier clients work with the new services.
  - `spec/` moves to the DSIP commit with the spec-gap 242 vectors (3,131).
- **What survives a restart** (§12.9, §13.3, §7.4, §19.4, DSIP spec-gap 235). What a component holds in order to
  refuse something later, and what a relay holds for delivery, outlasts a restart.
  - Relay: `queue.redb` keeps, beside the queues and the known recipients, the replay ids, the introduction rate
    window, what the presence and broadcast authority refuses by (grant revocations, last accepted records, live
    records and publications) and the `delegation-revocation` records held. A binding that was live at the stop ends
    then (to within a minute), and its retention runs from there. Changes are written by one writer off the relay's
    lock: what changes while a commit is under way shares the next one. An envelope for an offline recipient that
    cannot be written is taken back and refused `transport.routing-refused`, and an invite wakes devices once it is
    written. `RelayServer::written` waits for the store; the binary does before it exits on `SIGTERM` or `SIGINT`
    (at most 5 s). A relay that is killed loses what its last two commits had not finished (Impl).
  - A relay with no `RelayConfig::queue_store` holds nothing for an offline recipient: it advertises
    `offline_retention_s: 0` and `store_and_forward: false`, refuses such an envelope at once (an `introduction` is
    dropped silently), and for 300 s after it starts refuses what was issued before (`replay-window`). Embedders that
    relied on a queue in memory give it a `QueueStore`. The `dsip-relay` binary always has one, and now does not
    start when it cannot be read.
  - Delegation revocations are held until D-Delegation (30 days) after `revoked_at` by relay, mailbox and endpoint
    (Impl: 366 days by a service with `delegation_lifetime = optional`), at most 64 handed of one subject (Impl), and
    by a relay at most 10,000 in all (Impl). A relay keeps those of the sender's identity, of identities with a device
    bound there and of those it is set to serve; it no longer keeps every record handed to it.
  - A device sends its `grant-revocation`s again when it binds (`Core::grant_revocations_again`, at most 64, the
    latest first; `Agent` and the browser client do), each grant of a chain by itself, also those withdrawn while no
    relay was there.
  - Endpoint: the ids of introductions received (`Contacts::introductions_seen`) and the replay ids outlast a
    restart. `Agent` writes `contacts.json` when it changes, not only when the host asks, and `seen.json` beside it,
    both by a file renamed over the old one; one that cannot be read is set aside as `*.json.unreadable`. The
    messaging device keeps its replay ids in its state.
  - Push gateway: the handles that ended are in `<state>/ended.json` (`GatewayConfig::ended`); replay ids follow the
    300 s floor.
  - `dsip-core`: `delegation::held_until`, `forget_ended`, `keep_handed`; `keep_presented` takes the time and the
    lifetime mode. `ContactFile` gains `introductions_seen`, `replay_ids` and `grant_revocations`.
  - Files written by earlier releases open. An earlier release opens the new ones and ignores what it does not know:
    it refuses by none of it, and `contacts.json` loses the new members when it writes it. No order of deployment.
  - `spec/` moves to the DSIP commit with the spec-gap 235 vectors (3,109).
- **A reachability hint's `seq` is its `issued_at`** (DHT Hints Profile §2, §4, W§4.5, DSIP spec-gap 233). A hint
  whose `seq` is an integer other than its `issued_at` is refused `hint-seq` (stage 9, after `hint-validity`) by
  nodes, readers and wakers (a scheduled hint included). Before, any integer ≥ 0 was a `seq`.
  - `dsip-core`: `RejectCode::HintSeq`.
  - `dsip-dht`: `record::hint_payload` and `hint_payload_with_id` take no `seq`: it is the `issued_at` given.
  - `dsip-transport`: `hints::reachability`, `reachability_with`, `reachability_listing` and
    `reachability_presenting` take no `seq`: a hint is issued at `now`, and one that replaces another is issued
    later. Scheduled hints already had `seq` = `issued_at`.
  - `dsip-wasm`, browser client: `hint_frame` takes no `seq`; the client issues its hint at the current second, or a
    second after the last one it published when that is not earlier (at most 300 s ahead), so a re-sign within a
    second still wins (Impl).
  - A node, reader or waker from before this accepts every hint these publishers sign. A publisher from before
    this that numbers its hints otherwise (a counter, or `issued_at` plus one, as the browser client did when it
    re-signed within a second) is refused by a node with this rule: publishers move first, then nodes.
  - `spec/` moves to the DSIP commit with the spec-gap 233 vectors (3,101).
- **A revocation presented alongside** (§7.4 "Presented alongside", DSIP Hints Profile §2.1, §4 steps 1–2, DSIP
  spec-gap 232). A protected header MAY carry `revocations`, at most 4 `delegation-revocation` records as envelope
  objects, and a credential bundle at most 2. Each that verifies as a revocation by its subject counts for the
  envelope's own verification (`delegation-revoked`); one that does not is ignored.
  - `dsip-core`: `ProtectedHeader::revocations` and `revocation_envelopes`; `ProtectedHeader::parse` refuses a
    `revocations` that is not an array of at most 4 JSON objects (`header-invalid`). `envelope::sign_presenting_with`
    presents them; `Verified::revocations` holds those that verified. `Presented::revocations` and
    `delegation::Candidates::shown` count them with the held ones. `delegation::revocation_of`,
    `revocation_unchecked`, `verify_delegation_shown`, and `keep_presented` with `KEPT_REVOCATIONS_PER_SUBJECT`
    (Impl: 8 of one subject are kept, those with the latest `revoked_at`).
  - `dsip-dht`: `Bundle::revocations`, `bundle_bytes_with`, `BUNDLE_MAX_REVOCATIONS`; a hint whose header carries
    `revocations` is `hint-header`. A hint is verified with the revocations of every bundle held for its subject
    that passes its check, whichever bundle it names (`HeldBundles`, `evaluate_held`, `select_held`;
    `Evaluation::revocations`). `DiskStore` keeps those it verified for as long as it holds a hint of the subject
    (Impl: at most `MAX_REVOCATIONS_PER_SUBJECT`, 8), and they count after the bundle that brought them goes.
  - `dsip-relay`, `dsip-mailbox`: the revocations a `hello` or any other verified frame presents are kept, for the
    identity the sender acts for and for identities with a device bound there, and the binding of a device one of
    them covers ends at once, as for a revocation handed as a frame (relay) or in `mailbox-config` (mailbox); its
    next `hello` is refused. The mailbox reads hints with every bundle the nodes returned.
  - `dsip-endpoint`: `Core` presents its identity's revocations it holds (`presented_revocations`, newest first,
    each until D-Delegation after its `revoked_at`; none for an identity that is not a `did:dsip`) in every
    `invite` and `grant`, and `hello::client_hello_presenting` in a `hello`. The revocations an inbound envelope
    presented are kept for the sender's identity, our own and the identities of the devices we hold links for, end
    the links they cover, and are saved in `ContactFile::revocations` (read back on load).
    `core::presentable_revocations` and `ContactFile::presented_revocations` give the same list without a `Core`.
  - `dsip-transport`: `ConnectParams::revocations`. `Agent` presents them in the first `hello` (from the contacts
    file), on redial, at other relays and when it says `hello` again. `hints::credentials_presenting` and
    `reachability_presenting` carry them in the bundle; `Records::winner` reads with every bundle returned. The
    CLI's `hints publish` carries the identity's revocations from the contacts file.
  - `dsip-wasm`, browser client: `Endpoint.hello_frame` presents them; `hint_frame` and `hint_credentials` take the
    identity's revocation frames (and `hint_credentials` the same `now`), and the client passes those it issued;
    `hint_select` reads with every bundle returned.
  - A service from before this ignores the header member and binds or answers as before; a revoked device stays
    bound there until its delegation ends or the revocation is handed to it as a frame. A node or reader from before
    this accepts a bundle that carries `revocations` (the bundle's schema admits members it does not know) and
    ignores them. A receiver from before this ignores the header member. No order of deployment is needed.
  - `spec/` moves to the DSIP commit with the spec-gap 232 vectors (3,093).
- **What a delegation made lasts as long as the delegation** (§7.4, §13.2, M§4.3, W§4.3, DSIP spec-gap 234). A
  verifier that goes on acting on a device's link to its identity keeps, with the link, the `expires_at` of the
  delegation it verified, and the link ends at that instant and at a revocation that covers the delegation. Before,
  a relay's and a mailbox's binding, an endpoint's record of whose device a peer is and a wake registration lasted
  until the connection closed, the endpoint forgot the peer or the registration expired.
  - `dsip-core`: `delegation::binding_until` and `binding_until_for` are `check_binding` returning when the link
    ends (`None` for a signer that is the subject itself). `envelope::Verified` has `link_until`, the earlier end
    of the links stage 7 verified (`kid` to `from`, `from` to `on_behalf_of`). Impl: of several presented
    delegations that verify, the link lasts as long as the one that ends last.
  - `dsip-session` (`Relay`): `RelayAction::Bind` takes `until`; a binding ends at it, first in an `advance` and
    in DID order, with `Emission::Unbound {device, identity, why}` (`{"unbound": …}`, `why` `delegation-expired`
    or `delegation-revoked`); `RelayAction::Revoked {device}` ends a binding at once. A `bind` of a bound device
    replaces its end. `Relay::binding_until` and `Relay::next_binding_end` say when.
  - `dsip-session` (`Endpoint`): `LocalEvent::Delegation {device, identity, until}` and `LocalEvent::Revocation
    {device}`; `Endpoint::learn_link`, `end_link` and `link_until`; `context.delegation_until`. A device whose
    link has ended is a device that acts for no identity until a delegation is shown again: messages from it are
    judged as from the device's own DID. A session already established keeps its parties.
  - `dsip-messaging` (`Mailbox`): `context.delegation_until` and the step `{delegation: {device, until}}`, durable.
    From a device's end on, its owner operations (`sync`, `mailbox-config`, archive operations, `key-packages`,
    forwards) are answered `error policy.blocked` before anything else, and `advance` closes its live binding
    (`close {device, reason: "delegation-expired"}`). `Mailbox::delegation_until`.
  - `dsip-relay`: the binding made by a `hello` lasts until `Verified::link_until`; at that instant, and at a
    revocation, the relay ends the binding and closes the device's connection. A `hello` on a bound connection is
    verified like the first, replaces the binding's end and is answered with the relay's `hello` (`in_reply_to`
    its id); one that does not verify, or that names another device or identity, is answered `error
    transport.hello-rejected` with `in_reply_to` and changes nothing (Impl). Before, a `hello` on a bound
    connection was ignored. `RelayServer::binding_until`; the `bindings` admin command shows `until`.
  - `dsip-mailbox`: the same for the mailbox's binding: every connection of the device is closed at the end of
    the delegation its latest `hello` presented, a `hello` on a bound connection renews it and is answered with
    the mailbox's `hello`, and the end is given to the owner's `Mailbox`. Before, a `hello` on a bound connection
    was dropped unanswered.
  - `dsip-transport`: `Connection::hello_again` and `Connection::hello_answer`. `Agent` says `hello` again at its
    relay, and at each other relay it is bound at, when its delegation changes (a renewal, `adopt_delegation`),
    and verifies the answer; a refusal or an answer that does not verify ends that connection, and the relay
    connection is dialled again. `Wakes::register` takes the end of the delegation the device is bound under,
    `Wakes::delegation` moves it at a later `hello`, and `Wakes::settle` ends the registrations of devices whose
    delegation has ended; a stored registration whose delegation ended is not restored. A registration stored
    before this has no such end until its device's next `hello`.
  - `dsip-messenger`: after `set_delegation` on a bound messenger the next `tick` says `hello` again to the
    mailbox; an answer that does not verify, or a refusal, ends the connection and the messenger redials.
  - `dsip-endpoint`: `Core` keeps a peer device's link only with the delegation it came from, until that
    delegation's `expires_at`; a revocation it holds ends the links it covers. `ContactFile` has
    `peer_delegations`, and a contact file restores links from those alone, each verified again: `identities` is
    still written and no longer read. A link from a file written before this returns with the peer's next
    message, which presents its delegation.
  - `dsip-wasm`, browser client: the `Emission` type has `unbound`. After a renewal the client says `hello` again
    on its relay and mailbox connections (`Relay.helloAgain` in `web/host/relay.js`) and verifies the answers.
  - A client from before this that stays connected past the end of the delegation it bound with is disconnected
    then and binds again with the delegation it holds. A service from before this ignores a `hello` on a bound
    connection, and the binding stays as it was.
  - `spec/` moves to the DSIP commit with the spec-gap 234 vectors (3,071).
- **A `did:dsip` has one spelling** (§7.2, §10.2, DSIP spec-gap 246): `did:dsip:`, 52 characters of `a`–`z` and
  `2`–`7`, then any number of `:`-separated extensions, each one or more of `A`–`Z`, `a`–`z`, `0`–`9`, `.`, `%`,
  `_`, `-`. `dsip-core`: `did::did_dsip_spelling_holds` is that test, of the string as written (other methods are
  not judged). `did::split_did_url` refuses a `kid` whose DID begins `did:dsip:` in another spelling, so the
  envelope is `kid-invalid` at stage 3 wherever an envelope is verified (relay, mailbox, node, push, endpoint, the
  credentials a message carries). `did::record_keys` and `KeyRecords::get` compare the DID with the base32
  computed from the record as strings. Before, both lowercased the DID first, and an envelope whose `kid` and
  `from` were consistently in upper case verified, its identity reported as written. The schemas' `did` (core,
  messaging, wake) and the wake key refuse another spelling in every DID-valued member (`schema-invalid`); they
  come with `spec/`. An ill-spelled `from` under a well-spelled `kid` stays `signer-mismatch`.
  - Browser client: a DID typed or pasted as a contact, a device or the mailbox's DID is trimmed and, when it is a
    `did:dsip` in any case, lowercased (its prefix and 52 characters) before it is used (§8.1 rule 1: input is
    normalized). A `did:dsip` contact or device that is not in the one spelling after that is not added.
  - `spec/` moves to the DSIP commit with the spec-gap 246 vectors (3,064).
- **The answer to an introduction is the introduced identity's** (§19.4 "Outcomes", M§5.7, M§14.1, DSIP spec-gap
  239). `dsip-session`: a `grant` whose `session` names an introduction this endpoint sent answers it only when its
  signer acts for the identity the introduction was sent to (its `to`, or the identity the device in `to` acts
  for). From any other signer it names nothing (`drop unknown-introduction` unless it follows a grant held from
  that signer) and the request stays pending. Before, any signer's grant naming the introduction was held and
  ended the request. A `reject` already had this rule (spec-gap 217).
  - `dsip-endpoint`: `Core::hold_grant` leaves an introduction the engine sent to the engine's rule: a grant
    naming it from another identity is not held and the request stays pending. Before, it was held and the
    request ended. A grant naming no introduction of the engine's is held as before.
  - `dsip-messaging` (`Mailbox`): `mailbox-config` takes `introductions: [{id, to}]`, durable like
    `introductions_sent`. A `grant` deposit whose `session` is such an `id` is solicited only when its sender
    identity is that `to` (compared as strings), and consumes the entry; from another identity it is an
    unsolicited grant, counted and limited, and the entry stays. An id listed both ways is held to its `to`, and
    its answer consumes both entries. `Mailbox::solicited` says whether a first-contact deposit is such an answer.
  - `dsip-mailbox`: the service passes `introductions` to the owner's mailbox. A solicited grant for an identity
    the service serves is no longer counted by the service-wide first-contact budget (per sender and per
    recipient inbox) either. Before, that budget counted every first-contact deposit, so a solicited grant was
    refused `policy.rate-limited` once its sender or the recipient's inbox was over it.
  - `dsip-messaging-device`: `Messenger::introduce`, `introduce_with_card` and `introduce_successor` return a
    `mailbox-config` that lists the introduction as `introductions: [{id, to}]`. Before, `introductions_sent:
    [id]`. `dsip-wasm` and the browser client send what the Messenger returns. A mailbox that does not know the
    member refuses that `mailbox-config` (`schema-invalid`, in an `error` that names no request): the introduction
    is still deposited, its answer is an unsolicited grant there, and the device sends the `mailbox-config` again
    at each binding until a mailbox accepts it.
  - `spec/` moves to the DSIP commit with the spec-gap 239 vectors (3,047).
- **A `subscribe` is answered by the classes its authority serves** (§9.3, DSIP spec-gap 238). `dsip-broadcast`
  (`Authority`, and so `dsip-relay`): the classes served are `presence` and `publication`; any other entry of
  `events` contributes nothing: it admits nothing, caps nothing and has no body. A `subscribe` is admitted when it
  names at least one served class and every served class it names admits it by its own rule, `presence` by P§6
  with the presence target test and `publication` by §22 with the publication one; otherwise the answer is the
  uniform `reject policy.blocked` and no subscription is kept. Before, a `subscribe` naming neither class was
  answered with a presence body, and one naming both took the presence admission and the publication target test.
  A subscription has one body, the publication's when `publication` is named and else the presence one; one with
  the publication body is notified when the publication changes and not when presence does. `events` is kept as
  sent. `dsip-schema`: a `subscribe` naming a class that is not in the `dsip-subscription-event` registry is
  accepted with the warning `event-unknown`, once however many it names.
  - `spec/` moves to the DSIP commit with the spec-gap 238 vectors (3,038).
- **A device delegation lasts 30 days at most, and a device renews its own** (§7.4 "Lifetime", DSIP spec-gap 231).
  `dsip-core`: a delegation whose `expires_at` is greater than its `issued_at` + 2,592,000
  (`delegation::DELEGATION_MAX_LIFETIME_S`) fails `delegation-invalid` wherever a delegation is verified: an
  envelope's `delegations` header, a hint's credential bundle (`dsip-dht`), an MLS leaf and a KeyPackage
  (`dsip-mls`: the leaf is `invalid`), a hint schedule (`dsip-wake`). It is judged with the `mls_key` rule, before
  the capability, with no clock. Before, any lifetime verified.
  - **Issuance.** Every place that issues a delegation issues it for 30 days (`delegation::longest_expiry`):
    `Identity::init`, `Identity::delegate_device`, the `did:web` re-homing, the browser client and `dsip-wasm`
    (`create_identity`, `rehome`, `redelegate`), `dsip-msg`. Before, 365 days.
  - **Renewal.** A device that holds its identity's key issues itself a new delegation at half the lifetime of the
    one it holds (`delegation::renewal_due_at`), or at once when the one it holds lasts longer than the bound.
    `dsip-transport`: `Identity::renew_delegation(now)`, `delegation_times`, `delegation_renewal_due_at`,
    `adopt_delegation`; `Agent` renews before its first `hello` and checks every 10 minutes while it runs, presents
    the renewed delegation in what it signs from then on (its next `hello` included), keeps it in
    `delegation.json`, and reports `AgentEvent::DelegationRenewed`; `Agent::delegation`, `renew_delegation`,
    `adopt_delegation`. `dsip-phone`: `Phone::delegation()` watches it. `dsip-endpoint`: `Core::set_delegation`,
    `Core::delegation`. `dsip-messaging-device`: `Messenger::set_delegation`, `delegation_times`,
    `leaves_to_renew`; after a new delegation is set the device uploads fresh KeyPackages and commits an Update in
    each group where its leaf carries another delegation of the same identity (M§6.2 "Renewal"), on its ticks,
    once caught up, also when the leaf's delegation has run out. `dsip-messenger`: `Messenger::set_delegation`.
    `dsip-mls`: `Device::set_delegation`, `Device::delegation`, `own_leaf_delegation`. `dsip-wasm`:
    `delegation_status`, `Endpoint.set_delegation`, `Messenger.set_delegation`, `Messenger.leaves_to_renew`. The
    browser client renews when it starts and every hour, publishes its hint's credential bundle again, and its
    leaves follow. `dsip-msg` keeps its delegation in `delegation.json` in its state directory and renews it
    when it starts (before: a new delegation at every start, kept nowhere).
  - **A device that does not hold its identity's key** cannot renew. `Agent` reports
    `AgentEvent::DelegationExpiring` and logs a warning once a day from half the lifetime on; the messaging
    engine reports `Ui::DelegationExpiring` (`delegation_expiring`) once a day from a day after that; the browser
    client logs and notifies once a day. Such a device takes a delegation a device with the key issued
    (`Identity::delegate_device`) through `Identity::adopt_delegation` or `Agent::adopt_delegation`; this
    repository has no message that carries it there.
  - **Services.** `dsip-relay`, `dsip-mailbox`, `dsip-node` and `dsip-push` have the setting
    `delegation_lifetime` (`--delegation-lifetime`; in the config file at the top level, for `dsip-node` under
    `[node]`): `"required"`, the default, applies the rule; `"optional"` accepts a delegation that lasts longer as
    before the rule, and logs a count of those it let through, at most once a minute
    (`delegation::DelegationLifetime`, `LifetimePolicy`, `LongDelegations`; `RelayConfig`, `MailboxConfig`,
    `GatewayConfig::delegation_lifetime`, `dsip_dht::node::NodeConfig::delegation_lifetime`,
    `DiskStore::with_delegation_lifetime`). With the default, a client released before this is refused
    `transport.hello-rejected` (`delegation-invalid`) and the hints it publishes are not held: set
    `delegation_lifetime = "optional"` until the clients in use are upgraded. An endpoint has no such setting.
  - **Breaking:** `dsip_core::envelope::Context` and `SemanticContext` have the field `delegation_lifetime`;
    `RelayConfig`, `MailboxConfig`, `GatewayConfig` and `NodeConfig` have it too (struct literals);
    `dsip_endpoint::verify::verify_profile_frame` takes one more argument; `AgentEvent` and `Ui` have new variants
    (exhaustive matches); `dsip_phone::run::Runner`'s presence tuple has a third element. A messaging device now
    commits an Update by itself when its leaf carries another delegation than the one it holds.
  - Tests: `crates/dsip-relay/tests/delegation_lifetime.rs`, `crates/dsip-mailbox/tests/delegation_lifetime.rs`,
    `crates/dsip-testkit/tests/delegation_renewal.rs`, `web/test/delegation-renewal.mjs`, and cases in
    `dsip-core`, `dsip-push`, `dsip-node`, `dsip-transport` and `dsip-messaging-device`.
  - `spec/` moves to the DSIP commit with the spec-gap 231 vectors (3,029).

- **A welcome and a group-info are delivered on a resolution of the member's mailbox made for them** (M§6.5 rule 5,
  DSIP spec-gap 230). `dsip-mailbox`: the hub still uses a resolution of a member's mailbox again for up to 60 s,
  for items with a `seq`; when a member's delivery comes to a `welcome` or a `group-info` it resolves the mailbox
  anew, reading nothing it remembered (its own in-process delivery included), and delivers the item, and what
  follows it for that member, where that resolution says. Before, a member that moved to another mailbox within
  the 60 s and was still enrolled at the old one had such an item stored at the old one, where its devices no
  longer sync. The items of one member keep their order. `web/test/messaging-successor.mjs` no longer waits the
  60 s out; `crates/dsip-mailbox/tests/discovery.rs` has the case between two mailboxes.

- **A delegation under a key its subject retired is lapsed where the key was kept** (M§6.2 "How a delegation
  stands", DSIP spec-gap 228). New pinned check `leaf-delegation` (`dsip_messaging::checks::leaf_delegation`):
  from whether a delegation binds its leaf, which of the subject's keys signed it, and whether it has run out or
  been revoked, it gives the `valid`, `lapsed` or `invalid` that `commit-leaves` and `external-join-from` take.
  `lapsed-leaf` gains the state `rotated`: removal at once when the rotation's reason is `compromised` or `lost`,
  otherwise 7 days after the rotation. `dsip-mls`: `KeptKey` and `KeptKeys` are the retired keys a device kept;
  `commit_leaves`, `roster_change`, `describe_group_info` and `lapsed_leaves` take them (breaking: one more
  argument), and a leaf's standing goes through the pinned check. A leaf a commit brings whose delegation is under
  a kept key is `lapsed` (before: `invalid`, so the commit was not merged); one under a key the device never held
  stays `invalid`. `lapsed_leaves` lists a leaf under a kept key as `rotated`, and once more as `revoked` or
  `expired` when that applies too. `dsip-messaging-device`: new module `verified_keys`; `Messenger::add_document`
  keeps a signing key the document held before named and the new one does not, with the device's state
  (`verified_keys` in `Messenger::state`), for as long as the device holds a group the identity is in;
  `Messenger::hold_key_rotation` takes a `key-rotation` record signed by a key the device verified for its
  subject, for the rotation's reason and time; the device proposes the removal of a leaf under a retired key as the
  check says. `Held` gains `kept` (breaking for a struct literal). A hub keeps no retired keys.

- **A successor group does not wait for every member** (M§7.5: "a successor may omit members"; "a member whose
  devices are all away is re-added when one returns"; DSIP spec-gap 229). A successor is created once every member
  has granted, or 30 s after the creator's first introduction with at least one grant held
  (`dsip_messaging_device::messenger::SUCCESSOR_WAIT_S`); with no grant from anyone it keeps waiting.
  `dsip-messaging-device`: `SuccessorGrants` gains `granted`, `create` and `left_out`; `Messenger::create_successor`
  remembers, with the state, the members of the last roster it had no KeyPackage for; `Messenger::successor_grants`
  reports on those once the successor exists, and `Messenger::successor_add` adds the ones that granted with an
  ordinary Add commit. A member found in the successor is not added again, and a device that converged on another
  successor adds no one and forgets the list. `successors_waiting_on` names such a successor too. `dsip-messenger`:
  `Messenger::successor` creates the successor when the engine says so, then adds the rest when a grant arrives and
  with the outage backoff (`Output::SuccessorAdding`; `Output::SuccessorWaiting` is said again for the members left
  out). `dsip-msg` prints `SUCCESSOR adding group=… of=… members=…`. `dsip-wasm` binds `successor_add`; the browser
  client (`web/app.js`) does the same as `dsip-messenger`, and acts on a grant for a successor after a reload too.

- **The browser client stores its messaging state before it sends** (`web/app.js`, spec-gap 44). `driveMailbox`
  serves its calls one at a time, in the order they were made: each stores the `Messenger`'s state, waits for the
  write, and only then sends the frames and acts on the events. A stopped `Messenger` is neither stored nor sent
  for. `window.dsip.saved()` resolves once every step asked for so far is done. `web/test/messaging.mjs` holds the
  write back and checks that nothing is deposited meanwhile, and that the peer reads what is sent after a reload.

- **The member's device vouches for a successor's creator, not its mailbox** (M§7.5, M§14.2, DSIP spec-gap 226,
  replacing spec-gap 61's exemption). The mailbox machine gives `successor_of` no weight on a `welcome` or a
  `key-package-fetch`: a successor's creator presents a grant, as for any add, and so `dsip-mailbox` answers
  `policy.first-contact-required` without one. New check `successor-introduction`
  (`dsip_messaging::checks::check_successor_introduction`). A sealed introduction's plaintext may carry
  `successor_of` beside `purpose` (`first_contact::seal_successor_introduction`; `open_sealed_introduction` returns
  it). `dsip-messaging-device`: `Messenger::successor_grants` says which members of a dead group are still to grant,
  `introduce_successor` makes the sealed introduction that names the group, and a device that receives one from an
  identity of the last roster it holds for that group answers with a `dsip.message` grant valid 7 days without
  asking its user, once per identity and predecessor (`Ui::SuccessorVouched`, which the host deposits;
  `vouch_failed`, `set_blocked`, `successors_waiting_on`, `successor_ask_failed`). Any other such introduction is a
  request like any other. `dsip-messenger`: `Messenger::successor` sends those introductions, reports
  `Output::SuccessorWaiting` and creates the successor once every member it re-adds has granted (tried again when a
  grant arrives, and with the outage backoff); it deposits the grants its own device vouches with. `dsip-msg` prints
  `SUCCESSOR waiting of=… for grants from …` and `VOUCHED … for the successor of …`. The browser client
  (`web/app.js`) does the same: `dsip-wasm` binds `successor_grants`, `introduce_successor`, `successor_ask_failed`,
  `successors_waiting_on`, `vouch_failed`, `set_blocked`, `first_contact_frame`, `hold_key_record` and
  `hold_key_agreement` on its `Messenger`; the page deposits the introductions and the grants at the other side's
  mailbox on a short-lived connection, and hands the messaging device the key records its hints carry.
- `spec/` moves to the DSIP commit with the spec-gap 228 vectors (3,017).
- `spec/` moves to the DSIP commit with the spec-gap 226 vectors (2,992).
- **The deposit budget** (M§5.1, DSIP spec-gap 227). `MAX_DEPOSIT_BYTES` (294,912) and
  `dsip_messaging::checks::deposit_bulk`: the message check refuses a `deposit` whose bulk values (`mls`, `welcome`,
  `group_info`, `sealed`, `archive`, `origin`, `envelope` and each entry of `grants`, in bytes of UTF-8 as they stand
  in the payload) total more, `deposit-too-large` with `mailbox.object-too-large`, after the per-value limit and the
  introduction cap; the deposit schema allows at most 16 `blobs` and 16 `grants` (`MAX_DEPOSIT_LIST`). `dsip-mailbox`
  refuses such a deposit at the first hop. A device sizes a commit with its Welcome, its origin and its grants to the
  budget together: an add that passes it is made over several commits, as one that passes `MAX_MLS_BYTES` is.
- **A fan-out refused as too large is not retried** (M§6.5 rule 5, DSIP spec-gap 227). The hub machine takes the step
  `refused {identity, seq, class?, reason}`: with `mailbox.object-too-large` and the head of that queue it emits
  `skipped` and does what an acknowledgement does; `dsip-mailbox`'s delivery to a member's mailbox, in process and
  federated, drops the item for that member on that answer and sends the next.
- `spec/` moves to the DSIP commit with the spec-gap 227 vectors (2,980).
- **The one standalone proposal is a leave** (M§6.5 rule 2, M§7.3, DSIP spec-gap 224). The pinned check
  `standalone-proposal` (`dsip_messaging::checks::check_standalone_proposal`): a Remove of a leaf of the proposer's
  own identity. A hub (`dsip-mailbox`) reads a standalone proposal's type and the leaf it names from the
  PublicMessage (`dsip_mls::describe_proposal`; `HubView::observe_commit` describes a proposal with `type` and
  `target`), sequences a leave and refuses any other `policy.blocked`, keeping nothing of it; the hub trace takes
  `deposit.proposal`. A member's device drops any other standalone proposal it is handed (`dropped`,
  `proposal refused: proposal-not-a-leave`) and stores nothing from it.
- `spec/` moves to the DSIP commit with the spec-gap 224 vectors (2,966).
- **What makes a group the personal group** (M§7.1, DSIP spec-gap 225). The pinned check `personal-group`
  (`dsip_messaging::checks::check_personal_group`), and `personal-foreign-sender` in the object check when its
  context names the device's identity (`context.self`). A device refuses a Welcome of a group of `kind: personal` that
  has a leaf of another identity, or that is neither the personal group it holds nor that group's successor
  (`dropped`, `welcome refused: <code>`; no group is kept of it); it does not join such a group from its GroupInfo
  (`join_refused` with the code); it does not merge a commit that would add another identity's leaf to its personal
  group (`commit refused: personal-foreign-leaf`); and it drops every object, and every activity, in its personal
  group whose sender leaf is another identity's. The hub of a personal group refuses a commit that adds an identity
  other than its owner `policy.blocked`. `dsip_messaging_device::process_in_epoch` takes `Held` (the leaves of the
  epoch before, and the personal group held).
- `spec/` moves to the DSIP commit with the spec-gap 225 vectors (2,955).
- **An item is held to its class** (M§6.4, DSIP spec-gap 223). The pinned check `item-form`
  (`dsip_messaging::checks::check_item_form`): a `handshake` item is a PublicMessage holding a proposal or a commit,
  an `application` item a PrivateMessage, holding application content where a member reads it. `dsip-mailbox`, as a
  hub, reads the MLS wire format and content type of a deposit (`dsip_mls::item_form`) and refuses any other
  `policy.blocked`; a device drops such an item without processing it (`Ui::Dropped`). The MLS wire-format policy of a
  group is plaintext handshake messages only (`dsip_mls::WIRE_FORMAT_POLICY`; it was mixed on receipt), for groups
  created or joined from now on.
- **Whose an application message of the epoch before is** (M§6.5 rule 3, DSIP spec-gap 223). The pinned check
  `epoch-sender` (`dsip_messaging::checks::epoch_sender`). A device reads the sender index of such a message in the
  tree of the message's own epoch: it keeps the leaves a merged commit replaced (`dsip_messaging_device::epoch_leaves`,
  in its store under `previous-leaves/<group>`, written with the commit) and drops the message when it does not hold
  them or when the sender's device has no leaf now. `process_in_epoch` takes the kept leaves; `process` and
  `process_with_tree` hold none. The hub's membership test is of the depositing device, for every class and for a
  GroupInfo that returns a group, and an application deposit of the epoch before is taken only from a device listed
  in the roster the last commit replaced (`context.previous_roster` in a trace; kept across a restart, not in the
  snapshot).
- `spec/` moves to the DSIP commit with the spec-gap 223 vectors (2,937).
- **Who may send a session's messages** (§12.2, DSIP spec-gap 217). `dsip-session`'s endpoint accepts a message that
  names a held session only from a party to it: `progress`, `answer` and `reject` from the invited side, `cancel`
  from the initiator's devices, `update`, `info`, `bye` and the replies to an update between the initiating and the
  answering device, a session `error` from the other party or, with a `transport.*` reason, the relay the invite
  went through. Anything else is answered `session.unknown-session` and changes nothing (`DropReason::NotAParty`
  for an `error`). `EndpointConfig::relay`, `Endpoint::set_relay`, `Endpoint::set_session_relay`, `Session::relay`;
  `Core::set_authority` also names the relay; `Agent::place_via` names the relay a call was placed through.
- `CoreEvent::Received` and `AgentEvent::Received` gain `refused`: the engine refused the message, and a host
  applies nothing of it. The call glue, `dsip-phone` and the browser client do not act on a refused message (no
  description, candidate, recording declaration or binding failure of it).
- **Session bodies are always sealed** (§10.4, DSIP spec-gap 218). An endpoint seals every sealable field of a
  session message whenever a key agreement key resolves for the message's `to` (a document's, a delegation's, a held
  key record's), and sends those fields in clear only when none resolves. It is no longer a setting: `dsip` has no
  `--seal`, the browser client no "seal call bodies" box, and `dsip-phone` seals with or without
  `PhoneBuilder::post_quantum_media`, which now decides only the contribution to the media keys (B§7.1). A call
  refused with `session.unsupported-critical-extension` ends like any other refused call: it is not placed again in
  clear, and later calls are sealed as before.
- **A `hello` names the URI it was sent to** (§13.2, §20.5, DSIP spec-gap 219). Every client `hello` built here
  carries `uri`, the `wss` URI that was dialled (the configured or resolved URL, also when a `Dialer` supplies the
  stream), without query or fragment: `Connection`, `dsip_endpoint::hello::client_hello`, the messenger and the
  browser client. `dsip-relay` and `dsip-mailbox` accept a client `hello` only when its `uri` is one of the URIs
  they serve, and only with no `to` or their own DID in `to`; any other is refused `transport.hello-rejected`
  (`hello-uri-not-served`, `misdirected`). The URIs are configured: `--serve-uri` (repeatable; `serve_uri` in the
  config file; `RelayConfig::serve_uris`, `MailboxConfig::serve_uris`). Two settings exist so that servers can be
  upgraded before clients: a server with no `--serve-uri` logs a warning at start and accepts any `uri`; and
  `--hello-uri optional` (`hello_uri`; default `required`) also accepts a `hello` that carries no `uri`, which is
  what clients released before this send, while a `uri` that is carried is still checked. With the default, a
  client released before this is refused: set `hello_uri = "optional"` until the clients in use are upgraded.
  The in-process test network (`dsip-testkit`) serves each `Network::url` and requires `uri`.
- **A receiver acts only on what is addressed to it** (§10.2, DSIP spec-gap 219). Pipeline stage 7b in `dsip-core`
  (`Context::addressed_as`, `Context::router`; verdict `misdirected`), after the signer's binding and before the
  expiry and replay stages. An endpoint (`Core::inbound`, the messenger's `inbound`) drops, with no reply, an
  envelope whose `to` is neither its device nor its identity, and reports `Rejected` with code `misdirected`. The
  relay answers `error` `transport.misdirected` to a `subscribe`, `presence`, `grant-revocation`, `publish`,
  `unpublish`, `provenance`, `wake-register` or `hint-schedule` whose `to` is another DID (it answered
  `transport.routing-refused`); what it routes is unchanged. The mailbox answers `transport.misdirected` to any
  message but a `deposit` whose `to` is another DID, and acts on a `deposit` (first contact, welcome, archive,
  fan-out) only when it is addressed to it: one addressed to another service is forwarded to the group's hub or
  refused, as before (M§5.2). The push gateway answers `transport.misdirected` to a `wake-enrol` or `wake` for
  another gateway (it answered `transport.routing-refused`).
- New: `dsip_core::hello_uri` (`served_uri`, `same_uri`, `is_served`, `dialled_uri`, `HelloUriMode`, `Served`);
  `RejectCode::Misdirected`, `RejectCode::HelloUriNotServed`; the reason token `transport.misdirected`;
  `SemanticContext::hello_uris`, `hello_uri_optional`, `addressed_as`; `dsip_relay::ACTED_ON`.
- **The GroupInfo a device joins from** (M§6.8, M§12.3, DSIP spec-gap 220). Before it builds an external commit the
  messaging device (`dsip-messaging-device`) checks the GroupInfo against what it knows of the group: the state it
  holds, or the newest `group-record` a device of its identity wrote to the personal group, whichever is at the
  higher epoch (the pinned check `external-join-from`, `dsip_messaging::checks::check_external_join_from`). A
  GroupInfo that fails the check is not joined from: nothing is sent, everything held is kept, and the event
  `join_refused` (`Ui::JoinRefused`) names the group and the code. With no state and no record only the identity's
  personal group is joined (`external-join-from-unknown-group` for any other). The joined state is built apart from
  the device's own and replaces it only when the hub the reference names answers `accepted`; an `accepted` from
  another service completes nothing, and on `mailbox.commit-conflict` or `mailbox.stale-epoch` the joined state is
  discarded and the held state stays, the retry as before. Identities that came or went since the reference are
  reported at the join as a `roster` event with `at_join`.
- **The `group-record`** (M§6.8, M§8.1, M§12.2). A new content object of the personal group, checked like the others
  (`check: "object"`; outside the personal group it is refused) and archived as state. A device sends one for a
  group other than its personal group when it creates or joins it, when a commit changes its roster or hub, and for
  every group it is in after it adds a device to the personal group or sees one join it. It keeps the newest record
  per group with its messenger state, also those restored from the archive, and reports each as `group_record`
  (`Ui::GroupRecord`). `Available::known` says whether a group that can be joined by external commit has a record
  or held state.
- **Every leaf is listed.** `Conversation::leaves` (new type `Leaf`) lists every leaf of a group with
  `authenticated`; `members` is unchanged (the identities whose leaves authenticate). The browser client shows a
  leaf that does not authenticate as "not verified".
- `dsip-mls`: `Device::external_join_in` (an external join built in another provider), `adopt_group` (moves a
  group's state from one provider to another), `describe_group_info` (what a GroupInfo says, for the check),
  `leaves`. `serde` is no longer optional there.
- `dsip-msg`: `rejoin` prints `ERR rejoin refused group=…: <code>` when the check refuses; `AVAILABLE` lines end with
  `known=<bool>`; a record received prints `GROUP-RECORD …`. The browser client joins by external commit only the
  personal group and the groups it holds a record of, says which it did not join, and joins a group when its record
  arrives. `demos/external-join-demo.sh` and `web/test/messaging-rejoin.mjs` follow: a device with no record joins
  its personal group, and a conversation once a device of its identity has told it of the group.
- **The GroupInfo a hub keeps** (M§6.5 rule 1, DSIP spec-gap 221). `dsip-mailbox` takes a `group-info` deposit for
  a group it hosts only when the GroupInfo describes the group as the hub has it: its group id is the deposit's
  `group` (`mailbox.unknown-group` otherwise), its epoch is the hub's (`mailbox.stale-epoch`; a GroupInfo that cannot
  be read likewise), its tree hash and confirmed transcript hash are those of the hub's view, and its signer is a
  leaf that authenticates and is the depositing device's (`policy.blocked`). The first GroupInfo of a group and one
  that brings a group to the hub must be of the group the deposit names. The hub's view is no longer replaced by an
  accepted GroupInfo (only when a group comes back, spec-gap 128), and a refused deposit is not kept for fan-out.
  The hub trace machine (`dsip_messaging::hub::Hub`) takes `context.group` and a `group-info` deposit's `view`
  (`Hub::set_group`, `Hub::is_moved`); `HubView::group_id`, `same_state`, `group_info_signer` (`dsip-mls`). A
  `group_info` carried on a commit is checked with the commit, by the same tests against the view as the commit
  leaves it (its tree is its own, or the one the commit's `ratchet_tree_blob` names): when one fails, or the
  GroupInfo cannot be read, the commit is refused `policy.blocked` and nothing changes. The carried GroupInfo of a
  commit the hub orders is kept as the group's latest and forwarded to the members' mailboxes as a `group-info`
  item, after the commit. The trace machine takes `commit.group_info` (`Hub::roster_after`). The messaging device
  sends no `group_info` on its commits and deposits its `group-info` as before.
- **A hub's view changes only by a commit it orders** (M§6.5 rule 2). A deposit the hub refuses, for any reason,
  leaves its epoch, tree, pending proposals and kept GroupInfo as they were, so the next valid commit for that epoch
  is ordered.
- The messaging device goes on with what waited for its `group-info` deposit when the hub answers
  `mailbox.stale-epoch` (another member's commit was ordered first; that member sends the newer GroupInfo).
- **The leaves a commit brings, and the leaf it comes from** (M§6.2, M§7.3, DSIP spec-gap 222). The pinned checks
  `commit-leaves` and `lapsed-leaf` (`dsip_messaging::checks::check_commit_leaves`, `lapsed_leaf`,
  `LAPSED_LEAF_REMOVAL_S`). A hub (`dsip-mailbox`, `HubView::observe_commit`) orders a member's commit only when
  every leaf it installs validates with a live delegation (each Add's, each Update's, and the commit's own new leaf
  when it has an update path), each leaf that replaces one is of the same device and identity, and the committing
  leaf's delegation is live; a commit from a leaf whose delegation has run out is ordered only when it does nothing
  but replace that leaf with a live one (the renewal, late). Any other is refused `policy.blocked` and changes
  nothing; the hub logs the rule's code. A leaf of a revoked device counts as one whose delegation has run out.
- A member's device (`dsip-messaging-device`) does not merge a commit that brings a leaf whose delegation its
  subject did not sign for that device and key, that replaces a leaf with another device's or identity's, or that
  comes from such a leaf (`dropped`, `commit refused: <code>`; the group it holds is unchanged). It merges a commit
  that brings, or comes from, a leaf whose delegation has run out: that leaf is in the group and listed with
  `authenticated: false`, and its content is not rendered, as before. Such a commit is attributed to the leaf's
  identity (`Outcome::Epoch::by`, the `epoch` event's `by`; it was empty), and a leaf it adds is listed in `added`.
  `dsip_mls::roster_change` names an added leaf whose delegation has run out by its subject.
- A member's device proposes and commits the removal of a leaf of a revoked device as soon as it holds the
  revocation, and of a leaf whose delegation expired 7 days ago or more: when it processes a frame and on
  `Messenger::tick`, once a sync has caught it up since it bound, one commit a group at a time, once an epoch. It
  never removes its own leaf, and proposes nothing while its own leaf is not live. When another member's removal is
  ordered first, the device's own is no longer needed after its sync (`no_longer_needed`). In the personal group a
  new archive key follows the removal (M§12.4). `dsip-msg`'s `remove-leaf` and `remove-device` remain.
- An Update commit (`Change::Update`, `Messenger::rekey`) puts the delegation the device holds now in its new leaf,
  so a device started under a renewed delegation renews its leaves with it (M§6.2 "Renewal"). It is not committed
  by itself: a host calls `rekey`. `Device::leaf_parameters` (`dsip-mls`).
- New in `dsip-mls`: `commit_leaves` (a staged commit as `commit-leaves` takes it), `lapsed_leaves` (each leaf as
  `lapsed-leaf` takes it: live, expired for how long, or revoked). A leaf whose delegation has run out counts as
  `lapsed` for `external-join-from` only when that delegation names the leaf's own key.
- `demos/revocation-demo.sh`: the members' devices remove the revoked device's leaf themselves.
- `spec/` moves to the DSIP commit with the vectors (2,905).

**Breaking:** no signature changes for spec-gap 222. A hub refuses commits it ordered before (above); a device
commits removals without being asked; `HubView::observe_commit` may return `code` beside `valid: false`.

**Breaking:** `client_hello` takes the dialled URL; `Messenger::hello_frame` and the wasm `Endpoint.hello_frame` /
`Messenger.hello_frame` take the URL first (`hello_frame(url, now)`); `verify_profile_frame` takes the receiver's
DIDs; `dsip_core::envelope::Context`, `SemanticContext`, `RelayConfig` and `MailboxConfig` have new fields. A relay
or mailbox with the default `hello_uri = "required"` refuses clients that send no `uri`.

**Breaking:** `Messenger::external_join` (`dsip-messaging-device`) returns events (`Vec<Event>`), not frames, and the
wasm `Messenger.external_join` returns them as `inbound` does; `Available`, `Conversation` and `Ui::Roster` have new
fields. A device that holds neither state nor a `group-record` for a group no longer joins it by external commit
(its personal group excepted). An external join that was in flight when a device is upgraded is dropped at load and
can be started again.

**Breaking:** `EndpointConfig` has a new field; `CoreEvent::Received` and `AgentEvent::Received` have a new field.
Removed: `CoreConfig::seal`, `Core::seal`, `Core::set_seal`, `CallEvent::ResentInClear` (`dsip-endpoint`);
`AgentConfig::seal`, `Agent::set_seal` (`dsip-transport`); the `seal` configuration field, `Endpoint.seal()` and
`Endpoint.set_seal()` and the `resent_in_clear` call event (`dsip-wasm`); `seal` in `ConsoleOpts` and the `--seal`
flag (`dsip-cli`); `Engine.setSeal()` and `Engine.seal()` (`web/host/engine.js`).

## [2026-12-20] — workspace release

Maintenance: dependency updates in every service and library, and fixes in the relay and the phone library. Nothing
changes on the wire. DSIP spec: `poc-v2.0.3` (unchanged).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 |
| `dsip-cli` | 0.4.1 |
| `dsip-core` | 0.6.0 |
| `dsip-dht` | 0.4.0 |
| `dsip-endpoint` | 0.11.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.1 |
| `dsip-kt` | version.workspace = true |
| `dsip-mailbox` | 0.8.2 (was 0.8.1) |
| `dsip-media` | 0.5.0 |
| `dsip-messaging-device` | 0.8.0 |
| `dsip-messaging` | 0.9.0 |
| `dsip-messenger` | 0.10.0 |
| `dsip-mls` | 0.2.0 |
| `dsip-node` | 0.2.1 (was 0.2.0) |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.16.1 (was 0.16.0) |
| `dsip-push` | 0.2.2 (was 0.2.1) |
| `dsip-recording` | version.workspace = true |
| `dsip-relay` | 0.6.4 (was 0.6.3) |
| `dsip-schema` | 0.5.0 |
| `dsip-session` | 0.6.0 |
| `dsip-testkit` | 0.5.0 |
| `dsip-transport` | 0.21.0 (was 0.20.0) |
| `dsip-wake` | 0.5.0 |
| `dsip-wasm` | 0.5.0 |
| `dsip-webrtc-binding` | 0.3.0 |

**Breaking changes:** none.

### Changed

- Dependencies: `serde_json` 1.0.157, `rustls` 0.23.49, `rustls-webpki` 0.103.17, `webpki-roots` 1.0.12, `snow`
  0.9.7. `dsip-mailbox`, `dsip-node` and `dsip-push` take a patch version for it. `dsip-msg events` names its TLS
  provider (aws-lc-rs), as `dsip_transport::tls` does.

### Fixed

- `dsip-relay`: a connection that cannot be accepted no longer ends the listener; the TLS handshake, the request
  head and the WebSocket upgrade each have the ten seconds a `hello` has.
- `dsip-relay`: a `delegation-revocation` ends a binding or a wake registration only of a device that acts for its
  subject (§7.4, W§4.3). `Wakes::identity_of` (`dsip-transport`) says which identity a device registered for.
- `dsip-phone`: `Phone::revoke_grants_to` withdraws every grant to the identity, including one the first
  revocation's key rotation re-issued (P§12.5).

## [2026-12-19] — workspace release

A device that revoked a grant can give its contact a new one without the contact introducing itself again, until the
revoked grant would have ended (§19.4 "Granting again after a revocation", DSIP spec-gap 216). Nothing changes on the
wire; the services are unchanged. DSIP spec: `poc-v2.0.3` (was `poc-v2.0.2`; 2,764 vectors, 0 failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 |
| `dsip-cli` | 0.4.1 |
| `dsip-core` | 0.6.0 |
| `dsip-dht` | 0.4.0 |
| `dsip-endpoint` | 0.11.0 (was 0.10.1) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.1 |
| `dsip-kt` | version.workspace = true |
| `dsip-mailbox` | 0.8.1 |
| `dsip-media` | 0.5.0 |
| `dsip-messaging-device` | 0.8.0 |
| `dsip-messaging` | 0.9.0 |
| `dsip-messenger` | 0.10.0 |
| `dsip-mls` | 0.2.0 |
| `dsip-node` | 0.2.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.16.0 (was 0.15.1) |
| `dsip-push` | 0.2.1 |
| `dsip-recording` | version.workspace = true |
| `dsip-relay` | 0.6.3 |
| `dsip-schema` | 0.5.0 |
| `dsip-session` | 0.6.0 (was 0.5.0) |
| `dsip-testkit` | 0.5.0 |
| `dsip-transport` | 0.20.0 (was 0.19.1) |
| `dsip-wake` | 0.5.0 |
| `dsip-wasm` | 0.5.0 |
| `dsip-webrtc-binding` | 0.3.0 |

**Breaking changes:** `dsip_session::endpoint::Contacts` and `dsip_endpoint::ContactFile` gain the public field
`grants_revoked` (#119): code that builds either with a struct literal names it. A `ContactFile` saved before reads
as before.

### Added

- `dsip-session`, `dsip-endpoint`, `dsip-transport`, `dsip-phone`: a grant may follow a grant this device revoked,
  until the revoked grant's `valid_until` (§19.4 "Granting again after a revocation", DSIP spec-gap 216):
  `Contacts::grants_revoked`, `Core::grant_again`, `Agent::grant_again`, `Phone::revoked` and `Phone::grant_again`.
  `ContactFile` gains `grants_revoked`. Needs the DSIP vectors of spec-gap 216 (`spec/` moved with it).

## [2026-12-15] — workspace release

Presence keys a grant brought that did not open when it came are opened when the state is loaded: a device that
upgraded after its contact did no longer goes on seeing that contact as sealed to others. Nothing changes on the wire.
DSIP spec: `poc-v2.0.2` (unchanged).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 |
| `dsip-cli` | 0.4.1 |
| `dsip-core` | 0.6.0 |
| `dsip-dht` | 0.4.0 |
| `dsip-endpoint` | 0.10.1 (was 0.10.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.1 |
| `dsip-kt` | version.workspace = true |
| `dsip-mailbox` | 0.8.1 |
| `dsip-media` | 0.5.0 |
| `dsip-messaging-device` | 0.8.0 |
| `dsip-messaging` | 0.9.0 |
| `dsip-messenger` | 0.10.0 |
| `dsip-mls` | 0.2.0 |
| `dsip-node` | 0.2.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.15.1 |
| `dsip-push` | 0.2.1 |
| `dsip-recording` | version.workspace = true |
| `dsip-relay` | 0.6.3 |
| `dsip-schema` | 0.5.0 |
| `dsip-session` | 0.5.0 |
| `dsip-testkit` | 0.5.0 |
| `dsip-transport` | 0.19.1 |
| `dsip-wake` | 0.5.0 |
| `dsip-wasm` | 0.5.0 |
| `dsip-webrtc-binding` | 0.3.0 |

**Breaking changes:** none.

### Fixed

- `dsip-endpoint`: a held grant whose presence keys did not open when it came (sealed to a key agreement key the
  device did not then try, as before 2026-12-14) is opened when the state is loaded, with the secrets held now. The
  grant is delivered once, so its keys were otherwise lost until the grantor's next rotation or renewal.

## [2026-12-14] — workspace release

An identity whose key agreement secret changed rotates its presence keys and sends its contacts the new ones: before,
its watchers went on holding keys that opened nothing, and saw it as sealed to others. Nothing changes on the wire.
DSIP spec: `poc-v2.0.2` (unchanged).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 |
| `dsip-cli` | 0.4.1 |
| `dsip-core` | 0.6.0 |
| `dsip-dht` | 0.4.0 |
| `dsip-endpoint` | 0.10.0 (was 0.9.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.1 |
| `dsip-kt` | version.workspace = true |
| `dsip-mailbox` | 0.8.1 |
| `dsip-media` | 0.5.0 |
| `dsip-messaging-device` | 0.8.0 |
| `dsip-messaging` | 0.9.0 |
| `dsip-messenger` | 0.10.0 |
| `dsip-mls` | 0.2.0 |
| `dsip-node` | 0.2.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.15.1 |
| `dsip-push` | 0.2.1 |
| `dsip-recording` | version.workspace = true |
| `dsip-relay` | 0.6.3 |
| `dsip-schema` | 0.5.0 |
| `dsip-session` | 0.5.0 |
| `dsip-testkit` | 0.5.0 |
| `dsip-transport` | 0.19.1 (was 0.19.0) |
| `dsip-wake` | 0.5.0 |
| `dsip-wasm` | 0.5.0 |
| `dsip-webrtc-binding` | 0.3.0 |

**Breaking changes:** `dsip-endpoint`: `ContactFile` has two more public fields, `key_agreements` and
`presence_secret` (#115). Code that builds one field by field names them or ends with `..Default::default()`; a
file saved before reads as before.

### Fixed

- `dsip-endpoint`: an identity whose key agreement secret changed (it was given a delegated key, §7.3, or that key
  was replaced) derived every presence key from the new secret at the same epochs (P§12.1), so the keys its grants had
  carried opened nothing it sealed from then on, and its watchers saw it as sealed to others for as long as their
  grants lasted. The state now carries a mark of the secret its keys came from (`ContactFile::presence_secret`); when
  the secret held is another, every scope rotates at once and the live grants are followed by ones carrying the keys in
  use (P§12.5). A state saved before the mark was kept rotates once.
- `dsip-endpoint`: the presence keys a grant carries are opened with whichever of the identity's key agreement secrets
  opens them, not the current one only: a grantor that holds no delegation of the grantee seals to its key record's
  own `#ka` (§7.3).
- `dsip-transport`: a grant the core issued is handed to the host (`AgentEvent::GrantIssued`) before it is sent to
  the relay: with the connection down just then, the grant, made once, was not handed over at all.
- `dsip-endpoint`: the key agreement delegations held of other identities are kept with the contacts
  (`ContactFile::key_agreements`), so a grant that follows a rotation after a restart is sealed to the grantee's
  delegated key, which all its devices hold, and not to its key record's.

## [2026-12-13.2] — workspace release

A phone back from having no network asks a contact's relay for their presence at once, not after up to a minute; and a
relay logs and counts the presence subscriptions and records it refuses. Nothing changes on the wire. DSIP spec:
`poc-v2.0.2` (unchanged).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 |
| `dsip-cli` | 0.4.1 |
| `dsip-core` | 0.6.0 |
| `dsip-dht` | 0.4.0 |
| `dsip-endpoint` | 0.9.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.1 |
| `dsip-kt` | version.workspace = true |
| `dsip-mailbox` | 0.8.1 |
| `dsip-media` | 0.5.0 |
| `dsip-messaging-device` | 0.8.0 |
| `dsip-messaging` | 0.9.0 |
| `dsip-messenger` | 0.10.0 |
| `dsip-mls` | 0.2.0 |
| `dsip-node` | 0.2.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.15.1 (was 0.15.0) |
| `dsip-push` | 0.2.1 |
| `dsip-recording` | version.workspace = true |
| `dsip-relay` | 0.6.3 (was 0.6.2) |
| `dsip-schema` | 0.5.0 |
| `dsip-session` | 0.5.0 |
| `dsip-testkit` | 0.5.0 |
| `dsip-transport` | 0.19.0 |
| `dsip-wake` | 0.5.0 |
| `dsip-wasm` | 0.5.0 |
| `dsip-webrtc-binding` | 0.3.0 |

**Breaking changes:** none.

### Added

- **dsip-relay**: a presence subscription or a presence record the relay's authority refuses is logged and counted in
  `/status` and `dsip_relay_refused_total`, by reason, with the detail `subscribe` or `presence`. Until now neither
  appeared anywhere on the relay. What the subscriber is told does not change.

### Fixed

- **dsip-phone**: a contact watched through another relay is asked for again as soon as the phone's own relay binds it
  again. A phone that came back from having no network waited up to a minute before it asked, and showed nothing for
  the contact until then.

## [2026-12-13.1] — workspace release

A relay that starts again still knows the identities it has seen, so a presence watcher its grant admits is not refused
until the watched device comes back. Nothing changes on the wire. DSIP spec: `poc-v2.0.2` (unchanged).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 |
| `dsip-cli` | 0.4.1 |
| `dsip-core` | 0.6.0 |
| `dsip-dht` | 0.4.0 |
| `dsip-endpoint` | 0.9.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.1 |
| `dsip-kt` | version.workspace = true |
| `dsip-mailbox` | 0.8.1 |
| `dsip-media` | 0.5.0 |
| `dsip-messaging-device` | 0.8.0 |
| `dsip-messaging` | 0.9.0 |
| `dsip-messenger` | 0.10.0 |
| `dsip-mls` | 0.2.0 |
| `dsip-node` | 0.2.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.15.0 |
| `dsip-push` | 0.2.1 |
| `dsip-recording` | version.workspace = true |
| `dsip-relay` | 0.6.2 (was 0.6.1) |
| `dsip-schema` | 0.5.0 |
| `dsip-session` | 0.5.0 |
| `dsip-testkit` | 0.5.0 |
| `dsip-transport` | 0.19.0 |
| `dsip-wake` | 0.5.0 |
| `dsip-wasm` | 0.5.0 |
| `dsip-webrtc-binding` | 0.3.0 |

**Breaking changes:** none.

### Fixed

- **dsip-relay**: a relay that starts again from its queue store admits a presence watcher whose grant admits it (P§6)
  while the watched identity's devices are not bound again yet, and says the identity is offline. It refused such a
  watcher `policy.blocked`, as for an identity it had never seen (§9.3), until one of those devices bound again: for a
  phone in the background, until its next wake.

## [2026-12-13] — workspace release

A host can say the network is back, and a lost connection is dialled at once instead of after what is left of its
backoff: for a phone whose system takes the network from an application in the background. The browser client carries
an identity it kept from DSIP 1.0 over to 2.0, and stops sending a hello that cannot be accepted. Nothing changes on
the wire; the services are unchanged. DSIP spec: `poc-v2.0.2` (unchanged).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 |
| `dsip-cli` | 0.4.1 |
| `dsip-core` | 0.6.0 |
| `dsip-dht` | 0.4.0 |
| `dsip-endpoint` | 0.9.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.1 |
| `dsip-kt` | version.workspace = true |
| `dsip-mailbox` | 0.8.1 |
| `dsip-media` | 0.5.0 |
| `dsip-messaging-device` | 0.8.0 |
| `dsip-messaging` | 0.9.0 |
| `dsip-messenger` | 0.10.0 (was 0.9.1) |
| `dsip-mls` | 0.2.0 |
| `dsip-node` | 0.2.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.15.0 (was 0.14.0) |
| `dsip-push` | 0.2.1 |
| `dsip-recording` | version.workspace = true |
| `dsip-relay` | 0.6.1 |
| `dsip-schema` | 0.5.0 |
| `dsip-session` | 0.5.0 |
| `dsip-testkit` | 0.5.0 |
| `dsip-transport` | 0.19.0 (was 0.18.0) |
| `dsip-wake` | 0.5.0 |
| `dsip-wasm` | 0.5.0 |
| `dsip-webrtc-binding` | 0.3.0 |

**Breaking changes:** none.

### Added

- **dsip-transport**, **dsip-phone**, **dsip-messenger**: a host can say the network is back. A phone's system takes
  the network from an application in the background and gives it back when the application is in front or is woken;
  the redial of a lost connection could then be waiting out up to 60 seconds of backoff (§13.2). `Agent::hurry`
  (`Hurry::now`) and `Phone::reconnect_now` dial the relay at once and begin the backoff again;
  `Messenger::reconnect_now` makes a waiting mailbox redial due now. Nothing happens to a connection that is up.

### Fixed

- **dsip-web**: a browser that ran the client under DSIP 1.0 could not bind again. It kept a 1.0 identity (`did:key`
  names, 32-byte seeds, a 1.0 delegation); the engine made 2.0 keys from the seeds and sent a hello carrying the 1.0
  delegation, which a relay and a mailbox refuse `signer-mismatch`. The client now makes the identity again from the
  1.0 identity seed (a new device key and delegation), sets aside what it kept for 1.0 (`dsip-1.0.<key>` in its
  storage), and drops a mailbox named by a 1.0 DID from the settings; a browser that was a device without the
  identity's key is asked to set up again.
- **dsip-web**: a hello refused for the key that signed it or the delegation it carries (`signer-mismatch`,
  `signature-invalid`, `alg-unsupported`, `delegation-*`) is not sent again every 15 seconds: the connection stops and
  the page says so, as it did for a revoked delegation only.

## [2026-12-12.1] — workspace release

A call says what protects its media: the DTLS version and cipher suite and the SRTP profile its media stack negotiated
with the other side's (`Call::media_security`), for an application that shows its user how a call is encrypted.
Nothing changes on the wire; the services are unchanged. DSIP spec: `poc-v2.0.2` (unchanged).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 |
| `dsip-cli` | 0.4.1 |
| `dsip-core` | 0.6.0 |
| `dsip-dht` | 0.4.0 |
| `dsip-endpoint` | 0.9.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.1 |
| `dsip-kt` | version.workspace = true |
| `dsip-mailbox` | 0.8.1 |
| `dsip-media` | 0.5.0 (was 0.4.0) |
| `dsip-messaging-device` | 0.8.0 |
| `dsip-messaging` | 0.9.0 |
| `dsip-messenger` | 0.9.1 |
| `dsip-mls` | 0.2.0 |
| `dsip-node` | 0.2.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.14.0 (was 0.13.0) |
| `dsip-push` | 0.2.1 |
| `dsip-recording` | version.workspace = true |
| `dsip-relay` | 0.6.1 |
| `dsip-schema` | 0.5.0 |
| `dsip-session` | 0.5.0 |
| `dsip-testkit` | 0.5.0 |
| `dsip-transport` | 0.18.0 |
| `dsip-wake` | 0.5.0 |
| `dsip-wasm` | 0.5.0 |
| `dsip-webrtc-binding` | 0.3.0 |

**Breaking changes:** none.

### Added

- **A call says what protects its media.** `Call::media_security` (dsip-phone) returns a `MediaSecurity` once the
  media path's keys are installed: the DTLS version and cipher suite and the SRTP protection profile the two media
  stacks negotiated, and whether the keys took both sealed contributions (WebRTC Media Binding §7, §7.1). It is for an
  application that shows its user how a call is encrypted. `MediaLeg::security` (dsip-media) is the same of one leg;
  only the forge backend says. forge-media `v2026.12.12.1` (`PeerConnection::media_security`).

## [2026-12-12] — workspace release

Media keys are post-quantum between two phones that ask for it: each seals a secret to the other under X-Wing and the
SRTP keys are derived from both and from what DTLS exports (WebRTC Media Binding §7.1). Off unless a host turns it
on (`PhoneBuilder::post_quantum_media`); the services are unchanged. DSIP spec: `poc-v2.0.2` (was `poc-v2.0.1`).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 |
| `dsip-cli` | 0.4.1 |
| `dsip-core` | 0.6.0 (was 0.5.0) |
| `dsip-dht` | 0.4.0 |
| `dsip-endpoint` | 0.9.0 (was 0.8.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.1 |
| `dsip-kt` | version.workspace = true |
| `dsip-mailbox` | 0.8.1 |
| `dsip-media` | 0.4.0 (was 0.3.0) |
| `dsip-messaging-device` | 0.8.0 |
| `dsip-messaging` | 0.9.0 |
| `dsip-messenger` | 0.9.1 |
| `dsip-mls` | 0.2.0 |
| `dsip-node` | 0.2.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.13.0 (was 0.12.0) |
| `dsip-push` | 0.2.1 |
| `dsip-recording` | version.workspace = true |
| `dsip-relay` | 0.6.1 |
| `dsip-schema` | 0.5.0 |
| `dsip-session` | 0.5.0 |
| `dsip-testkit` | 0.5.0 |
| `dsip-transport` | 0.18.0 (was 0.17.0) |
| `dsip-wake` | 0.5.0 |
| `dsip-wasm` | 0.5.0 |
| `dsip-webrtc-binding` | 0.3.0 (was 0.2.0) |

**Breaking changes** (#102): `CoreConfig`, `AgentConfig` and `MediaConfig` have a new field, `Inbound` too;
`CoreEvent` and `AgentEvent` have a new variant.

### Added

- **Post-quantum media keys** (WebRTC Media Binding §7.1, DSIP spec-gap 214). Two phones that both ask for it
  (`PhoneBuilder::post_quantum_media`) seal their offer and answer (§10.4, X-Wing), each carries a 32-octet
  contribution (`pq`) in its `transport:webrtc` descriptor, and the SRTP keys are derived from what DTLS exports and
  both contributions: a call recorded today does not open once the DTLS key exchange falls. `Call::post_quantum_media`
  says whether a call's keys were derived so. It needs the callee's key agreement key (a contact's, a hint's) and
  native media on the forge backend; a peer that sends no contribution (a browser, an older phone, the webrtc-rs
  backend) is called as before, keyed by DTLS alone.
  - `dsip-webrtc-binding`: `pq` (the member, the derivation), `check_offer_sealed`, `check_answer_sealed`,
    `one_answer_sealed`; refusals `binding-pq-invalid`, `binding-pq-in-clear`, `binding-pq-unsolicited`
    (`dsip-core` `RejectCode`).
  - `dsip-endpoint`: `CoreConfig::pq_media`, `CoreEvent::MediaKeys`; `Inbound::sealed` (the fields that arrived
    sealed). `dsip-transport`: `AgentConfig::pq_media`, `AgentEvent::MediaKeys`, `MediaKeys::mix`.
  - `dsip-media`: `MediaConfig::await_keys`, `MediaLeg::set_keys`, `Backend::replaces_keys`, `Error::Unsupported`.

### Changed

- forge-media moves to `v2026.12.12`, which has the SRTP keying hook (forge-webrtc 0.12.0, forge-rtp 0.9.0).
- Breaking for hosts that write these out in full or match them exhaustively: `CoreConfig`, `AgentConfig` and
  `MediaConfig` have a new field; `CoreEvent` and `AgentEvent` a new variant; `Inbound` a new field.

## [2026-12-11.1] — workspace release

TLS key exchange is post-quantum hybrid. A connection between two of these (an endpoint, a relay, a mailbox, the
push gateway) agrees on X25519MLKEM768, so one recorded today does not open once X25519 falls (DSIP §20.9 leaves
TLS to the stack). It is negotiated: a peer without the group connects as before, so a service and its clients are
upgraded in any order. Certificates are unchanged. Media (DTLS-SRTP) is not covered: its key exchange is the DTLS
stack's, which has no hybrid group. DSIP spec: `poc-v2.0.1` (unchanged).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 |
| `dsip-cli` | 0.4.1 (was 0.4.0) |
| `dsip-core` | 0.5.0 |
| `dsip-dht` | 0.4.0 |
| `dsip-endpoint` | 0.8.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.1 (was 0.2.0) |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.8.1 (was 0.8.0) |
| `dsip-media` | 0.3.0 |
| `dsip-messaging-device` | 0.8.0 |
| `dsip-messaging` | 0.9.0 |
| `dsip-messenger` | 0.9.1 (was 0.9.0) |
| `dsip-mls` | 0.2.0 |
| `dsip-node` | 0.2.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.12.0 |
| `dsip-push` | 0.2.1 (was 0.2.0) |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.6.1 (was 0.6.0) |
| `dsip-schema` | 0.5.0 |
| `dsip-session` | 0.5.0 |
| `dsip-testkit` | 0.5.0 |
| `dsip-transport` | 0.17.0 (was 0.16.0) |
| `dsip-wake` | 0.5.0 |
| `dsip-wasm` | 0.5.0 |
| `dsip-webrtc-binding` | 0.2.0 |

**Breaking changes:** none.

### Changed

- **dsip-transport** — rustls's crypto provider is aws-lc-rs, not ring, named on every configuration `tls` builds
  (`acceptor`, `Certificates::acceptor`, `client_config`), whatever default a host installed. `tls::install_provider`
  makes it the process's default, and `tls::https` is a `reqwest::ClientBuilder` made after that; every HTTPS client
  of the workspace is built from it (hints, TURN credentials, wake, `did:web` documents, mailbox peers and blobs,
  APNs and FCM, the gateway's number lookups, the CLI).
- **dsip-relay**, **dsip-mailbox**, **dsip-push** — serve and dial with the above; no change of their own.

## [2026-12-11] — workspace release

Renewing a grant: a host of `dsip-phone` keeps an accepted contact past its grant's `valid_until` without ending
what the grant admitted. Services and the wire are unchanged from `v2026.12.08.1`: a renewal is a grant like any
other to a relay and a mailbox. DSIP spec: `poc-v2.0.1` (was `poc-v2.0`; 2,736 vectors, 0 failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 |
| `dsip-cli` | 0.4.0 |
| `dsip-core` | 0.5.0 |
| `dsip-dht` | 0.4.0 |
| `dsip-endpoint` | 0.8.0 (was 0.7.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.8.0 |
| `dsip-media` | 0.3.0 |
| `dsip-messaging-device` | 0.8.0 |
| `dsip-messaging` | 0.9.0 |
| `dsip-messenger` | 0.9.0 |
| `dsip-mls` | 0.2.0 |
| `dsip-node` | 0.2.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.12.0 (was 0.11.0) |
| `dsip-push` | 0.2.0 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.6.0 |
| `dsip-schema` | 0.5.0 |
| `dsip-session` | 0.5.0 (was 0.4.0) |
| `dsip-testkit` | 0.5.0 |
| `dsip-transport` | 0.16.0 (was 0.15.0) |
| `dsip-wake` | 0.5.0 |
| `dsip-wasm` | 0.5.0 (was 0.4.0) |
| `dsip-webrtc-binding` | 0.2.0 |

**Breaking changes:** none. `dsip-session`'s `LocalEvent` gains the variant `RenewGrant`; a host that
matches it exhaustively adds an arm (#99).

### Added

- Renewing a grant (DSIP §19.4 "Renewing a grant", spec-gap 213): a grant that follows a live grant with the same
  scope and audience and a later `valid_until`, without revoking the followed one, so its grantee's calls and watch
  go on. `dsip-session` `LocalEvent::RenewGrant` and `Refusal::NotARenewal`; `dsip-endpoint` `Core::renew_grant`;
  `dsip-transport` `Agent::renew_grant`; `dsip-phone` `Phone::renew_grants_to` and `Phone::grants_until`, for a
  host to renew in time and deposit the renewals at the grantee's mailbox.

## [2026-12-08.1] — workspace release

One addition for hosts of `dsip-phone`: a grant's sealed parts can go to the key agreement key the requester's
identity delegated, so every device of the requester opens them. Services and the wire are unchanged from
`v2026.12.08`. DSIP spec: `poc-v2.0` (unchanged).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 |
| `dsip-cli` | 0.4.0 |
| `dsip-core` | 0.5.0 |
| `dsip-dht` | 0.4.0 |
| `dsip-endpoint` | 0.7.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.8.0 |
| `dsip-media` | 0.3.0 |
| `dsip-messaging-device` | 0.8.0 |
| `dsip-messaging` | 0.9.0 |
| `dsip-messenger` | 0.9.0 |
| `dsip-mls` | 0.2.0 |
| `dsip-node` | 0.2.0 |
| `dsip-number` | 0.2.0 |
| `dsip-phone` | 0.11.0 (was 0.10.0) |
| `dsip-push` | 0.2.0 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.6.0 |
| `dsip-schema` | 0.5.0 |
| `dsip-session` | 0.4.0 |
| `dsip-testkit` | 0.5.0 |
| `dsip-transport` | 0.15.0 |
| `dsip-wake` | 0.5.0 |
| `dsip-wasm` | 0.4.0 |
| `dsip-webrtc-binding` | 0.2.0 |

**Breaking changes:** none.

### Added

- **dsip-phone** — `Phone::hold_key_agreement`: a host hands the phone the key agreement delegation of another
  identity, as that identity's hint carries it (§7.3, DHT Hints Profile §5). A grant issued afterwards seals its
  profile card and presence keys to the delegated key, which every device of the requester holds. Before, a host that
  answered an introduction at a mailbox could give the phone only the requester's key records, so those parts went
  to the key record's own key and only the device holding the identity key could open them.

## [2026-12-08] — workspace release

DSIP 2.0 (draft): post-quantum cryptography. Identities and devices are `did:dsip`, signatures are ML-DSA-65 with
Ed25519, sealing is HPKE over X-Wing, and the MLS suite is `0x0020`. **Nothing here interoperates with a 1.0 peer,
and every identity changes**: a 1.0 `did:key` has no 2.0 form, and no 1.0 state is migrated.
DSIP spec: `poc-v2.0` (was `poc-v1.0.11`; 2,733 vectors, 0 failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.2.0 (was 0.1.1) |
| `dsip-cli` | 0.4.0 (was 0.3.1) |
| `dsip-core` | 0.5.0 (was 0.4.0) |
| `dsip-dht` | 0.4.0 (was 0.3.0) |
| `dsip-endpoint` | 0.7.0 (was 0.6.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.2.0 (was 0.1.0) |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.8.0 (was 0.7.1) |
| `dsip-media` | 0.3.0 |
| `dsip-messaging` | 0.9.0 (was 0.8.0) |
| `dsip-messaging-device` | 0.8.0 (was 0.7.0) |
| `dsip-messenger` | 0.9.0 (was 0.8.1) |
| `dsip-mls` | 0.2.0 (was 0.1.0) |
| `dsip-node` | 0.2.0 (was 0.1.1) |
| `dsip-number` | 0.2.0 (was 0.1.0) |
| `dsip-phone` | 0.10.0 (was 0.9.0) |
| `dsip-push` | 0.2.0 (was 0.1.1) |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.6.0 (was 0.5.0) |
| `dsip-schema` | 0.5.0 (was 0.4.0) |
| `dsip-session` | 0.4.0 (was 0.3.0) |
| `dsip-testkit` | 0.5.0 (was 0.4.0) |
| `dsip-transport` | 0.15.0 (was 0.14.0) |
| `dsip-wake` | 0.5.0 (was 0.4.0) |
| `dsip-wasm` | 0.4.0 (was 0.3.0) |
| `dsip-webrtc-binding` | 0.2.0 (was 0.1.0) |

Every crate that signs, verifies, seals or carries an envelope is a minor bump: the move of `spec/` changes what it
does on the wire, whether or not its source changed (`dsip-session`, `dsip-gateway`, `dsip-webrtc-binding`). The
four that do neither are unchanged.

**Breaking changes** (all in #96):

- **The wire.** `ws/2.0`, `messaging/2.0`, core `2.0`, overlay protocol `/dsip/hints/2.0`. A frame may be 524,288
  bytes (was 65,536), an MLS message 131,072 (was 24,576), an introduction 32,768 (was 4,096).
- **Keys and files.** A key is four seeds, kept as the hex of 128 bytes (`KeyPair::secret_hex`, `from_hex`). A 1.0
  key file (the hex of one 32-byte seed) is still read, and expanded into a 2.0 key (`KeyPair::from_seed`), but the
  service's identity is a new `did:dsip` either way: whatever names it by its DID (a client's mailbox setting, a
  `did:web` document, another node's peer list) has to be told the new one. Nothing else a 1.0 service kept
  (enrolments, stored items, registrations, hint records) is migrated, and starting 2.0 on such a state directory
  is untested: start `dsip-relay`, `dsip-mailbox`, `dsip-push` and `dsip-node` on an empty one.
- **`dsip-core`.** `KeyPair::seed` and the 32-byte `public` are gone: `seeds`, `from_seeds`, `secret`,
  `public() -> &[u8]`, `ka_public`, `record`; `from_seed` now derives the four seeds from one. `sign` returns `Vec<u8>`; `keys::verify` takes `&[u8]`. The `did:key`
  helpers (`multibase_ed25519`, `multibase_x25519`, `ed25519_from_multibase`, `x25519_from_multibase`, `is_did`,
  `split_did_url`) and the module `pkarr` are removed. `hpke_seal` and `hpke_open` take X-Wing keys and a 64-byte
  ephemeral seed, and `hpke_seal` returns an `Option`; `x25519_public`, `hpke_derive_sk`,
  `x25519_from_ed25519_seed` and `x25519_from_ed25519_public` are removed. `delegation_payload` takes the device's
  MLS key; `revokes` and `check_binding` take the key records presented (`KeyRecords`, `Candidates`).
  `ProtectedHeader::delegations` is `Vec<Value>`.
- **`dsip-dht`.** `sign_hint(payload, signer)` no longer takes delegations, which travel in a credential bundle;
  `hint_payload` and `hint_payload_with_id` take the bundle's name.
- **`dsip-transport`.** `hints::reachability` returns `Signed` (the hint and its bundle) and `HintsClient::publish`
  takes one; `hints::schedule` takes `Credentials`; `Identity::public` returns `Vec<u8>`;
  `Identity::delegate_device` takes the device's MLS key; `Wakes::due_hints` and `waker::publish_scheduled` use
  `DueHint`.
- **`dsip-wake`.** `scheduled_hint`, `schedule_message` and `schedule_batches` take the credential bundles;
  `seal_keys` returns the public key as `Vec<u8>`, and `register_message` takes it as `&[u8]`.
- **`dsip-schema`.** `sealed::seal` takes an X-Wing key and a 64-byte seed and returns `bool`; `public_key` returns
  `Vec<u8>`; `key_agreement::recipient_key` takes the document as `&Value` and returns the key as `Vec<u8>`;
  `x25519_from_ed25519_public` is removed.
- **`dsip-messaging`.** `seal_introduction` and `seal_introduction_with_card` take an X-Wing key and a 64-byte seed
  and return `bool`. `open_sealed_introduction` and `open_grant_profile` take the key-agreement secret (what the
  `_with` forms took, which are removed). The re-exports from `dsip_core::hpke` follow that module.
- **`dsip-mls`.** `CIPHERSUITE` is `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`, written `0x0020`.
- **`dsip-phone`, `dsip-messenger`.** `hint_schedule` takes the credentials; `Phone::wake_register` takes the seal
  key as `Vec<u8>`.
- **`dsip-wasm`.** `hint_select` takes the credential bundles.
- **`dsip-node`.** The Mainline DHT and Pkarr are gone (withdrawn from the Hints Profile, DSIP spec-gap 201): the
  `[mainline]` section of the config file is now an unknown key, which is an error; `--mainline-*`, `MainlineSection`,
  the Pkarr state and `Node::restore` are removed; `Node::new` takes no Mainline handle. Port 6881/udp is no longer
  used and is gone from the unit, the container and the compose files.
- **`dsip-cli`.** The `pkarr` commands are removed.

**A consumer's workspace needs one patch.** openmls 0.8 writes this ciphersuite as `0x0052`; the profile says
`0x0020`. dsip-rs builds against a copy of `openmls_traits` 0.6.0 with that one value changed (`vendor/README.md`),
through `[patch.crates-io]` in its own `Cargo.toml`. A patch applies to the workspace that declares it, so an
application that depends on dsip-rs must repeat it, or its groups are not ones a dsip-rs peer can join:

```toml
[patch.crates-io]
openmls_traits = { git = "https://github.com/feryx-io/dsip-rs", tag = "v2026.12.08" }
```

- **`did:dsip` and key records** (§7.2): an identity is the hash of its key record (signing key, key-agreement key,
  the next record's hash), and a verifier needs the record. `dsip-core`: `did::key_record`, `did_from_record`,
  `record_keys`, `KeyRecords`; an envelope may carry up to `MAX_DSIP_KEYS` of them (`sign_presenting`,
  `verify_presented`, `Presented`). `hold_key_records` on `Endpoint`, `Agent`, `Phone` and the browser's `Endpoint`
  hands over records learned elsewhere; an endpoint keeps the records of those it granted and was granted by with
  its contacts, so a grant can be re-issued with presence keys after a restart.
- **Signatures and sealing**: ML-DSA-65 with Ed25519 (`keys::ALG`, `SIG_PUB_LEN`, `SIG_LEN`); HPKE over X-Wing
  (`hpke::ALG`, `KA_PUB_LEN`, `ENC_LEN`, `xwing_public`, `fresh_eseed`). What is sealed to a `did:dsip` is sealed to
  the key-agreement key of its record (§10.4).
- **Devices carry their MLS key in their delegation** (`dsip.messaging`): `delegation::issue`, `mls_key`,
  `mls_key_rule_holds`, `verify_delegation_at`, `check_binding_for`.
- **Thin hints** (DHT Hints Profile §5, §10): a hint names a credential bundle (the subject's key records, the
  delegation, the key-agreement credential) by its hash, and the bundle is published and fetched beside it.
  `dsip-dht`: `bundle_bytes`, `bundle_name`, `check_bundle`, `evaluate_with`, `select_with`, `Handle::publish_bundle`,
  `HINT_MAX_BYTES`, `BUNDLE_MAX_BYTES`. `dsip-node`: `POST /dsip/v1/credentials`, bundles returned with
  `GET /dsip/v1/hints/<did>`, and `424` for a hint whose bundle it does not hold. `dsip-transport`:
  `hints::Credentials`, `Signed`, `Records`, `HintsClient::records` and `publish_frame`. `dsip-wasm`:
  `hint_credentials`, `Endpoint::hold_key_agreement`.
- **Ratchet trees** (M§6.4): a tree too large to carry inline goes as a blob, named by its hash, replicated between
  mailboxes and expired after `BLOB_RETENTION_S`; an add too large for one commit is split over several.
  `dsip-mls`: `ratchet_tree`, `pending_ratchet_tree`, `group_info_has_tree`, `join_from_with_tree`,
  `external_join_with_tree`, `HubView::from_group_info_with_tree`. `dsip-messaging`: `tree_retain`.
  `dsip-messaging-device`: `build_within`, `process_with_tree`, the `Messenger`'s `tree_uploads` / `tree_fetches`
  and their answers, `set_blob_endpoint`. `dsip-wasm` and the browser client do the same.
- **`welcome-origin`** (`dsip_messaging::welcome_origin`): who sent a welcome, and through which hub, signed.
- **`dsip-mailbox`**: an identity enrolled at a mailbox whose hint names no mailbox (a device signs one between
  binding its relay and binding its mailbox) no longer loses what the hub sends only once; what the hub sends again
  waits for the hint that says where (DSIP spec-gap 196).
- **`dsip-node`**: the record store is written once a minute, not at each change; a restart may lose the last
  minute's records, which their publishers re-publish.
- **The browser client** speaks 2.0: `did:dsip` contacts, hints with their bundles, the key records of those it
  discovers kept across reloads, ratchet trees by blob.
- **Debug builds are optimized** (`opt-level` 1, dependencies 2): the post-quantum arithmetic made unoptimized
  services too slow for the browser tests' time limits. A first debug build takes longer.
- **Demos and CI**: the three Pkarr demos and `demos/pkarr_relay.py` are removed; the demos, the Node smoke test
  and the packaging tests run on 2.0 identities; CI builds what the demos need before any of them is timed.
- The changelog's history below 2026-12-01 is again the text of the 2026-11-30.1 release: a second, altered copy of
  it had been written into the 2026-12-01 section.

## [2026-12-01] — workspace release

A relay keeps hint schedules too (Wake Profile W§4.5): an identity with a relay and no mailbox stays findable while
its devices sleep. The service's Ping and close are the spec's now (DSIP spec-gap 195, decided). DSIP spec:
`poc-v1.0.11` (was `poc-v1.0.10`; no message, schema or vector changes).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.1 |
| `dsip-core` | 0.4.0 |
| `dsip-dht` | 0.3.0 |
| `dsip-endpoint` | 0.6.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.7.1 (was 0.7.0) |
| `dsip-media` | 0.3.0 |
| `dsip-messaging` | 0.8.0 |
| `dsip-messaging-device` | 0.7.0 |
| `dsip-messenger` | 0.8.1 (was 0.8.0) |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.9.0 (was 0.8.0) |
| `dsip-push` | 0.1.1 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.5.0 (was 0.4.0) |
| `dsip-schema` | 0.4.0 |
| `dsip-session` | 0.3.0 |
| `dsip-testkit` | 0.4.0 (was 0.3.0) |
| `dsip-transport` | 0.14.0 (was 0.13.0) |
| `dsip-wake` | 0.4.0 (was 0.3.0) |
| `dsip-wasm` | 0.3.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes**: `dsip_relay::RelayConfig` has a new field, `hints` (a struct literal without
`..RelayConfig::default()` no longer compiles).

- **A relay keeps hint schedules** (W§4.5; W§4.4): a waker is a relay or a mailbox, and until now only the mailbox
  took `hint-schedule`.
  - `dsip-relay`: with `RelayConfig::hints` (`--hints-node`, `hints_node` in the config file; needs `wake`) it
    answers `hint-schedule` with the checks of W§4.5, says `hint_schedule` in its `wake` capability, keeps the hints
    in `hint-schedules.json` beside its registrations and publishes each at its time. Without a hints node it keeps
    none and refuses the message (`transport.routing-refused`).
  - `dsip-phone`: `Phone::relay_keeps_schedules` and `Phone::hint_schedule`.
  - `dsip-wake`: `schedule_batches` (a schedule's hints as the messages they need).
  - `dsip-transport`: `waker::publish_scheduled`, which the relay and the mailbox share.
  - `dsip-testkit`: `Network::scheduling`.
  - `dsip-messenger`, `dsip-mailbox`: use the shared pieces; nothing changes on the wire.
- **Liveness cites the spec** (§13.2, W§5.1; DSIP spec-gap 195 decided as built): the `Impl:` note on
  `dsip_transport::liveness` is a `Spec:` citation. No behaviour changes.
- **CI**: each change is built once (its pull request, or main), a newer push ends the run before it, and
  `wasm-pack`'s download is retried.

## [2026-11-30.1] — workspace release

The hint schedule (Wake Profile W§4.5, DSIP spec-gap 196): a device leaves the hints of the coming days with its
mailbox, which publishes each at its time, so an identity whose devices sleep stays findable and can be woken. DSIP
spec: `poc-v1.0.10` (was `poc-v1.0.9`).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.1 |
| `dsip-core` | 0.4.0 |
| `dsip-dht` | 0.3.0 |
| `dsip-endpoint` | 0.6.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.7.0 (was 0.6.1) |
| `dsip-media` | 0.3.0 |
| `dsip-messaging` | 0.8.0 |
| `dsip-messaging-device` | 0.7.0 |
| `dsip-messenger` | 0.8.0 (was 0.7.0) |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.8.0 |
| `dsip-push` | 0.1.1 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.4.0 |
| `dsip-schema` | 0.4.0 |
| `dsip-session` | 0.3.0 |
| `dsip-testkit` | 0.3.0 |
| `dsip-transport` | 0.13.0 (was 0.12.0) |
| `dsip-wake` | 0.3.0 (was 0.2.0) |
| `dsip-wasm` | 0.3.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes**: none in a signature. `dsip-wake` now depends on `dsip-dht` (without its node), and its schema
set has a seventh schema, `hint-schedule`. A mailbox with waking on and hints nodes configured advertises
`hint_schedule` in its `wake` capability and writes `hint-schedules.json` beside `wake-registrations.json`.

- **The hint schedule** (Wake Profile W§4.5, DSIP spec-gap 196): a sleeping identity stays findable. A hint lives an
  hour and only a device signs one, so an hour after a phone slept nothing found its mailbox or its relay, nothing
  was held for it, and it was never woken. A device now leaves the hints of the coming days with its mailbox, which
  publishes each at its `issued_at`; the mailbox signs nothing.
  - `dsip-wake`: `check_schedule` (a waker's checks on a `hint-schedule`), `scheduled_hint`, `Schedules` (what is
    held and what is due), `schedule_message`, `ScheduledHint`, `Schedule`, `W_SCHEDULE_S`, `SCHEDULE_MAX`, the
    refusals `SCHEDULE_INVALID` and `SCHEDULE_TOO_LONG`; the schema `hint-schedule`. It now depends on `dsip-dht`
    (without its node).
  - `dsip-transport`: `hints::schedule` and `hints::SCHEDULE_STEP_S` (the hints a device signs ahead);
    `waker::Wakes::schedule` and `due_hints`, kept in `hint-schedules.json` beside the registrations, dropped with a
    revoked or forgotten device.
  - `dsip-mailbox`: answers `hint-schedule` as an owner operation, advertises `hint_schedule` in its `wake`
    capability when it has hints nodes, and publishes what is due on them every tick.
  - `dsip-messenger`: `Messenger::hint_schedule` (as many messages as the frame cap needs, the first with
    `replace`) and `mailbox_keeps_schedules`.
  - `spec/` moves to the DSIP commit with W§4.5 and its vectors.
## [2026-11-30] — workspace release

A mailbox delivers to an identity enrolled at it whose hint has lapsed (#89; DSIP spec-gap 196, its first part), so
that a phone asleep for more than an hour is still stored for and woken. DSIP spec: `poc-v1.0.9` (unchanged).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.1 |
| `dsip-core` | 0.4.0 |
| `dsip-dht` | 0.3.0 |
| `dsip-endpoint` | 0.6.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.6.1 (was 0.6.0) |
| `dsip-media` | 0.3.0 |
| `dsip-messaging` | 0.8.0 |
| `dsip-messaging-device` | 0.7.0 |
| `dsip-messenger` | 0.7.0 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.8.0 |
| `dsip-push` | 0.1.1 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.4.0 |
| `dsip-schema` | 0.4.0 |
| `dsip-session` | 0.3.0 |
| `dsip-testkit` | 0.3.0 |
| `dsip-transport` | 0.12.0 |
| `dsip-wake` | 0.2.0 |
| `dsip-wasm` | 0.3.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes**: none.

- **Fix:** a mailbox delivers to an identity enrolled at it whose hint has lapsed (DSIP spec-gap 196). A hint lives
  an hour and only a device re-signs it, so a phone asleep for longer has none: its own mailbox, as the hub of a
  conversation, found "no mailbox" for it, stored nothing, and so never woke it (W§5.1). With no document and no
  verified hint, `dsip-mailbox` now takes an identity it serves (M§4.1) as its own. A document or a live hint that
  names another mailbox is still followed first. A member whose mailbox is elsewhere is not helped by this: the
  spec-gap is about that.

## [2026-11-29] — workspace release

A connection that went silent is ended, at the relay, the mailbox and the client (DSIP spec-gap 195); profile cards
(spec-gaps 186, 192, 193); video added to a call under way; an update never answered lapses (spec-gap 191); an agent
whose relay is away goes on running. DSIP spec: `poc-v1.0.9` (was `poc-v1.0.8`).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.1 (was 0.3.0) |
| `dsip-core` | 0.4.0 (was 0.3.0) |
| `dsip-dht` | 0.3.0 (was 0.2.0) |
| `dsip-endpoint` | 0.6.0 (was 0.5.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.6.0 (was 0.5.0) |
| `dsip-media` | 0.3.0 (was 0.2.1) |
| `dsip-messaging` | 0.8.0 (was 0.7.0) |
| `dsip-messaging-device` | 0.7.0 (was 0.6.0) |
| `dsip-messenger` | 0.7.0 (was 0.6.1) |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.8.0 (was 0.7.0) |
| `dsip-push` | 0.1.1 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.4.0 (was 0.3.1) |
| `dsip-schema` | 0.4.0 (was 0.3.0) |
| `dsip-session` | 0.3.0 (was 0.2.0) |
| `dsip-testkit` | 0.3.0 |
| `dsip-transport` | 0.12.0 (was 0.11.0) |
| `dsip-wake` | 0.2.0 |
| `dsip-wasm` | 0.3.0 (was 0.2.0) |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes**: `dsip-relay` and `dsip-mailbox`: `RelayConfig` and `MailboxConfig` gain the public field
`liveness` (#87); a struct literal that names every field must add it. `dsip-messaging-device`: `Ui` gains the
variant `Card` (#85), and `Ui::Request` and `Ui::Granted` gain fields. `dsip-phone`: `GrantRequest` gains a field, and
`dsip-messaging`: `first_contact::Request` and `first_contact::Grant` gain fields, for a profile card. `dsip-dht` and `dsip-core`: `Hint` and `DidDocument` have a new field.
`dsip-endpoint` and `dsip-media`: `CallCommand` and `MediaRequest` have a new variant each. `dsip-session`:
`LocalEvent::Update` has a new field, `UiEvent` a new variant, `Session` a new public field; `dsip-endpoint`:
`CallEvent` has a new variant. `dsip-transport`: a send on a connection found dead no longer waits for the new one
(#82), and `Error` gains `Silent`, `ConnectTimeout` and `Closing`. The spec move brings the profile card's schemas
and the 16,384-byte introduction cap, so `dsip-schema` takes a minor bump; `dsip-wasm` types the new `update_lapsed`
event. Each entry below names the rest.

- **Fix:** a connection that went silent is ended (§13.2; DSIP spec-gap 195). Neither the relay nor the mailbox
  closed a connection whose far end vanished without closing it (a phone that lost its network, a computer put to
  sleep): on the public servers such connections were still bindings after 17 days. The device behind one was
  delivered to instead of held for, and never woken (W§5.1: no wake while bound); at a mailbox the dead connection
  stayed the device's binding, and each later connection handed the binding back to it. The relay and the mailbox
  now send a Ping of their own after 30 s of silence (a browser cannot send one) and close a connection from which
  nothing came for 90 s. `Connection::recv` gives up a connection whose Pings went unanswered for 90 s with the new
  `Error::Silent`, and the agent dials again: a client whose relay vanished used to believe itself connected.
  New: `dsip_transport::liveness` (`Liveness`, `LivenessConfig`, `Due`), and the public fields
  `RelayConfig::liveness` and `MailboxConfig::liveness` (a struct literal that names every field must add it).
- **A changed profile card goes in the direct conversation** (M§8.6, spec-gap 193): the object `profile-card`.
  `Messenger::send_card(peer, card, now)` (dsip-messaging-device) sends this identity's card to `peer` in the direct
  conversation with it, or returns `None` when there is none (the caller then follows the grant, as before). A card
  received is taken only while a grant from its sender is held and has not expired, and comes out as `Ui::Card { by,
  card, from_archive }` (a new variant: a host that matches `Ui` exhaustively adds an arm); it is archived as state
  and restored on a device added later. `dsip-messaging` checks the object (`direct-conversation-only`) and counts
  it as state in the history machine. A following grant is a first-contact deposit, which a mailbox rate-limits:
  on devices the sixth changed picture within the hour was refused.
- **A changed profile card reaches those already granted** (§19.4 "A changed card", spec-gap 192).
  `Phone::send_card(identity, card)` follows each live grant issued to `identity` with one that carries the card
  sealed to it, with the same scope, lifetime and audience, and revokes nothing: the grantee's watch of our presence
  goes on (a revocation would end it, which a grantee takes for the share ending and drops the card). It returns the
  grants for the host to deposit at the grantee's mailbox. `Phone::granted()` lists the identities holding a live
  grant. Beneath: `LocalEvent::RegrantCard` (the trace event `regrant_card`), `Core::regrant_card`,
  `Agent::regrant_card`.
- **Fix:** a dial that is never answered ends. The steps before `hello` (the TCP connection, TLS, the WebSocket
  upgrade) had no bound, so a dial whose far end went away unheard, as when the machine slept in the middle of it,
  waited for ever: the agent's redial task (§13.2) made no further attempt and the device stayed off its relay,
  unreachable and without presence, until the app was restarted. One dial now gets `CONNECT_TIMEOUT_S` (20 s) and
  fails with `Error::ConnectTimeout`; the backoff goes on from there. The same holds for a messenger's dial of its
  mailbox and an agent's of another relay.
- `Messenger::settle` keeps one clock for its whole wait: frames arriving more often than once a second no longer
  hold back the engine's tick (M§9.4 retries) until they stop.
- **Fix:** an agent whose relay is away goes on running. `Agent::next` used to redial inside itself for as long as
  the relay was unreachable (§13.2), so meanwhile no engine timer fired, no wake returned and the host's requests
  waited: a call could not be hung up (its media went on), and T-Establish, T-Ring or an update's lapse came only
  when the relay was back. The connection is now redialled by a task of its own. What is to be sent to the relay
  meanwhile is held (at most `agent::HELD_MAX`, 64 messages) and sent in order on the new connection, except what
  has expired by then. **Behaviour change:** a send on a connection found dead no longer waits for the new one; it
  returns at once and the message goes out as the host takes the agent's events.
- **Fix:** `Agent::next` advances the engine's clock before a wake returns from it. A host that woke it more often
  than its timers were due kept them from firing until a frame happened to arrive: a phone publishing presence wakes
  its agent every second, so an update's lapse (§12.8 rule 7), T-Ring or T-Establish (§12.10) came late or, on a
  quiet connection, not at all. Seen as an asking for video that stayed "asking" well past its 30 s.
- `dsip subscribe` and `dsip presence watch` drop a `notify` of another subscription (§9.3) instead of counting its
  `seq` as their own: one kept for the device from an earlier subscription made every later notify look stale, which
  is how the presence demo failed now and then. The relay-rebind demo waits for the relay to log the unbind.
- **Fix:** `Phone::close` no longer waits forever when the relay is away. The agent redials a lost connection for as
  long as it runs (§13.2), and a wake is not heard meanwhile, so the phone's task never read the close. New in
  `dsip-transport`: `Agent::closer` and `agent::Closer`, by which a host says it is closing, and `Error::Closing`,
  which `Agent::next` and a send return when the connection is lost and the host is closing. `Phone::close` uses it.
- `dsip_endpoint::Calls`: an answer that arrives after our update lapsed (§12.8 rule 7) is still not applied, and now
  brings a new update of the call as it is here, once, so that the two sides agree about the media again (the
  rule's SHOULD).
- Profile cards, the extension `profile-card/1.0` (DSIP spec-gap 186): `dsip_core::profile_card` (the card's rules,
  the 16,384-byte cap of an introduction that carries `sealed` and lists the extension), and in
  `dsip_messaging::first_contact` `seal_introduction_with_card`, `seal_grant_profile`, `open_grant_profile`,
  `profile_card_send`; `open_sealed_introduction` returns a card beside the purpose. The relay and the mailbox
  advertise `introduction_max_bytes` 16,384. A sealed purpose is now parsed as §10.3 JSON.
- Profile cards through the facades. `Messenger::introduce_with_card` seals a card beside the purpose, and every
  sealed introduction now lists `profile-card/1.0`. `Core`/`Agent::grant_request_with_card` and
  `GrantRequest::profile` put a card on a grant. Cards received are on `first_contact::Request`/`Grant` and on
  `Ui::Request`/`Ui::Granted` (`profile`, `profile_cards`, `profile_sent`). `dsip_core::profile_card` gains
  `seal_grant_profile`, `open_grant_profile`, `list_profile_card`. **Breaking:** `dsip_phone::GrantRequest`,
  `first_contact::Request` and `first_contact::Grant` have new fields, and the two `Ui` variants have new members.
- What an identity says it supports (DSIP spec-gap 189). `dsip_transport::hints::reachability_listing` lists
  extensions in a hint's own `dsip.extensions`; a verified `dsip_dht::record::Hint` carries them (`extensions`);
  `DidDocument` reads `dsipExtensions`; `dsip_messenger::Messenger::peer_lists` answers from the document, else
  from the hint. **Breaking:** `Hint` and `DidDocument` have a new field.
- A grantee learns that a grant was revoked (DSIP spec-gap 190). `dsip_phone::Phone::share_ended` gives a
  `ShareEnded` when a presence subscription that presented grants held from an identity is ended with
  `policy.terminated` while one of them still ran: all a grantee sees of a revocation, and when the receiver of a
  grant's profile card stops showing it (§19.4). `spec/` moves to DSIP 25ebeff.
- Video added to a call under way (§12.8, B§5.2–B§5.3). `dsip_endpoint::CallCommand::AddVideo` re-offers with a
  video section; `dsip_phone::Call::add_video` asks for it, `Call::video_ask` (`VideoAsk`) says whether the asking
  waits or was refused, and `Call::video` turns true once the answer takes it. `dsip_media::MediaLeg` gains
  `add_video`, `drop_video` and `rollback` (forge). An `update`'s `media[]` now follows the SDP it carries (B§2.1),
  and a call that has video keeps it in a later re-offer. A rejected update, or one that lost a glare, gives
  `MediaRequest::Rollback`: the leg discards its offer (B§5.2); the browser client does the same. A second update
  is not sent while one is outstanding (§12.8 rule 2), and the winner of a glare is no longer told
  `UpdateOffered` for the update it rejected. **Changed:** `dsip-phone` answers the far end's `update` (it left
  them unanswered); a phone with video takes video added by the far end, and its application decides whether its
  own camera sends. **Breaking:** `CallCommand` and `MediaRequest` have a new variant each.
- An update never answered lapses at its `expires_at` (§12.8 rule 7, DSIP spec-gap 191). `dsip_session` ends the
  outstanding update at that instant: its sender gets `UiEvent::UpdateRejected` with `session.expired`, its
  receiver the new `UiEvent::UpdateLapsed`; `LocalEvent::Update` takes a `validity` (30 s by default,
  `UPDATE_VALIDITY_S`). `dsip_endpoint::Calls` rolls the lapsed offer back (`MediaRequest::Rollback`), tells the
  application of a peer's lapsed update (`CallEvent::UpdateLapsed`), no longer applies an `answer` that names no
  outstanding update of ours, and a call whose video was refused is an audio call again for its next re-offer. With
  `dsip-phone`, `Call::video_ask` becomes `Refused` when the peer never answers. Not done: the new `update` the
  rule says a sender SHOULD send after discarding a late answer. **Breaking:** `LocalEvent::Update` has a new
  field, `UiEvent` and `CallEvent` a new variant, `Session` a new public field. `spec/` moves to DSIP de63ff1 (spec-gap 191 merged).

## [2026-11-15.1] — workspace release

Mailbox admission codes: an operator's mailbox can enrol only the identities it chose, by a code given out of band
(DSIP spec-gap 185). DSIP spec: `poc-v1.0.8` (was `poc-v1.0.7`).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.0 |
| `dsip-core` | 0.3.0 (was 0.2.0) |
| `dsip-dht` | 0.2.0 |
| `dsip-endpoint` | 0.5.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.5.0 (was 0.4.2) |
| `dsip-media` | 0.2.1 |
| `dsip-messaging` | 0.7.0 (was 0.6.0) |
| `dsip-messaging-device` | 0.6.0 |
| `dsip-messenger` | 0.6.1 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.7.0 |
| `dsip-push` | 0.1.1 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.1 |
| `dsip-schema` | 0.3.0 (was 0.2.0) |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.3.0 |
| `dsip-transport` | 0.11.0 |
| `dsip-wake` | 0.2.0 |
| `dsip-wasm` | 0.2.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes**: `dsip-mailbox`: `MailboxConfig` gains the public field `admission` (#67); a struct literal that
names every field must add it (`MailboxConfig::new` is unaffected). The spec move registers two reason tokens and the
`mailbox-config` field `admission`, so `dsip-core` and `dsip-schema` take minor bumps.

### Added

- Mailbox admission codes (DSIP spec-gap 185, M§4.1): `dsip-mailbox --admission` enrols, within `--serve-any`, only
  identities whose `mailbox-config` presents a code its operator issued (`dsip-mailbox admin admission-new USES[:DAYS]`,
  `admissions`, `admission-revoke CODE`; `MailboxServer::admin` for a program that embeds it). A code is spent by the
  enrolment it makes, and codes survive a restart. The `hello` says `enrolment: "admission"` (or `open`, `closed`).
  Refusals are `mailbox.admission-required` and `mailbox.admission-refused`, rate-limited per device (`policy.rate-limited`
  after 5 in 10 minutes). `dsip_messaging::enrolment::Enrolment` gains the codes (`owner_op_admitted`, `issue_code`,
  `revoke_code`, `codes`), pinned by the `enrolment-admission-*` vectors.

## [2026-11-15] — workspace release

A fix for video calls: after a host's first video call, no later call sent video. DSIP spec: `poc-v1.0.7`,
unchanged.

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.0 |
| `dsip-core` | 0.2.0 |
| `dsip-dht` | 0.2.0 |
| `dsip-endpoint` | 0.5.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.2 |
| `dsip-media` | 0.2.1 (was 0.2.0) |
| `dsip-messaging` | 0.6.0 |
| `dsip-messaging-device` | 0.6.0 |
| `dsip-messenger` | 0.6.1 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.7.0 |
| `dsip-push` | 0.1.1 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.1 |
| `dsip-schema` | 0.2.0 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.3.0 |
| `dsip-transport` | 0.11.0 |
| `dsip-wake` | 0.2.0 |
| `dsip-wasm` | 0.2.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes**: none (a patch).

### Fixed

- `dsip-media`: a video sender ends with its leg (#65). A host makes every leg from one `VideoConfig` (dsip-phone
  does: one feed from the camera), and the forge backend's sender held the feed for as long as it lived, dropping
  frames once its leg stopped sending. After the first video call, no call sent video: each side saw its own camera,
  neither the other's. It now ends when the leg closes or is dropped, and the next leg takes the feed.

## [2026-11-14] — workspace release

Video in the media leg: a call can carry H.264 or VP8 next to its audio, on the forge backend, with loss repair and
keyframe requests, chosen per call (`Phone::video_call`); an answer now describes only the media its SDP accepted; and
a voicemail offer says whether it may be video (DSIP spec-gaps 181–184). DSIP spec: `poc-v1.0.7` (was `poc-v1.0.6`).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.0 |
| `dsip-core` | 0.2.0 |
| `dsip-dht` | 0.2.0 |
| `dsip-endpoint` | 0.5.0 (was 0.4.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.2 |
| `dsip-media` | 0.2.0 (was 0.1.1) |
| `dsip-messaging` | 0.6.0 (was 0.5.0) |
| `dsip-messaging-device` | 0.6.0 |
| `dsip-messenger` | 0.6.1 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.7.0 (was 0.6.0) |
| `dsip-push` | 0.1.1 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.1 |
| `dsip-schema` | 0.2.0 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.3.0 |
| `dsip-transport` | 0.11.0 |
| `dsip-wake` | 0.2.0 |
| `dsip-wasm` | 0.2.0 (was 0.1.0) |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes**: `dsip-media`: `MediaConfig` and `Stats` gain fields (`video`; `video_frames_in`,
`video_frames_out`, `keyframes_asked`), so struct literals without `..Default::default()` stop compiling (#62).
`dsip-wasm`: `voicemail_offer` takes a fifth argument, `call_video` (optional in JavaScript), and its result gains
`kind` (#61). `dsip-endpoint`: `InvitePatch` and `MediaRequest::Offer` gain fields (`video`) (#64).
`dsip-messaging` and `dsip-phone` take minor bumps for new behaviour and API (#61, #62, #64).

### Added and changed

- `dsip-messaging`: `client::voicemail_offer` answers the voicemail's `kind` with every offer: `video` only when the
  attempt offered video (`call_video`) and the callee's entry `accepts` `video`, else `audio` (DSIP spec-gap 184,
  M§13.2). `dsip-wasm`'s `voicemail_offer` takes an optional `call_video` and reads `accepts` from the entry.
- DSIP spec: `poc-v1.0.7` (spec-gaps 181–184: video codecs, the codec table, video content, video voicemail).
- `dsip-media`: video (B§3.4). `MediaConfig.video` (`VideoConfig`: codecs, a `VideoFeed` of coded frames to send, a
  sink for the frames received, a channel for the far end's `VideoRequest`s, `max_kbps`) gives a leg a video section
  after its audio one. On the forge backend frames are packetized (`forge_rtp::video`), kept for retransmission and
  resent on NACK; received packets are assembled into whole frames, losses NACKed, and a keyframe asked for (PLI, at
  most every 500 ms) when one cannot be repaired; the far end's PLI, FIR and REMB reach the host as `Keyframe` and
  `Bitrate`. The webrtc-rs backend refuses video (`Error::VideoUnsupported`) for now. `Stats` counts video frames
  in and out and keyframes asked for. Breaking: `MediaConfig` and `Stats` gain fields.
- `dsip-endpoint`: an answer's `media[]` follows its SDP: a section the SDP refused (port 0) is left out, and each
  codec is the one the `m=` line put first (B§2.1). Before, a refused video section was still described, and a
  caller checking the answer ended the call `media.failed`.
- `dsip-phone`: video per call. `Phone::video_call` offers video (when the phone's `Media::Native` has a video
  section, `Media::video`); `Phone::call` stays audio only, so a callee whose answer to video its caller would refuse
  (dsip-rs before this release described a refused section, B§2.1) is never offered it. An incoming call gets a video
  section only when its offer carries a live `m=video`. `Call::video` says whether a call carries video.
- `dsip-endpoint`: `InvitePatch::video` offers video in one invite whatever `CoreConfig::video` says;
  `MediaRequest::Offer` gains `video` so the host's leg matches the descriptors (B§2.1); `Core::video`. Breaking:
  `InvitePatch` and `MediaRequest::Offer` gain fields.

## [2026-11-11.2] — workspace release

A phone whose mailbox sends a frame too large for the connection asks for fewer items instead of asking again for the
same ones, and the vector suite now checks that a mailbox's pages fit the frame cap, against the mailbox's own paging
(DSIP spec-gap 180). DSIP spec: `poc-v1.0.6` (was `poc-v1.0.5`).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.0 |
| `dsip-core` | 0.2.0 |
| `dsip-dht` | 0.2.0 |
| `dsip-endpoint` | 0.4.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.2 (was 0.4.1) |
| `dsip-media` | 0.1.1 |
| `dsip-messaging` | 0.5.0 (was 0.4.0) |
| `dsip-messaging-device` | 0.6.0 (was 0.5.0) |
| `dsip-messenger` | 0.6.1 (was 0.6.0) |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.6.0 |
| `dsip-push` | 0.1.1 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.1 |
| `dsip-schema` | 0.2.0 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.3.0 |
| `dsip-transport` | 0.11.0 (was 0.10.0) |
| `dsip-wake` | 0.2.0 |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes**: none. `dsip-messaging`, `dsip-messaging-device` and `dsip-transport` take minor bumps for new API
(#58).

### Added

- `dsip-messaging-device`, `dsip-messenger`: a device whose mailbox sends a frame over the cap (closed with 1009) syncs
  again with half the `limit`, at least 1, instead of the same `sync` (M§5.4, spec-gap 180); one that sent none asks
  for 100. At 1 the redial's backoff is the wait. The reduced `limit` is not saved, so a restart drops it.
  `Messenger::too_large`, `Resume::too_large`; `dsip_transport::conn::OVERSIZE_FRAME` names the error.
- `dsip-messaging`: the `items-pages` vectors (M§5.4, spec-gap 180) run against `wire::fit_items`, the mailbox
  service's paging by bytes, moved here from `dsip-mailbox`; `resume-trace` `too_large`.

### Changed

- `dsip-mailbox`: pages with `dsip_messaging::wire::fit_items`, the function the vectors test; unchanged in behaviour
  (#58).

## [2026-11-11.1] — workspace release

The mailbox's sync pages fit the transport's frame cap: a phone with many messages waiting no longer loops
reconnecting. Only `dsip-mailbox` changes. DSIP spec: `poc-v1.0.5`, unchanged.

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.0 |
| `dsip-core` | 0.2.0 |
| `dsip-dht` | 0.2.0 |
| `dsip-endpoint` | 0.4.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.1 (was 0.4.0) |
| `dsip-media` | 0.1.1 |
| `dsip-messaging` | 0.4.0 |
| `dsip-messaging-device` | 0.5.0 |
| `dsip-messenger` | 0.6.0 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.6.0 |
| `dsip-push` | 0.1.1 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.1 |
| `dsip-schema` | 0.2.0 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.3.0 |
| `dsip-transport` | 0.10.0 |
| `dsip-wake` | 0.2.0 |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes**: none (a patch).

### Fixed

- `dsip-mailbox`: a sync's `items` envelope fits the 65,536-byte `ws/1.0` cap (M§5.4, §13.2). A page is sent as the
  longest prefix whose frame fits, with `next` its last cursor, and the device syncs on from there. Pages were bounded
  by count alone: a phone with 54 items waiting (44,756 bytes, about 80 KB as one frame) refused the frame, reconnected
  and synced from the start again, every second, and showed its mailbox as not connected.

## [2026-11-11] — workspace release

Phones on mobile networks: TURN for calls' media, and a phone that survives its relay connection being closed while
it is locked. Attachments and deleting messages on a device. The first release under the feryx-io organization: its
images are `ghcr.io/feryx-io/dsip-relay`, `-mailbox`, `-push` and `-node` (earlier releases' images stay under
`ghcr.io/thevoiceguy`). DSIP spec: `poc-v1.0.5`, unchanged.

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.0 |
| `dsip-core` | 0.2.0 |
| `dsip-dht` | 0.2.0 |
| `dsip-endpoint` | 0.4.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.0 |
| `dsip-media` | 0.1.1 |
| `dsip-messaging` | 0.4.0 |
| `dsip-messaging-device` | 0.5.0 (was 0.4.0) |
| `dsip-messenger` | 0.6.0 (was 0.5.0) |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.6.0 (was 0.5.0) |
| `dsip-push` | 0.1.1 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.1 |
| `dsip-schema` | 0.2.0 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.3.0 |
| `dsip-transport` | 0.10.0 (was 0.9.0) |
| `dsip-wake` | 0.2.0 |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes**: none. The additions are new public API (minor bumps).

The services are unchanged in behaviour and rebuilt; their packages and images link to feryx-io.

### Added

- `dsip-transport`: `turn::TurnClient`, short-lived TURN credentials from a relay's `/turn` (the ones the browser
  client already uses).
- `dsip-phone`: `PhoneBuilder::turn`. Before a call's media starts, the phone asks for credentials, keeps them until
  five minutes before they expire, and gives the leg the relay's TURN servers. A call whose credentials cannot be had
  goes without TURN. So does one whose TURN server is not ready within 4 s; the leg is made again without it, and calls
  skip TURN for 5 minutes. Calls between a phone on a mobile network and a desktop behind a home NAT rang but carried
  no audio.
- `dsip-messaging-device`: `Messenger::forget_message` and `Messenger::forget_thread` delete one message, or a whole
  thread, on this device only; nothing is sent. The keys of deleted messages are saved (`forgotten` in the state), so
  a copy from the archive or MLS is not shown again.
- `dsip-messenger`: `Messenger::upload_blob` seals a payload and uploads it to the identity's mailbox (M§8.4 rules
  1–2, M§5.6), returning an `UploadedBlob` for the content object; `dsip-messaging-device`: `blob::attachment_content`
  makes the `image` and `file` objects (`purpose` `attachment`, M§8.2). Hosts other than the CLI can now send files.

### Fixed

- `dsip-transport`: a message to the agent's relay that fails to send is a connection lost, as a failure to receive
  already was: the agent reconnects (§13.2) and sends it on the new connection, instead of returning the error from
  whatever sent it. One to another relay that fails closes that connection, as a failure to receive on it does. A
  phone whose connection the system closed while it was locked found out only on its next call, and the failure
  stopped `dsip-phone`: every call after it said "the phone has closed" until the app restarted.
- `dsip-phone`: a call's media failing (its leg, its offer or answer, its candidates) ends that call, with the error
  on it, rather than the phone.

- `dsip-messenger`: a fetched blob is kept under its content id and its `name`, made safe for any file system, or an
  extension for its media type (`blob::file_name`). Every blob was written as `<id>.ogg`, an image or a file too.
- `dsip-messaging-device`: a request (`Messenger::requests`) keeps the introduction's `identity` claims. The name an
  introduction offers was dropped, so the app showed its sender by DID alone.
- `dsip-transport`: `tls::client_config` falls back to webpki-roots (Mozilla's roots) where the platform's store
  cannot be read, and always returns a config. On Android every `wss` connection (relay, mailbox, a peer's relay)
  failed with "no native root CA certificates found".

## [2026-11-10] — workspace release

Devices without the identity key (app plan A6, decision 5 (a)). DSIP spec: `poc-v1.0.5`, unchanged (2,513 vectors, 0
failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.0 |
| `dsip-core` | 0.2.0 |
| `dsip-dht` | 0.2.0 |
| `dsip-endpoint` | 0.4.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.0 |
| `dsip-media` | 0.1.1 |
| `dsip-messaging` | 0.4.0 |
| `dsip-messaging-device` | 0.4.0 |
| `dsip-messenger` | 0.5.0 (was 0.4.0) |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.5.0 |
| `dsip-push` | 0.1.1 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.1 |
| `dsip-schema` | 0.2.0 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.3.0 |
| `dsip-transport` | 0.9.0 (was 0.8.0) |
| `dsip-wake` | 0.2.0 |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes** (#47):
- `dsip_transport::identity::Identity.controller` is `Option<KeyPair>`: use `identity_key()`, which returns
  `Error::NoIdentityKey` on a device that joined without it.
- `did_web_document` and `derived_key_agreement_secret` return `Result`; `key_agreement_secret` returns an `Option`.
- `dsip_messenger::engine_identity_with` takes the identity key as `Option<&KeyPair>`.

The services are unchanged in behaviour and rebuilt.

### Added
- `Identity::delegate_device(device, now)`: the identity's delegation of another device (§7.4), with this device's own
  capabilities.
- `Identity::join(dir, identity, name, device, delegation, key_agreement)`: a device that joins without the identity
  key. It holds its own key, the identity's delegation of it and the identity's key agreement key (§7.3), so it opens
  what is sealed to the identity and signs nothing as it.
- `Identity::load` reads an identity folder without `controller.key`.

## [2026-11-09] — workspace release

The `did:web` document for an identity on its own domain (app plan A6d). DSIP spec: `poc-v1.0.5`, unchanged (2,513
vectors, 0 failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.0 |
| `dsip-core` | 0.2.0 |
| `dsip-dht` | 0.2.0 |
| `dsip-endpoint` | 0.4.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.0 |
| `dsip-media` | 0.1.1 |
| `dsip-messaging` | 0.4.0 |
| `dsip-messaging-device` | 0.4.0 |
| `dsip-messenger` | 0.4.0 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.5.0 |
| `dsip-push` | 0.1.1 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.1 |
| `dsip-schema` | 0.2.0 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.3.0 |
| `dsip-transport` | 0.8.0 (was 0.7.0) |
| `dsip-wake` | 0.2.0 |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

No breaking changes. The services are unchanged in behaviour and rebuilt.

### Added
- `Identity::did_web_document(relay, mailbox, also_known_as)` (#45): the DID document a `did:web` identity serves. It
  holds the identity key as `#key-1`, its key agreement key under `keyAgreement` (the delegated one when it holds one,
  §7.3), and `DSIPSignaling` and `DSIPMailbox` services. A `did:web` is reached by its document alone (§8.1).

### Changed
- `Identity::rehome_did_web` writes `did.json` with `keyAgreement`, after re-issuing the key agreement delegation for
  the new subject.

## [2026-11-08] — workspace release

Key agreement delegation (DSIP spec-gap 179), the push gateway's APNs message topic (spec-gap 178), and identity key
files readable by their owner alone. DSIP spec: `poc-v1.0.5` (was `poc-v1.0.4`; DSIP Core 1.0; 2,513 vectors, 0
failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.3.0 (was 0.2.0) |
| `dsip-core` | 0.2.0 (was 0.1.0, now its own version line) |
| `dsip-dht` | 0.2.0 (was 0.1.0, now its own version line) |
| `dsip-endpoint` | 0.4.0 (was 0.3.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.0 |
| `dsip-media` | 0.1.1 |
| `dsip-messaging` | 0.4.0 (was 0.3.1) |
| `dsip-messaging-device` | 0.4.0 (was 0.3.0) |
| `dsip-messenger` | 0.4.0 (was 0.3.0) |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.5.0 (was 0.4.0) |
| `dsip-push` | 0.1.1 (was 0.1.0) |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.1 |
| `dsip-schema` | 0.2.0 (was 0.1.1) |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.3.0 |
| `dsip-transport` | 0.7.0 (was 0.6.0) |
| `dsip-wake` | 0.2.0 |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes:**
- `dsip_core::RejectCode` has a new variant, `KeyAgreementInvalid` (#42).
- `dsip_dht::record::Hint` has a new public field, `key_agreement` (#43).
- `dsip_transport::identity::Identity` has a new public field, `key_agreement` (#43).

A `match` without a wildcard, or a struct literal, needs the new item. The services are unchanged in behaviour, except
that `dsip-push` sends a message push on the handle's own topic: `dsip-relay` 0.3.1, `dsip-mailbox` 0.4.0,
`dsip-push` 0.1.1, `dsip-node` 0.1.1 and `dsip-web` 0.1.1 are rebuilt.

### Added
- Key agreement delegation (core §7.3, spec-gap 179): an identity-signed `KeyAgreementDelegation` names an independent
  X25519 key, so an identity's devices open what is sealed to it without holding its signing key.
  - `dsip_schema::key_agreement` (#42): verify, choose the current one, and give a DID's recipient key (its document's,
    else the delegation's, else the did:key derived key).
  - `dsip-dht` refuses a hint whose `key_agreement` member does not verify; the vector runner runs `key-agreement/`.
  - `Identity` (#43):
    - holds one (`key-agreement.json`, 0600);
    - `issue_key_agreement`, and `derived_key_agreement_secret(n)`, derived from the identity key so every device
      holding it derives the same key;
    - `key_agreement_secret(s)` for opening.
  - `Core::hold_key_agreement`, and sealing to the held key: sealed bodies, a grant's presence keys, and the
    messenger's introductions.
  - The phone and the messenger take the credential from the hints they look up.
  - `hints::reachability_with` carries it.
  - `received_with`, `open_sealed_introduction_with`, `engine_identity_with`.

### Fixed
- `dsip-push`: an APNs message push goes on the handle's own topic (the alert token's), not the VoIP topic with `.voip`
  stripped, which APNs refused (spec-gap 178; #39).
- `Identity::init` writes `controller.key` and `device.key` readable by their owner alone (0600; #41).

## [2026-11-07] — workspace release

The device side of waking (app plan stage A5d). DSIP spec: `poc-v1.0.4`, unchanged (DSIP Core 1.0; 2,476 vectors, 0
failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.2.0 |
| `dsip-core` | 0.1.0 |
| `dsip-dht` | 0.1.0 |
| `dsip-endpoint` | 0.3.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.0 |
| `dsip-media` | 0.1.1 |
| `dsip-messaging` | 0.3.1 |
| `dsip-messaging-device` | 0.3.0 |
| `dsip-messenger` | 0.3.0 (was 0.2.0) |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.4.0 (was 0.3.0) |
| `dsip-push` | 0.1.0 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.1 |
| `dsip-schema` | 0.1.1 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.3.0 (was 0.2.0) |
| `dsip-transport` | 0.6.0 (was 0.5.0) |
| `dsip-wake` | 0.2.0 (was 0.1.1) |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes** (#37): `dsip_transport::agent::AgentEvent` has a new variant, `Reply`, and
`dsip_transport::wake::WakeError` a new variant, `Refused`; a `match` on either without a wildcard needs an arm. The
services are unchanged in behaviour: `dsip-relay` 0.3.1, `dsip-mailbox` 0.4.0, `dsip-push` 0.1.0, `dsip-node` 0.1.1 and
`dsip-web` 0.1.1 are rebuilt.

### Added

- The device side of the Wake Profile (W§3, W§4.2), for the app (#37):
  - `dsip_transport::wake::enrol` (`wake-enrol` at a gateway; the handle) and `read_reply` (a waker's answer, verified
    against its documents).
  - `dsip_wake::registration` (a device's signed `WakeRegistration`) and `seal_keys` (the X25519 key a call's hint is
    sealed to).
  - `Agent::request` and `Agent::read_reply`: a request on the binding whose answer comes back to the host as
    `AgentEvent::Reply` (the endpoint's pipeline knows only the core's types and drops `wake-accepted`).
  - `Phone::relay_did`, `relay_wake`, `wake_register`, `wake_remove`; `Messenger::mailbox_wake`, `wake_register`,
    `wake_remove` (the mailbox's owner operation, spec-gap 176).
  - `dsip_testkit::PushGateway` (dsip-push over local HTTPS with the recording provider) and `Network::waking`.

## [2026-11-06] — workspace release

dsip-rs builds on Windows (found building dsip-app there, app plan stage A3). DSIP spec: `poc-v1.0.4`, unchanged
(DSIP Core 1.0; 2,476 vectors, 0 failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 |
| `dsip-cli` | 0.2.0 |
| `dsip-core` | 0.1.0 |
| `dsip-dht` | 0.1.0 |
| `dsip-endpoint` | 0.3.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.0 |
| `dsip-media` | 0.1.1 (was 0.1.0) |
| `dsip-messaging` | 0.3.1 (was 0.3.0) |
| `dsip-messaging-device` | 0.3.0 |
| `dsip-messenger` | 0.2.0 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.3.0 |
| `dsip-push` | 0.1.0 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.1 |
| `dsip-schema` | 0.1.1 (was 0.1.0) |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.2.0 |
| `dsip-transport` | 0.5.0 |
| `dsip-wake` | 0.1.1 (was 0.1.0) |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

No breaking changes. The services are unchanged: `dsip-relay` 0.3.1, `dsip-mailbox` 0.4.0, `dsip-push` 0.1.0,
`dsip-node` 0.1.1 and `dsip-web` 0.1.1 are rebuilt from the same code.

### Fixed

- Building on Windows (found building dsip-app there):
  - The schema freshness checks (`dsip-schema`, `dsip-messaging`, `dsip-wake`) compare without line endings. The
    generator writes CRLF on Windows, so every schema read as drift.
  - `dsip-media` takes forge-media at its release `v2026.11.01` (was 663f53f). `forge-rtp`'s SRTP crypto crates
    there are dependencies on every platform; they sat under its unix-only table, so it did not build on Windows.

## [2026-11-05] — workspace release

Sealed presence on the native phone (app plan stage A2). DSIP spec: `poc-v1.0.4` (was `poc-v1.0.3`): DSIP Core 1.0,
with §9.3 stating that a subscription is the subscribing device's (spec-gap 177); 2,476 vectors, 0 failures.

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.1 (was 0.1.0) |
| `dsip-cli` | 0.2.0 |
| `dsip-core` | 0.1.0 |
| `dsip-dht` | 0.1.0 |
| `dsip-endpoint` | 0.3.0 (was 0.2.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.0 |
| `dsip-media` | 0.1.0 |
| `dsip-messaging` | 0.3.0 |
| `dsip-messaging-device` | 0.3.0 (was 0.2.0) |
| `dsip-messenger` | 0.2.0 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.3.0 (was 0.2.0) |
| `dsip-push` | 0.1.0 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.1 (was 0.3.0) |
| `dsip-schema` | 0.1.0 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.2.0 |
| `dsip-transport` | 0.5.0 (was 0.4.0) |
| `dsip-wake` | 0.1.0 |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes** (API):
- `dsip_transport::agent::AgentEvent` gains a variant, `GrantIssued` (#30): an exhaustive `match` on it must add an
  arm (or `_`).

The relay's authority now keeps one subscription per subscribing device (spec-gap 177): `dsip-relay` 0.3.1, whose
own code is unchanged, takes the fix through `dsip-broadcast` 0.1.1. `dsip-mailbox` 0.4.0, `dsip-push` 0.1.0,
`dsip-node` 0.1.1 and `dsip-web` 0.1.1 are rebuilt from the same code.

### Added

- `dsip-phone`: presence (Presence Profile draft, in clear: `presence/0.1`). `Phone::set_presence` publishes this
  device's state to its relay and keeps it fresh (P§3, P§8); `Phone::watch` follows another identity's, subscribing
  at the relay that answers for it (a `did:key`'s hint names it, §8.1, over the connection a call there would use),
  presenting the grants held from it (P§6), renewing before the hour's subscription lapses and asking again a minute
  after a refusal; `Phone::presence` shows each watched identity as P§4 combines its devices (`Presence`: state,
  token, and whether a record or the relay's claim says so).
- Grants that travel through a mailbox (M§14.1) on the calling side too: `Core::grant_request` /
  `Agent::grant_request` / `Phone::grant_request` answer an introduction that came another way with a grant issued
  as one through the relay is (so it can be withdrawn or followed), returned compact for the host to deposit;
  `Core::hold_grant` / `Agent::hold_grant` / `Phone::hold_grant` hold a grant received that way, checked as a
  credential, so it is presented where a grant admits (a presence `subscribe`): it opens the presence keys the grant
  carries and takes a grant that follows one held (§19.4, spec-gap 150), as one through the relay is, returning what
  holding it emitted with whether it is held.
- `dsip-transport`: `Agent::sign`, `Agent::relay_at` (bind at another relay and return its DID),
  `Agent::send_frame` (to our relay or another), and `Agent::keep_peer` (keep a connection to another relay open
  with no call through it).
- `dsip-messaging-device`: `Messenger::grant_held`, the signed grant held from an identity.
- `dsip-phone`: sealed presence (P§12, `presence/0.2`). `PhoneBuilder::seal_presence` seals this device's records,
  so the relay routes them without reading them, and puts the keys in the grants the phone issues (P§12.3); watches
  list `presence/0.2` and open sealed records with the keys held grants carried (`Presence::unreadable` counts the
  ones they do not open, P§12.4). `Phone::revoke_grants_to` withdraws a grantee's grants at the relay (P§7), which
  rotates the keys; every other grant is then followed by one carrying the new keys (P§12.5), handed to the host by
  `Phone::issued_grant` to deliver the way the first went, and the record goes again under the new key. A sealing
  phone watches its own identity and seals at the epoch a sibling rotated to.
- `dsip-transport`: `AgentEvent::GrantIssued` (a grant the agent sent, compact, for a host that also delivers it
  another way) and `Agent::presence_sealed`.

### Fixed

- `dsip-broadcast` (the relay's authority): a subscription is the subscribing device's (§9.3, spec-gap 177). A
  renewal and `expires_in: 0` matched per subscriber identity, so a second device of one identity subscribing to the
  same target replaced the first device's subscription, which stopped being notified.
- `dsip-messaging-device`: a grant read from the mailbox whose `from` is the signing device (as a calling engine
  signs it) is the identity's that the device's delegation binds it to (§7.4), as wherever a grant is checked as a
  credential; it was taken as the device's.

## [2026-11-04] — workspace release

Native calls through another relay (app plan stage A2). DSIP spec: `poc-v1.0.3`, unchanged (DSIP Core 1.0 with the
Wake Profile draft `wake/0.1`; 2,475 vectors, 0 failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.0 |
| `dsip-cli` | 0.2.0 |
| `dsip-core` | 0.1.0 |
| `dsip-dht` | 0.1.0 |
| `dsip-endpoint` | 0.2.0 |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.0 |
| `dsip-media` | 0.1.0 |
| `dsip-messaging` | 0.3.0 |
| `dsip-messaging-device` | 0.2.0 |
| `dsip-messenger` | 0.2.0 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.2.0 (was 0.1.0) |
| `dsip-push` | 0.1.0 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.0 |
| `dsip-schema` | 0.1.0 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.2.0 (was 0.1.0) |
| `dsip-transport` | 0.4.0 (was 0.3.0) |
| `dsip-wake` | 0.1.0 |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes** (API; no behaviour change for an agent that places no call through another relay):
- `dsip_transport::agent::AgentConfig` gains a public field, `peer_dialer` (#27): a struct literal must add
  `peer_dialer: None`.

The services are unchanged: `dsip-relay` 0.3.0, `dsip-mailbox` 0.4.0, `dsip-push` 0.1.0, `dsip-node` 0.1.1 and
`dsip-web` 0.1.1 are rebuilt from the same code.

### Added

- Calls through another relay (§8.1), as the browser client places them. `Agent::place_via(to, invite, relay)` binds
  this device at the callee's relay, on one connection shared by every call through it, and sends the session's
  envelopes over it; frames from every connection reach the one endpoint core. The connection closes once no call
  uses it, and is not redialled if it drops. A relay that does not bind within 8 s leaves the call to our own.
  `AgentConfig::peer_dialer` reaches other relays without `wss` (`dsip-testkit`: `Network::url`, `Network::peers`).
  `Agent::route_of` and `Agent::peer_relays` say where calls go.
- `dsip-phone`: `PhoneBuilder::hints` looks up a `did:key` callee's hint before the invite (§8.1 rule 6: never for an
  identity with a document); when it names another relay, the call goes through it (`Call::via`).
- `dsip-testkit`: `hints_node()`, a hints node's HTTP API in the test process; every network after the first has its
  own relay URL.

## [2026-11-03] — workspace release

Waking a sleeping device (app plan stage A1), and native discovery through hints. DSIP spec: `poc-v1.0.3` (DSIP Core
1.0 with the Wake Profile draft `wake/0.1`, spec-gaps 169–176; 2,475 vectors, 0 failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.0 |
| `dsip-cli` | 0.2.0 (was 0.1.0) |
| `dsip-core` | 0.1.0 |
| `dsip-dht` | 0.1.0 |
| `dsip-endpoint` | 0.2.0 (was 0.1.0) |
| `dsip-events` | 0.2.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.4.0 (was 0.3.0) |
| `dsip-media` | 0.1.0 |
| `dsip-messaging` | 0.3.0 |
| `dsip-messaging-device` | 0.2.0 |
| `dsip-messenger` | 0.2.0 (was 0.1.0) |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.1.0 |
| `dsip-push` | 0.1.0 (new) |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.3.0 (was 0.2.0) |
| `dsip-schema` | 0.1.0 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.1.0 |
| `dsip-transport` | 0.3.0 (was 0.2.0) |
| `dsip-wake` | 0.1.0 (new) |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes** (API; no behaviour changes for a deployment that does not turn waking on):
- `dsip_relay::RelayConfig` and `dsip_mailbox::MailboxConfig` gain a public field, `wake` (#23, #24): a struct literal
  that names every field must add `wake: None`. `RelayConfig::default()` and `MailboxConfig::new` set it.

The packages: `dsip-relay_0.3.0-1_<arch>.deb`, `dsip-mailbox_0.4.0-1_<arch>.deb`, and the new
`dsip-push_0.1.0-1_<arch>.deb` and image `ghcr.io/thevoiceguy/dsip-push`. The push gateway's unit is installed
disabled: it needs its DID, apps and credentials first (`/etc/dsip-push/push.toml`). `dsip-node` (0.1.1) and
`dsip-web` (0.1.1) are unchanged. Waking is off unless `--wake` is given to the relay or the mailbox.

### Added

- `dsip-wake` 0.1.0: the rules of the Wake Profile (draft `wake/0.1`, spec-gaps 169–175), waking a sleeping device
  through a push gateway (app plan stage A1). A waker's checks on a `wake-register` and its state (`Waker`: which
  held invites and stored items wake which devices, and when a registration ends), the push gateway's checks on a
  `wake-enrol` and a `wake` and the push it forwards, and the hint sealed to the device. Sans-I/O: the relay, the
  mailbox and `dsip-push` below run it. `dsip vectors run` (`dsip-cli`) runs the `wake/` vectors (2,475 in all).
- `dsip-push` 0.1.0: the push gateway an app's publisher runs (Wake Profile W§2–W§5). A device enrols its APNs or
  FCM token and gets a handle sealed under the gateway's key, so the gateway keeps no table; a waker's `wake` is
  checked and handed to APNs (HTTP/2, an ES256 provider token) or FCM (HTTP v1, a service account); a token the
  provider reports unknown ends its handle; wakes are rate-limited per handle and per waker. It serves its own
  `did:web` document naming its `DSIPWake` endpoint. `--record-to FILE` delivers nothing and records each push.
- `dsip-relay`: `--wake` (and `--wake-gateway`) makes the relay a waker. It answers `wake-register`, advertises
  `wake` in its `hello`, keeps registrations across a restart, and when it holds an invite for a registered device
  that is not bound, it sends the device's gateway a `call` wake, with the caller sealed to the device, then
  `call-ended` if the invite is cancelled or expires before the device binds.
- `dsip-mailbox`: `--wake` (and `--wake-gateway`) makes the mailbox a waker too. It answers `wake-register` (an owner
  operation, so an identity it does not serve enrols by it or is refused `mailbox.not-served`; spec-gap 176),
  advertises `wake` with the kind `message`, and when it stores an item for an identity it wakes that identity's
  registered devices that are not bound, at most once a minute each (never for an `ephemeral` deposit). Revoking a
  device's delegation, or releasing the identity, ends its registration.
- `dsip-push` is packaged like the other services: static binaries for amd64 and arm64, a `.deb` whose hardened unit
  is installed disabled (it needs its DID, apps and credentials first; `install-credential` puts the APNs key or the
  FCM service account where the sandboxed service alone can read it), and the image `ghcr.io/thevoiceguy/dsip-push`, tested by
  `crates/dsip-push/packaging/test.sh` in CI and released with the others. It reads a `--config` file as the others do.
- `dsip-transport`: `hints`, the hints tier for native clients over the hints nodes' HTTP API (DHT Hints Profile
  §10). `HintsClient::lookup` returns the winning record of every node's (§8.3) and `publish` posts one;
  `reachability` signs this device's hint (its relay, and for a `did:key` identity its mailbox, M§4.2), as the
  browser client does.
- `dsip-messenger`: `Messenger::discover_mailbox` finds another identity's mailbox in §8.1's order: the document files,
  then its `did:web` document fetched (`with_did_web`), then for an identity with no document its hint
  (`with_hints`), reused for 60 s. KeyPackage fetches and first contact use it, so a native client can message
  `did:key` identities as the browser client does (`crates/dsip-mailbox/tests/discovery.rs`: two `did:key`
  identities on two mailboxes, found through hints alone).
- `dsip-transport`: `wake::WakeClient`, the HTTPS exchange with a gateway (its endpoint from its DID document, its
  signed answer verified), and `waker::Wakes`, a waker's registrations and the wakes it sends, shared by the relay
  and the mailbox.
- `dsip-endpoint`: `verify::verify_profile_frame`, the envelope pipeline for a companion profile's message types.

## [2026-11-02] — workspace release

The Device Events Profile becomes normative 1.0. DSIP spec: `poc-v1.0.2` (DSIP Core 1.0 with Device Events Profile
1.0, spec-gaps 165–168; 2,359 vectors, 0 failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.0 |
| `dsip-cli` | 0.1.0 |
| `dsip-core` | 0.1.0 |
| `dsip-dht` | 0.1.0 |
| `dsip-endpoint` | 0.1.0 |
| `dsip-events` | 0.2.0 (was 0.1.0) |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.3.0 (was 0.2.1) |
| `dsip-media` | 0.1.0 |
| `dsip-messaging` | 0.3.0 (was 0.2.0) |
| `dsip-messaging-device` | 0.2.0 (was 0.1.0) |
| `dsip-messenger` | 0.1.0 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.1.0 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.2.0 |
| `dsip-schema` | 0.1.0 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.1.0 |
| `dsip-transport` | 0.2.0 |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes** (behaviour; no API is removed or changed):
- A member refuses a `device-event` from a device whose delegation lacks `dsip.events` (spec-gap 165). A gateway on
  this release asks for it (`dsip-msg --gateway`, implied by its listeners and `--heartbeat`), but an MLS leaf keeps
  the delegation it joined with. **A gateway already in an alarm group must be removed and added again** (its new key
  packages carry `dsip.events`); until then, members on this release refuse its events.
- A `device-event` or `alarm-ack` whose body breaks E§5's shape is refused (`content-body`, spec-gap 166).
- The gateway's SNMPv3 answers change (spec-gap 168, below).

The packages: `dsip-mailbox_0.3.0-1_<arch>.deb`, `dsip-web-0.1.1.tar.gz`; `dsip-relay` (0.2.0) and `dsip-node`
(0.1.1) are unchanged.

### Added

- **Device Events Profile 1.0** (DSIP spec-gaps 165–168), its last rules before it became final:
  - A member refuses a `device-event` whose sender leaf's delegation lacks `dsip.events` (`delegation-capability`):
    only a gateway raises alarms. `dsip_messaging::checks::check_object` reads the context's `leaf_capabilities`,
    which `dsip-messaging-device` fills from the sender's MLS leaf. `dsip-msg --gateway` puts `dsip.events` in the
    device's delegation, and any gateway listener or `--heartbeat` implies it.
  - `device-event` and `alarm-ack` bodies have a minimal shape (`content-body`); the alarm list ignores an `alarm-ack`
    whose state is neither `ack` nor `closed`.
  - Hold-down: a report from an SNMP inform is never held, and drops a clear held for its alarm
    (`dsip_events::HoldDown::report` takes `inform: true`); the gateway does this for every inform's event.
  - `dsip_events::usm::snmp_answer` and the vector check `snmp-answer`: the gateway's SNMPv3 Reports and Responses
    byte for byte.

### Changed

- **The gateway's SNMPv3 answers** (DSIP spec-gap 168): a Report's request-id is 0 (it was the request's when the
  PDU could be read); a USM Response copies the inform's contextEngineID and contextName (it used the gateway's engine
  ID and ""); a Response's `msgFlags` are the inform's auth and priv bits only (a TSM one kept other bits). pysnmp
  accepts all three, at authNoPriv and authPriv with MD5, SHA and SHA-256.

### Fixed

- The browser client's messages view rebuilt its conversation list, the group's member list and the add-member select
  on every render, and it re-renders on each receipt and archive deposit. A Remove button replaced between press and
  release got no click (Firefox fires none), and a member chosen to add could be reset. They are rebuilt only when what
  they show changes now, as the contacts and requests views already were. This was `web/test/messaging-group.mjs`'s
  intermittent 40-second timeout; the test now checks that a render which changes nothing keeps the buttons.

## [2026-11-01] — workspace release

A maintenance release: the mailbox's `--version`, and the packaging tests' intermittent failures fixed. DSIP spec:
`poc-v1.0.1` (unchanged; 2,325 vectors, 0 failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.0 |
| `dsip-cli` | 0.1.0 |
| `dsip-core` | 0.1.0 |
| `dsip-dht` | 0.1.0 |
| `dsip-endpoint` | 0.1.0 |
| `dsip-events` | 0.1.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.2.1 (was 0.2.0) |
| `dsip-media` | 0.1.0 |
| `dsip-messaging` | 0.2.0 |
| `dsip-messaging-device` | 0.1.0 |
| `dsip-messenger` | 0.1.0 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.1.0 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.2.0 |
| `dsip-schema` | 0.1.0 |
| `dsip-session` | 0.2.0 |
| `dsip-testkit` | 0.1.0 |
| `dsip-transport` | 0.2.0 |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes:** none.

The mailbox package becomes `dsip-mailbox_0.2.1-1_<arch>.deb`; the relay and hints-node packages are unchanged
(`dsip-relay_0.2.0-1`, `dsip-node_0.1.1-1`).

### Added

- `dsip-mailbox --version` and `dsip-msg --version`, as `dsip-relay` and `dsip-node` have; the packaging test checks
  that each installed service prints its package's version (#15).

### Fixed

- The packaging tests and seven demos failed intermittently: a check `… | grep -q` under `set -o pipefail` failed when
  `grep -q` stopped at its match and the writer died of SIGPIPE, though the line was there. They read to the end now
  (`grep >/dev/null`) (#14). Tests only.

## [2026-10-31] — workspace release

The service nodes: the relay, the mailbox and the hints node as products, from config files to signed release
packages (`docs/dsip-service-nodes-plan.md`, S1–S8). DSIP spec: `poc-v1.0.1` (DSIP Core 1.0 with spec-gap 164;
2,325 vectors, 0 failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.0 |
| `dsip-cli` | 0.1.0 |
| `dsip-core` | 0.1.0 |
| `dsip-dht` | 0.1.0 |
| `dsip-endpoint` | 0.1.0 |
| `dsip-events` | 0.1.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.2.0 (was 0.1.0) |
| `dsip-media` | 0.1.0 |
| `dsip-messaging` | 0.2.0 (was 0.1.0) |
| `dsip-messaging-device` | 0.1.0 |
| `dsip-messenger` | 0.1.0 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.1 (was 0.1.0) |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.1.0 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.2.0 (was 0.1.0) |
| `dsip-schema` | 0.1.0 |
| `dsip-session` | 0.2.0 (was 0.1.0) |
| `dsip-testkit` | 0.1.0 |
| `dsip-transport` | 0.2.0 (was 0.1.0) |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes:**
- `dsip_relay::RelayConfig` and `dsip_mailbox::MailboxConfig` gain `did_web` (#4), and `RelayConfig` gains
  `queue_store` (#5). Struct literals need them, or `..Default::default()`.
- `dsip_mailbox::store::Store::retain` takes a predicate, `impl Fn(&str) -> bool`, instead of a slice of cursors (#6).
- `dsip_transport::status::Page` gains `Admin` and is no longer `Copy` (#7).

The service packages change their names with their versions: `dsip-relay_0.2.0-1_<arch>.deb`,
`dsip-mailbox_0.2.0-1_<arch>.deb`, `dsip-node_0.1.1-1_<arch>.deb`.

### Added

- **Config files for the relay and the mailbox** (service-nodes plan S1). `dsip-relay --config <file>` and
  `dsip-mailbox --config <file>` read a TOML file whose keys are their flags in `snake_case`. A flag on the command
  line wins, and a repeatable one replaces the file's list. An unknown key is an error. Each crate has a
  `config.example.toml` explaining every key, which a test checks against the binary. The mechanism is
  `dsip_transport::config_file`, behind dsip-transport's new `cli` feature.
- **`did:web` over HTTPS in the relay and the mailbox** (S2). Both fetch the `did:web` documents a frame needs (its
  signer, its delegations' issuers, and the grants a `subscribe` presents) before verifying it, after their document
  files, which still answer first (§8.1). A document is reused for `--did-web-ttl` (300 s). A DID whose fetch failed
  is not fetched again for 60 s, and fetches are capped per frame and in flight. `--did-web-ca` adds PEM roots and
  `--no-fetch-did-web` turns fetching off. `dsip_transport::resolver` gains `WebDocuments`, `Over`, `web_documents`,
  `DidWebResolver::with_ca` and `DidWebResolver::cached`. `demos/did-web-demo.sh` runs in CI.
- **The relay's queue on disk** (S3). `dsip-relay` keeps its store-and-forward queue and the recipients it knows
  in `<state>/queue.redb`. A restarted relay, even one that was killed, delivers what it held within each
  envelope's deadline, and a known, offline recipient stays known (§13.3). After each step only the queues it touched
  are rewritten, durably. `dsip_relay::store::QueueStore`; `dsip_session::fork::Relay` gains `known_recipients` and
  `restore` (`Known`; `Queued` is now serde). `demos/relay-restart-demo.sh` runs in CI.
- **The mailbox's state in SQLite** (S4). `dsip-mailbox` keeps its state in `<state>/mailbox.sqlite` instead of
  `mailbox-state.json`, which was rewritten whole after every change (spec-gap 59). Each stored item is a row,
  holding the machine's record and the payload. It is written when the item is stored and deleted when the machine
  drops it. The rest is saved as parts (per owner, per hubbed group, per kind), and only the parts that changed are
  written, in one durable transaction. A mailbox upgraded from the JSON file imports it once and renames it
  `mailbox-state.json.imported`. A save's cost no longer grows with the items held: `store_stress` measures about
  42,000 deposits/s at 1,000, 10,000 and 100,000 items held, and about 1.45 KB on disk per 1 KB item.
  `dsip_messaging::mailbox::Mailbox` gains `changes`, `saved`, `all_stored`, `record` and
  `full_state_without_items`.
- **Operating the relay and the mailbox** (S5).
  - **Certificate reload on `SIGHUP`.** Both binaries read their certificate and key again on `SIGHUP`. New TLS
    handshakes get the renewed certificate, and connections already open, and the devices bound on them, are
    untouched. A renewal that does not load (a half-written file, a key that is not the certificate's) is logged
    and the previous certificate stays in service. `dsip_transport::tls::Certificates`.
  - **Admin commands on the status port.** `dsip-relay admin bindings` lists the bound devices, each with the
    address it bound from and for how long. `dsip-mailbox admin enrolments` lists the enrolled identities against
    `--serve-any` (storage, devices bound, last `hello`, when idle expiry releases them) and the configured owners.
    `dsip-mailbox admin release <did>` ends an enrolment: everything held for the identity is deleted and its
    bindings closed, as when it releases itself (M§4.1 "By its operator", spec-gap 164). The
    commands find the service from `--status <addr>`, or from `status_listen` in its `--config` file, and print
    JSON with `--json`. A command that changes state is a `POST` carrying an `x-dsip-admin` header, so a web page
    cannot send one. `dsip_transport::admin`, `dsip_transport::status::request`;
    `dsip_messaging::enrolment::Enrolment` gains `operator_release`, the `enrolment-trace` event
    `operator_release`, and `is_configured`.
  - **journald.** `--log auto|journald|stderr`. When standard error is the journal (`JOURNAL_STREAM` names it),
    `auto` logs to the journal natively, with each line's level as its priority, so `journalctl -p warning` works.
    Elsewhere it logs to standard error, as before.
    `dsip_transport::logging`.
  - `demos/operating-demo.sh` runs in CI.
- **Packages for the relay and the mailbox** (S6). `packaging/build.sh [--image]` builds, for `dsip-relay` and
  `dsip-mailbox`:
  - static musl binaries for x86_64 and aarch64, and their tarballs;
  - a `.deb` for each architecture, and `SHA256SUMS`;
  - with `--image`, a distroless image.

  Each `.deb` installs:
  - the config `/etc/dsip-relay/relay.toml` or `/etc/dsip-mailbox/mailbox.toml`, a conffile kept on upgrade and
    removal;
  - a `DynamicUser` unit with the same sandbox as dsip-node's, whose `ExecReload` sends SIGHUP;
  - `/usr/libexec/<service>/install-certificate`. As certbot's `--deploy-hook`, it copies the renewed pair into the
    service's state directory (the service cannot read `/etc/letsencrypt`) and reloads the service in place.

  `packaging/build.sh dsip-web` packs the browser client as `dsip-web-<version>.tar.gz` for the relay's `--www`.
  `packaging/test.sh` runs in CI. It installs both `.debs` on one systemd host and runs the images locked down. In
  both it checks that the relay's queued invite and certificate, and the mailbox's enrolment and service key,
  survive a crash and a restart. It also checks that a certificate renewal reaches the running relay. dsip-mailbox
  gains the feature `static`: SQLite and OpenSSL compiled in.
- **One host, one name** (S7, `docs/one-host.md`). The relay, the mailbox, the hints node and coturn on one machine
  behind one DNS name. The relay on 443 serves the browser client, `/config.json`, `/turn` and the hints node at
  `/dsip/v1/`; the mailbox on 9443 uses the same certificate. Two ways to set it up:
  - `packaging/one-host/configure` sets up the three installed `.deb`s and coturn. It writes the configs, the client's
    defaults (naming the mailbox by its service DID), port 443's drop-in and one certbot hook for both services. Run
    it again after a change: it restarts only what changed.
  - `packaging/one-host/compose/` (`compose.yaml` and `./init`) runs the images. The relay, the mailbox and the node
    share one network namespace, so they reach each other on loopback as on a host, and the node trusts the relay's
    `X-Forwarded-For`.

  `packaging/one-host/test.sh` runs both ways in CI, checking a renewal and an unchanged second run.
- **Releases carry the services** (S8). A `vYYYY.MM.DD` tag runs `.github/workflows/release.yml`. It builds and
  tests every service's packages as CI does, then publishes:
  - the GitHub release, its notes from the tag's changelog section;
  - every service's tarballs and `.deb`s (amd64, arm64), the `dsip-web` tarball, `dsip-one-host-<release>.tar.gz`
    and one `SHA256SUMS`, each file attested (`gh attestation verify`);
  - the images `ghcr.io/thevoiceguy/dsip-relay`, `-mailbox` and `-node` for linux/amd64 and linux/arm64, tagged
    with the release and `latest`, signed with cosign (keyless) and attested.

  A pull request that changes the release, or a manual run, is a dry run. `packaging/release-assets.sh` gathers the
  files and writes the notes.

### Removed

- **dsip-node's own releases.** The `dsip-node-v*` tags and `dsip-node-release.yml` give way to the workspace release.

### Fixed

- **The services' images took 10 s to stop, and were then killed.** As PID 1 in a container, `dsip-relay`,
  `dsip-mailbox` and `dsip-node` ignored `SIGTERM`, so `docker stop` waited out its timeout and sent `SIGKILL`. A
  queued invite could expire in that window: the packages test caught it in CI. They now exit on `SIGTERM` or
  `SIGINT` (`dsip_transport::shutdown`); each writes its state as it changes, so nothing is lost.
- **The mailbox kept every item's payload forever.** When the machine dropped an item (queue-mode deletion,
  retention, pending-group expiry), its payload stayed in memory and in the saved state. It now goes with the item.

### Changed

- **`spec/` moves to DSIP `poc-v1.0.1`**, DSIP Core 1.0 with spec-gap 164 (M§4.1: a mailbox's operator MAY end an
  enrolment), from a commit between tags. 2,325 vectors, 0 failures. The release workflow requires `spec/` on a tag.
- `dsip_mailbox::store::Store::retain` takes a predicate. `Store` no longer has to be saved whole.
- **Breaking:** `dsip_relay::RelayConfig` and `dsip_mailbox::MailboxConfig` gain a `did_web` field (`None` by
  default: the library fetches nothing unless asked), and `RelayConfig` a `queue_store` field (`None`: in memory, as
  before). Struct literals need them, or `..Default::default()`.
- **Breaking:** `dsip_transport::status::Page` gains `Admin` and is no longer `Copy`; a service's status renderer
  answers it.

## [2026-10-29] — workspace release

The first release. DSIP spec: `poc-v1.0` (DSIP Core 1.0 and its profiles; 2,323 vectors, 0 failures).

| Crate | Version |
|---|---|
| `dsip-broadcast` | 0.1.0 |
| `dsip-cli` | 0.1.0 |
| `dsip-core` | 0.1.0 |
| `dsip-dht` | 0.1.0 |
| `dsip-endpoint` | 0.1.0 |
| `dsip-events` | 0.1.0 |
| `dsip-gateway` | 0.1.0 |
| `dsip-kt` | 0.1.0 |
| `dsip-mailbox` | 0.1.0 |
| `dsip-media` | 0.1.0 |
| `dsip-messaging` | 0.1.0 |
| `dsip-messaging-device` | 0.1.0 |
| `dsip-messenger` | 0.1.0 |
| `dsip-mls` | 0.1.0 |
| `dsip-node` | 0.1.0 |
| `dsip-number` | 0.1.0 |
| `dsip-phone` | 0.1.0 |
| `dsip-recording` | 0.1.0 |
| `dsip-relay` | 0.1.0 |
| `dsip-schema` | 0.1.0 |
| `dsip-session` | 0.1.0 |
| `dsip-testkit` | 0.1.0 |
| `dsip-transport` | 0.1.0 |
| `dsip-wasm` | 0.1.0 |
| `dsip-webrtc-binding` | 0.1.0 |

**Breaking changes:** none; this is the first release.

### Added

- **The move from DSIP.** Every crate of the DSIP reference implementation, its workspace, `demos/`, the browser
  client (`web/`) and the stack's documents (`docs/`) come from DSIP's `impl/`, with their history (`git
  filter-repo`). Every crate is 0.1.0.
- **`spec/`.** DSIP as a git submodule at `poc-v1.0`: DSIP Core 1.0 and its profiles (`spec/v1.0/`), the schemas
  the crates embed, and the conformance suite (`spec/impl/vectors/`: 2,323 vectors, 0 failures).
- **Docs:** `README.md`, `CLAUDE.md`, `RELEASING.md` (siphon-rs's model), and `CHANGELOG.md`.
- **Public before the first release.** The repository went public on 2026-10-29, so that CI runs.
- **CI:** build, clippy, tests, docs, the vector suite and every demo; the wasm build and the browser client's
  tests; the dsip-node packages, and their release on a `dsip-node-v*` tag.
