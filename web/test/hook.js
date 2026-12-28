// The headless suites' hold on the page: `window.dsip`, state to read and a few steps that have no screen. The suites
// drive the screens through the DOM as a person would.
//
// This is not part of the page. It is no module of its own either: test/page.sh appends it to a copy of app.js, whose
// module scope it reads, and the relay that test/run.sh starts serves that copy. app.js never loads it, so a page served
// from `web/` or from the release's dsip-web has no `window.dsip`, and no address or setting that gives it one
// (test/headers.mjs checks the release's).
await booted;

/** For the tests: this device without the identity key, its delegation issued as of `days` ago and carried in its leaves,
 *  as a device that joined that long ago is to a sibling that holds the key (M§12.3). */
async function agedWithoutKey(days) {
  const id = JSON.parse(redelegate(JSON.stringify(identity), now() - days * 86400));
  delete id.controller_seed_hex;
  identity = id;
  await store.set(key('identity'), identity);
  engine?.ep.set_delegation(identity.delegation);
  messenger.set_delegation(identity.delegation);
  return identity.delegation;
}

/** @type {any} */ (window).dsip = {
  identity: () => identity.identity,
  state: () => (call ? engine.state(call.sid) || 'PREPARING' : null),   // null = no call; PREPARING = media being set up, no session yet
  session: () => call?.sid || null,
  recording: () => (call?.sid ? engine.recording(call.sid) : null),
  recordingText: () => $('call-recording-text').textContent || $('in-recording-text').textContent,
  holding: () => !!call?.media?.holding,
  relay: () => relayInfo?.did || null,
  rebuildContacts: () => { shownContacts = null; renderContacts(); },   // tests: the rows rebuilt as when another row changes
  inboundPackets: () => (call?.media ? call.media.inboundPackets() : Promise.resolve(0)),
  remoteKinds: () => ($('remote').srcObject ? $('remote').srcObject.getTracks().map((t) => t.kind).sort() : []),
  exportIdentity: (pass) => exportIdentity(identity, pass),
  importIdentity: async (text, pass) => (await enrol(await importIdentity(text, pass))).identity,
  device: () => identity.device,
  devices: () => devices.map((d) => d.device),
  revoked: () => revoked.map((r) => r.device),
  relayText: () => $('relay-status').textContent,
  addDocument,
  didDocument: () => JSON.stringify(ownDocument()),
  useDidWeb,
  setBinding: saveBinding,
  setNumbers: async ({ gateway, nodes, policy }) => { settings.gateway = gateway === null ? null : gateway || undefined; if (nodes !== undefined) settings.nodes = nodes; settings.tn_policy = policy ? JSON.parse(policy) : undefined; await saveSettings(); renderSettings(); },
  setNetwork: async ({ relay: url, ice: servers, nodes, publish }) => {
    if (url !== undefined) settings.relay = url || undefined;
    if (servers !== undefined) settings.ice = servers || undefined;
    if (nodes !== undefined) settings.nodes = nodes;
    if (publish !== undefined) settings.publish_hint = publish;
    await saveSettings(); ice = null; renderSettings(); connect();
  },
  served: () => served,
  network: () => $('network-effective').textContent,
  iceServers,
  discover,
  callRelay: () => (call && callRelays.get(call.sid)?.url) || null,
  callRelays: () => [...callRelays.values()].map((r) => r.url),
  route: () => $('call-route').textContent,
  mediaPath: () => (call?.media ? call.media.path() : Promise.resolve(null)),
  bindingStatus,
  callNumber,
  sealed: () => (call?.sid ? engine.bodiesSealed(call.sid) ?? null : null),   // §10.4
  numberLine: () => $('call-number-line').textContent,
  inNumbers: () => $('in-numbers').textContent,
  inWarning: () => $('in-tn-warning').textContent,
  downgrade: () => $('call-downgrade').textContent,
  contacts: () => contacts.map((c) => c.did),
  presence: (did) => presenceShown.get(did) || null,
  watchPresence: (did) => presenceWatch(did),   // subscribe now, not at the next tick (a test after a grant)
  presenceBadge: (did) => [...document.querySelectorAll('#contact-list li')].find((li) => li.querySelector('.did').textContent === did)?.querySelector('.presence').textContent || null,
  setPresence: async (state) => { settings.presence = state || null; $('presence-select').value = state || ''; await saveSettings(); presenceSet(settings.presence); },
  setAudience: (name, state) => audienceSet(name, state || null),
  audiences: () => ({ ...(settings.presence_audiences || {}) }),
  // §7.3 (2.0, spec-gap 236): the key agreement key this device holds, by its delegation; null while it is the identity's own
  keyAgreement: () => { const k = identity.key_agreement; return k ? { key: payloadOf(k.delegation).key, withheld: Object.keys(k.withheld || {}), due: Object.keys(k.due || {}) } : null; },
  changeStoredIdentity: async (change) => { const id = structuredClone(identity); change(id); await store.set(key('identity'), id); },   // what a stop may leave, for the next load
  peerKeyAgreement: (did) => { const c = peerKeys[did]?.key_agreement; return c ? payloadOf(typeof c === 'string' ? c : JSON.stringify(c)).key : null; },
  sealing: () => sealing,                                   // P§12: {sealed, audiences: {label: tag}, reason?}
  setSealPresence: async (on) => { settings.seal_presence = !!on; await saveSettings(); },   // applies at the next load
  contactStatus: (did) => [...document.querySelectorAll('#contact-list li')].find((li) => li.querySelector('.did').textContent === did)?.querySelector('.status').textContent || null,
  requests: () => engine.requests(),
  messageRequests: () => (messenger ? messenger.requests() : {}),   // M§14.1: introductions delivered through the mailbox
  // resolves once the latest contact-file write is in storage and every step of the Messenger asked for so far is
  // done: its state stored, then its frames sent
  saved: () => Promise.all([lastPersist, messengerQueue]).then(() => {}),
  links: () => links.map((l) => l.url),
  note: () => $('call-note').textContent,
  mode: () => $('call-mode').textContent,
  // messaging (stage 6)
  mailbox: () => mailboxInfo?.did || null,
  mailboxText: () => $('mailbox-status').textContent,
  setMailbox: async (m) => { settings.mailbox = m === null ? null : m || undefined; await saveSettings(); renderSettings(); startMessaging(); },
  conversations: () => (messenger ? messenger.conversations(now()) : []),
  thread: (gid) => (messenger ? messenger.thread(gid || activeConv) : []),
  activeConversation: () => activeConv,
  openConversation: (gid) => { activeConv = gid; renderMessages(); },
  messagePeer,
  sendText,
  setRecordKeeper,
  becomeRecordKeeper,
  // delegation renewal (§7.4 "Lifetime"): the status, a renewal now if one is due, and, for the tests, this
  // device's delegation issued again as of `days` ago, as a device that has held it that long has it
  delegation: () => identity.delegation,
  delegationStatus: () => JSON.parse(delegation_status(JSON.stringify(identity), now())),
  renewDelegation,
  leavesToRenew: () => (messenger ? messenger.leaves_to_renew() : []),
  backdateDelegation: async (days) => {
    identity = JSON.parse(redelegate(JSON.stringify(identity), now() - days * 86400));
    await store.set(key('identity'), identity);
    engine?.ep.set_delegation(identity.delegation);
    // not given to the messenger: its leaves keep the delegation they have, so the only Update that follows is
    // the one for the renewal under test (an aged delegation would itself be a renewal to the messenger)
    return identity.delegation;
  },
  agedWithoutKey,
  isRecorder: () => !!messenger?.is_recorder(),
  records: () => (messenger ? messenger.records() : []),
  heldRecords: () => (messenger ? messenger.held_records() : 0),
  acceptRecording,
  leaveConversation,
  createGroup,
  addMember,
  removeMember,
  moveHub,
  rosterLog: (gid) => (messenger ? messenger.roster_log(gid || activeConv) : []),
  rosterLines: () => [...document.querySelectorAll('#thread .msg.roster')].map((d) => d.textContent),
  personalGroup: () => messenger?.personal() || null,
  messengerSaved: () => store.get(key('messenger')),
  readMarks: (gid) => (messenger ? messenger.read_marks(gid || activeConv) : {}),
  setReadDisclosed: async (v) => { settings.read_disclosed = !!v; await saveSettings(); messenger?.set_read_disclosed(!!v, now()); renderSettings(); },
  reconcileDevices,
  archiveKeys: () => (messenger ? messenger.archive_keys() : []),
  addDevice: async (did) => { if (!devices.some((d) => d.device === did)) devices.push({ device: did }); await store.set(key('devices'), devices); renderDevices(); return reconcileDevices(); },
  // voice and blobs (round 2B)
  recordVoice: async (ms) => { await toggleVoice(); await new Promise((r) => setTimeout(r, ms)); const done = new Promise((r) => { const t = setInterval(() => { if (!recorder && lastVoice) { clearInterval(t); r(); } }, 100); }); await toggleVoice(); await done; return lastVoice; },
  lastVoice: () => lastVoice,
  // voicemail and call history (round 2C)
  voicemailOffered: () => pendingVoicemail,
  leaveVoicemail: async (ms) => { await leaveVoicemail(); await new Promise((r) => setTimeout(r, ms)); lastVoice = null; await leaveVoicemail(); await until(() => lastVoice, 30000); return lastVoice; },
  calls: () => messenger.calls(),
  // external join (round 2C)
  available: () => messenger.available(),
  // successor groups (round 2D)
  setHubTimeout: async (s) => { settings.hub_timeout_s = s; await saveSettings(); messenger?.set_hub_timeout(s); },
  setGapTimeout: async (s) => { settings.gap_timeout_s = s; await saveSettings(); messenger?.set_gap_timeout(s); },
  rekey,
  outages: () => messenger.outages(),
  joinAvailable,
  timeline: (gid) => messenger.timeline(gid || activeConv),
  // of the message shown with that content id, in whichever conversation
  media: (id) => { const m = Object.entries(media).find(([k]) => JSON.parse(k)[2] === id)?.[1]; return m ? { state: m.state, from: m.from, size: m.size, why: m.why } : null; },
  mediaKeys: () => Object.keys(media).map((k) => JSON.parse(k)),
  log: (line) => log(line),
  notices: () => [...document.querySelectorAll('#notices .notice')].map((n) => ({ text: n.querySelector('span').textContent, stays: n.classList.contains('stays') })),
  notify: (text, stays) => notify(text, stays),
  playAudio: async (id) => { const a = /** @type {HTMLAudioElement | null} */ (document.querySelector(`audio[data-id="${id}"]`)); if (!a) return false; await a.play().catch(() => {}); return true; },
  blobEndpoint,
  resolveDid,
  /** The document of a member the Messenger is made to say it waits for (M§6.2, spec-gap 269), once handed in; `null` when it was not within `ms`. */
  memberDocument: async (did, ms) => {
    const real = messenger;
    let doc = null;
    messenger = Object.create(real, {
      documents_wanted: { value: () => (doc ? [] : [did]) }, blob_retry_delay_s: { value: () => 0.3 },
      add_document: { value: (d) => { doc = d; } },
    });
    await driveMailbox([]);
    for (let i = 0; i < ms / 100 && !doc; i++) await new Promise((r) => setTimeout(r, 100));
    messenger = real;
    return doc;
  },
  // an audio content whose blob lies at `base` (not uploaded there: the test serves it), declaring `size` if given
  sendAudioAt: async (gid, base, size = null) => {
    const s = messenger.seal_blob(b64u.encode(new Uint8Array(3000).buffer));
    await driveMailbox([{ send: messenger.send_audio(gid, { uri: `${base}/${s.sha256}`, sha256: s.sha256, size: size ?? s.size, key: s.key, content_type: 'audio/webm' }, 1000, 'voice-message', undefined, now()) }]);
    return { sha256: s.sha256, size: s.size, sealed: s.sealed };
  },
  // a release of this identity at its mailbox (spec-gap 237)
  releaseMailbox: () => mailboxRelease(true),
  releaseAt: () => messenger?.release_at() ?? null,
};
