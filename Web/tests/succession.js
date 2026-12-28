import {encode, decode} from './cbor.js';
import {signers, sign} from './signers.js';

// Blah's succession and legacy-cutoff operations: a legacy (Ed25519) DC renews, succeeds
// and is followed; a legacy hosted identity succeeds; a home at the DC's predecessor proves
// for its successor only until the cutoff.
const bytes = value => new Uint8Array(value);
const hex = value => Array.from(value, byte => byte.toString(16).padStart(2, '0')).join('');
const fromHex = text => bytes(text.match(/../g).map(pair => parseInt(pair, 16)));
const sha256 = async value => bytes(await crypto.subtle.digest('SHA-256', bytes(value)));
const base64url = text => bytes(Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)));

/** The seed's legacy Ed25519 identity, derived independently, restored through `seeds.identity`. */
async function legacyIdentity(diem, seed) {
  const key = await crypto.subtle.importKey('raw', bytes(seed), 'HKDF', false, ['deriveBits']);
  const secret = bytes(await crypto.subtle.deriveBits({name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(),
    info: bytes(encode({0: 'Diem/identity-seed', 1: 1, 2: 1, 3: 1}))}, key, 256));
  const pkcs8 = bytes([0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20, ...secret]);
  const jwk = await crypto.subtle.exportKey('jwk', await crypto.subtle.importKey('pkcs8', pkcs8, 'Ed25519', true, ['sign']));
  return diem.seeds.identity(seed, bytes(encode({0: 'Diem/key', 1: 3, 2: 1, 3: 1, 4: base64url(jwk.x)})));
}

async function p384() {
  const pair = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-384'}, false, ['sign']);
  return {privateKey: pair.privateKey, publicKey: bytes(await crypto.subtle.exportKey('raw', pair.publicKey))};
}

/** A Diem v5 profile signed independently: one device, Blah's map as given. */
async function signProfile({identity, device, domains, blah, notBefore, lifetime = 86_400}) {
  const identityID = await sha256(identity.publicKey);
  const deviceKey = bytes(encode({0: 'Diem/key', 1: 3, 2: 2, 3: 7, 4: device.publicKey}));
  const certificate = encode({0: 'Diem/device', 1: 3, 2: identityID, 3: 1, 4: deviceKey, 5: notBefore, 6: notBefore + 30 * 86_400});
  const content = encode({0: 'Diem/profile-content', 1: 5, 2: identityID, 3: 1, 4: await sha256(deviceKey), 5: 1,
    6: new Uint8Array(), 7: notBefore, 8: notBefore + lifetime, 9: domains, 'com.blahim': blah});
  return bytes(encode({0: 'Diem/profile', 1: 5, 2: identity.publicKey,
    3: [bytes(encode({0: bytes(certificate), 1: await sign(identity.signer, certificate)}))],
    4: bytes(encode({0: bytes(content), 1: await sign(device.privateKey, content)}))}));
}

export async function exerciseSuccession({diem, check, rejects}) {
  const rejectsWith = async(action, message) => {
    try { await action(); } catch(error) { check(String(error).includes(message), `Expected ${message}, got ${error}`); return; }
    throw new Error(`Expected ${message} rejection`);
  };
  const cutoff = diem.legacyCutoff, now = cutoff - 86_400;
  check(cutoff === 1798761600, 'The runtime exposes the legacy cutoff');
  const verifier = {verify: (await import('./signers.js')).verify};
  // A legacy DC published before post-quantum identities.
  const seed = diem.seeds.generate().entropy, legacy = await legacyIdentity(diem, seed);
  const blah = {0: 5, 2: [{0: 'dc.example.org', 1: 443, 2: true, 3: 1, 4: '/apiws'}],
    3: [{0: 'dc.example.org', 1: 8443, 2: true, 3: 0, 4: null}], 4: 'transport-public-key', 5: 1};
  const data = encode({9: ['dc.example.org'], 'com.blahim': blah});
  const old = await signProfile({identity: legacy, device: await p384(), domains: ['dc.example.org'], blah, notBefore: now, lifetime: 10 * 86_400});
  const oldInfo = await diem.verifyDCProfile('dc.example.org', old, now, verifier);
  check(oldInfo.pin === legacy.id && oldInfo.predecessor === null, 'A legacy DC is adopted before the cutoff');
  await rejectsWith(() => diem.verifyDCProfile('dc.example.org', old, cutoff, verifier), 'legacyAlgorithm');
  check((await diem.verifyProfile(old, cutoff, verifier)).id === legacy.id, 'A stored legacy DC profile still verifies');
  // It renews with the identity its seed restores, then succeeds to the seed's ML-DSA-87 identity.
  const setup = {data, seed, now, device: await p384()};
  const renewed = await diem.dcSetup({...setup, profile: old, now: now + 10});
  check(renewed.id === legacy.id, 'A legacy DC renews with its restored identity');
  const successor = await diem.dcSetup({...setup, profile: renewed.profile, now: now + 20, succeed: true});
  const mlDSA = await diem.seeds.identity(seed);
  check(successor.id === mlDSA.id && successor.id !== legacy.id, 'The successor DC is the seed\'s ML-DSA-87 identity');
  const record = decode(decode(decode(successor.profile)[4])[0])['com.blahim'][6];
  const verified = await diem.verifyIdentitySuccession(record, verifier);
  check(verified.predecessor === legacy.id && verified.successor === successor.id, 'The successor carries its record at key 6');
  const followed = await diem.verifyDCProfile('dc.example.org', successor.profile, now + 20, verifier, legacy.id);
  check(followed.pin === successor.id && followed.predecessor === legacy.id && followed.id === successor.id, 'A pinned client follows the succession');
  const afterCutoff = await diem.verifyDCProfile('dc.example.org', successor.profile, cutoff, verifier, legacy.id);
  check(afterCutoff.pin === successor.id, 'A recorded succession is followed after the cutoff');
  await rejectsWith(() => diem.verifyDCProfile('dc.example.org', successor.profile, now + 20, verifier, hex(new Uint8Array(32).fill(3))), 'wrongHome');
  await rejects(() => diem.verifyDCProfile('dc.example.org', successor.profile, now + 20, verifier, 'not-hex'));
  const successorRenewed = await diem.dcSetup({...setup, profile: successor.profile, now: now + 30});
  check(successorRenewed.id === successor.id && equalBytes(decode(decode(decode(successorRenewed.profile)[4])[0])['com.blahim'][6], record),
    'A successor DC keeps its record on renewal');
  // Media endpoints (key 7) follow the DC through its succession, unless the operator replaces them.
  const mediaOf = async result => (await diem.verifyDCProfile('dc.example.org', result.profile, now + 40, verifier))
    .mediaEndpoints.map(endpoint => endpoint.host).join();
  const mediaEndpoints = [{host: 'media.example.org', port: 443, tls: true, transport: 'webSocket', path: '/apiws'}];
  const withMedia = await diem.dcSetup({...setup, profile: old, now: now + 10, mediaEndpoints});
  const succeedMedia = extra => diem.dcSetup({...setup, profile: withMedia.profile, now: now + 20, succeed: true, ...extra});
  const mediaSuccessor = await succeedMedia();
  check(mediaSuccessor.id === successor.id && await mediaOf(mediaSuccessor) === 'media.example.org', 'A successor DC keeps media endpoints');
  check(await mediaOf(await diem.dcSetup({...setup, profile: mediaSuccessor.profile, now: now + 30})) === 'media.example.org',
    'A successor DC\'s renewal keeps media endpoints');
  check(await mediaOf(await succeedMedia({mediaEndpoints: []})) === '', 'A succession can remove media endpoints');
  await rejects(() => diem.dcSetup({...setup, profile: successor.profile, now: now + 30, succeed: true}));
  await rejects(() => diem.dcSetup({...setup, succeed: true}));

  // A user homed at the DC's old ID proves for its successor with the DC profile, until the cutoff.
  const user = await (await import('./signers.js')).backend(diem);
  const request = {kind: 'user', domain: 'alice.example.org', dc: fromHex(legacy.id), dcDomain: 'dc.example.org', generation: '1', now};
  let profile = (await diem.identityOperation({...request, operation: 'create', profile: []}, user)).profile;
  profile = (await diem.identityOperation({...request, operation: 'account', profile, account: '1000000'}, user)).profile;
  const challengeAt = time => encode({0: 4, 1: 1, 2: request.domain, 3: new Uint8Array(32).fill(7), 4: time + 60,
    5: fromHex(successor.id), 6: 18446744073709551614n, 7: 18446744073709551613n});
  const prove = (time, extra = {}) => diem.identityOperation({...request, operation: 'prove', profile, now: time,
    dc: fromHex(successor.id), challengeKind: 'invocation', challenge: challengeAt(time), approvedChallenge: challengeAt(time),
    expiresAt: time + 60, keyID: '18446744073709551614', sessionID: '18446744073709551613', query: [1, 2, 3],
    dcProfile: successor.profile, ...extra}, user);
  check((await prove(now + 40)).proof.length > 0, 'A predecessor home proves for the successor DC');
  await rejectsWith(() => prove(now + 40, {dcProfile: undefined}), 'wrongHome');
  await rejectsWith(() => prove(now + 40, {dcProfile: old}), 'wrongHome');
  await rejectsWith(() => prove(cutoff), 'wrongHome');

  // A relayed invocation binds that user as its actor through the DC's succession too.
  const channelSigner = await (await import('./signers.js')).backend(diem);
  const channelRequest = {kind: 'channel', domain: 'news.example.org', dc: new Uint8Array(32).fill(9),
    dcDomain: 'dc.example.org', generation: '1', now};
  const channel = (await diem.identityOperation({...channelRequest, operation: 'create', profile: []}, channelSigner)).profile;
  const relayedAt = time => encode({0: 4, 1: 1, 2: channelRequest.domain, 3: new Uint8Array(32).fill(7), 4: time + 60,
    5: fromHex(successor.id), 6: 18446744073709551614n, 7: 18446744073709551613n});
  const relay = (time, extra = {}) => diem.identityOperation({...channelRequest, operation: 'prove', profile: channel,
    now: time, dc: fromHex(successor.id), challengeKind: 'invocation', challenge: relayedAt(time),
    approvedChallenge: relayedAt(time), expiresAt: time + 60, keyID: '18446744073709551614',
    sessionID: '18446744073709551613', query: [1, 2, 3], actorProfile: profile, dcProfile: successor.profile, ...extra},
  channelSigner);
  const bound = decode(decode((await relay(now + 40)).proof)[0])['com.blahim'];
  check(bound[1] === 2 && equalBytes(bound[5][0], fromHex(user.identity.id)) && Number(bound[5][1]) === 1,
    'A relayed actor homed at the DC\'s predecessor binds through its succession');
  await rejectsWith(() => relay(now + 40, {dcProfile: undefined}), 'wrongHome');
  await rejectsWith(() => relay(cutoff), 'wrongHome');

  // A device without the seed re-points the home at the successor ID: same epoch and account.
  const seedless = signers(null, user.device);
  const repoint = (extra = {}) => diem.identityOperation({...request, operation: 'repoint', profile, now: now + 45,
    dc: fromHex(successor.id), dcProfile: successor.profile, ...extra}, seedless);
  const repointed = await repoint();
  const repointedHome = (await diem.verifyProfile(repointed.profile, now + 45, verifier)).home;
  check(repointedHome.dc === successor.id && repointedHome.epoch === '1' && repointedHome.account === '1000000' &&
    repointed.account === '1000000' && repointed.namespace !== '', 'repoint names the successor at the same epoch and account');
  await rejectsWith(() => repoint({dcProfile: undefined}), 'wrongHome');
  await rejectsWith(() => repoint({dcProfile: old}), 'wrongHome');
  await rejectsWith(() => repoint({dc: fromHex(legacy.id)}), 'wrongHome');
  await rejectsWith(() => repoint({dcDomain: 'other.example.org'}), 'wrongHome');
  await rejectsWith(() => repoint({profile: repointed.profile}), 'wrongHome');
  await rejectsWith(() => repoint({dcProfile: [1, 2, 3]}), '');
  // The re-pointed home proves without the DC profile, also from the cutoff.
  profile = repointed.profile;
  check((await prove(cutoff, {dcProfile: undefined})).proof.length > 0, 'A re-pointed home proves after the cutoff');

  // A legacy hosted identity succeeds to its seed's ML-DSA-87 identity, homed at the new DC ID.
  const legacyUser = signers(legacy, await p384());
  const hosted = {...request, dc: fromHex(successor.id)};
  let predecessor = (await diem.identityOperation({...hosted, operation: 'create', profile: []}, legacyUser)).profile;
  predecessor = (await diem.identityOperation({...hosted, operation: 'account', profile: predecessor, account: '1000001'}, legacyUser)).profile;
  const {record: userRecord, successor: next} = await diem.seeds.succession(seed, legacy.publicKey);
  const nextSigner = signers(next, await p384());
  const succeeded = await diem.identityOperation({...hosted, operation: 'succeed', profile: predecessor, now: now + 50}, nextSigner);
  check(succeeded.id === next.id && succeeded.account === '1000001' && succeeded.namespace !== '', 'The successor keeps the account');
  check(equalBytes(decode(decode(decode(succeeded.profile)[4])[0])['com.blahim'][2], fromHex(legacy.id)), 'The successor names its predecessor');
  const renamed = await diem.identityOperation({...hosted, operation: 'domains', profile: succeeded.profile,
    domains: ['alice.example.org', 'next.example.org'], now: now + 60}, nextSigner);
  check(equalBytes(decode(decode(decode(renamed.profile)[4])[0])['com.blahim'][2], fromHex(legacy.id)), 'Revisions keep the predecessor');
  check((await diem.verifyIdentitySuccession(userRecord, verifier)).successor === succeeded.id, 'The record names the successor');
  await rejects(() => diem.identityOperation({...hosted, operation: 'succeed', profile: succeeded.profile, now: now + 60}, nextSigner));
  await rejects(() => diem.identityOperation({...hosted, operation: 'succeed', profile: predecessor, now: now + 60}, legacyUser));
  const legacyApp = await signProfile({identity: legacy, device: await p384(), domains: ['legacyapp.example.org'],
    blah: {0: 6, 2: 'Legacy App', 3: null, 4: null, 5: null, 6: null, 7: null}, notBefore: now, lifetime: 10 * 86_400});
  await rejectsWith(() => diem.identityOperation({...hosted, operation: 'succeed', kind: 'application',
    domain: 'legacyapp.example.org', profile: legacyApp, now: now + 50}, nextSigner), 'invalidProfile');
  await rejectsWith(() => diem.identityOperation({...hosted, operation: 'succeed', kind: 'user',
    domain: 'legacyapp.example.org', profile: legacyApp, now: now + 50}, nextSigner), 'invalidProfile');
  // From the cutoff a legacy identity no longer signs proofs.
  const legacyChallenge = encode({0: 4, 1: 1, 2: request.domain, 3: new Uint8Array(32).fill(7), 4: cutoff + 60,
    5: fromHex(successor.id), 6: 1n, 7: 2n});
  await rejectsWith(() => diem.identityOperation({...hosted, operation: 'prove', profile: predecessor, now: cutoff,
    challengeKind: 'invocation', challenge: legacyChallenge, approvedChallenge: legacyChallenge, expiresAt: cutoff + 60,
    keyID: '1', sessionID: '2', query: [1]}, legacyUser), 'legacyAlgorithm');
  seed.fill(0);
}

function equalBytes(a, b) { return a.length === b.length && Array.from(a).every((v, i) => v === b[i]); }
