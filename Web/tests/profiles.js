import {encode, decode} from './cbor.js';
import {signers} from './signers.js';

export async function exerciseProfiles({diem, backend, check, rejects, base, alice, first, second}) {
  const bytes = value => new Uint8Array(value);
  const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const fromHex = hex => bytes(hex.match(/../g).map(v => parseInt(v, 16)));
  const dc = bytes(base.dc), nonce = new Uint8Array(32).fill(7), expires = base.now + 60;
  const keyID = 18446744073709551614n, sessionID = 18446744073709551613n;
  const content = profile => decode(decode(decode(profile)[4])[0]);
  // Blah's map in the profile content.
  const blah = profile => content(profile)['com.blahim'];
  // Profile domains (9) and application fields (reverse-DNS keys), as signed in the content.
  const fields = profile => Object.fromEntries(Object.entries(content(profile)).filter(([key]) => key == 9 || !/^\d+$/.test(key)));
  const publicCrypto = {verify: alice.verify};
  const publicInfo = (profile, now = base.now) => diem.verifyProfile(profile, now, publicCrypto);
  const rejectsWith = async(action, message) => {
    try { await action(); } catch(error) {
      check(String(error).includes(message), `Expected ${message}, got ${error}`);
      return;
    }
    throw new Error(`Expected ${message} rejection`);
  };
  // Independently re-sign fixtures to distinguish structural checks from signature checks.
  const resign = async(profile, signer, change) => {
    const envelope = decode(profile), signed = decode(envelope[4]), fields = decode(signed[0]);
    change(fields);
    signed[0] = bytes(encode(fields));
    signed[1] = await signer.sign('device', signed[0]);
    envelope[4] = bytes(encode(signed));
    return encode(envelope);
  };
  const verify = async(result, signer, statement) => {
    const {0: message, 1: signature} = decode(result.proof);
    check(await signer.verify(signer.publicKey('device'), message, signature), 'Proof signature');
    const proof = decode(message);
    check(proof[0] === 'Diem/proof' && proof[1] === 4 && Object.keys(proof).join() === '0,1,2,3,com.blahim', 'Proof layout');
    check(equal(proof[2], fromHex(result.id)), 'Proof identity binding');
    // The com.blahim value is the statement's record map; it re-encodes to the exact bytes.
    check(equal(encode(proof['com.blahim']), statement), 'Proof statement binding');
  };
  // A user homed at the relay DC: the acting user of relayed channel and community calls.
  const relayDC = bytes(Array(32).fill(9));
  const actorSigner = await backend();
  const actorRequest = {...base, kind: 'user', domain: 'actor.example.org', dc: relayDC};
  const actor = await diem.identityOperation(actorRequest, actorSigner);
  const shortActor = await diem.identityOperation({...actorRequest, domain: 'brief.example.org',
    profileLifetime: 30, deviceLifetime: 30}, actorSigner);
  const remoteChannel = await diem.identityOperation({...actorRequest, kind: 'channel', domain: 'remote.example.org'}, actorSigner);
  const forgedActor = decode(actor.profile), forgedSigned = decode(forgedActor[4]);
  forgedSigned[1][0] ^= 1; forgedActor[4] = bytes(encode(forgedSigned));
  for(const [kind, tag, domain, account] of [
    ['user', 1, 'person.example.org', '1000000'],
    ['channel', 2, 'channel.example.org', '997852516351'],
    ['community', 7, 'community.example.org', '2999999999999'],
    ['bot', 3, 'helperbot.example.org', '1000001'],
    ['stickerSet', 4, 'stickers.example.org', '9223372036854775806']
  ]) {
    const signer = await backend();
    const request = {...base, kind, domain};
    const created = await diem.identityOperation(request, signer);
    check(blah(created.profile)[0] === tag && content(created.profile)[9][0] === domain, `${kind} profile kind`);
    const perform = (operation, extra = {}, profile = created.profile) =>
      diem.identityOperation({...request, operation, profile, ...extra}, signer);
    await rejects(() => perform('inspect', {kind: kind === 'user' ? 'channel' : 'user'}));
    const numbered = await perform('account', {account});
    check(numbered.account === account, `${kind} account precision`);
    const publicProfile = await publicInfo(bytes(numbered.profile));
    check(publicProfile.id === created.id && publicProfile.kind === kind, `${kind} verified public identity`);
    check(publicProfile.generation === String(content(numbered.profile)[3]) &&
      publicProfile.revision === String(content(numbered.profile)[5]), `${kind} public version`);
    check(publicProfile.notBefore === String(numbered.notBefore) && publicProfile.expiresAt === String(numbered.expiresAt) && !publicProfile.lapsed,
      `${kind} public validity`);
    check(publicProfile.domains.length === 1 && publicProfile.domains[0] === domain &&
      publicProfile.home.dc === Array.from(dc, v => v.toString(16).padStart(2, '0')).join('') &&
      publicProfile.home.account === account && publicProfile.home.epoch === '1', `${kind} public home and domains`);
    check((await publicInfo(created.profile)).home.account === null, `${kind} unallocated account`);
    for(const [now, lapsed] of [[numbered.notBefore - 1, true], [numbered.notBefore, false],
      [numbered.expiresAt - 1, false], [numbered.expiresAt, true], [numbered.expiresAt + 1, true]]) {
      check((await publicInfo(numbered.profile, now)).lapsed === lapsed, `${kind} validity boundary ${now}`);
    }
    const badSignature = decode(numbered.profile), signed = decode(badSignature[4]);
    signed[1][0] ^= 1; badSignature[4] = bytes(encode(signed));
    await rejectsWith(() => publicInfo(encode(badSignature)), 'invalidSignature');
    const badCertificate = decode(numbered.profile), certificate = decode(badCertificate[3][0]);
    certificate[1][0] ^= 1; badCertificate[3][0] = bytes(encode(certificate));
    await rejectsWith(() => publicInfo(encode(badCertificate)), 'invalidSignature');
    const invalidKind = await resign(numbered.profile, signer, fields => { fields['com.blahim'][0] = 99; });
    await rejectsWith(() => publicInfo(invalidKind), 'invalidProfile');
    if(kind === 'user') {
      const domains = ['z.example.org', domain, 'a.example.org'];
      const ordered = await perform('domains', {domains}, numbered.profile);
      check(JSON.stringify((await publicInfo(ordered.profile)).domains) === JSON.stringify(domains), 'Public domain order');
      const noHome = await resign(numbered.profile, signer, fields => { fields['com.blahim'][1] = null; });
      check((await publicInfo(noHome)).home === null, 'Absent public home');
      const bigEpoch = await resign(numbered.profile, signer, fields => { fields['com.blahim'][1][1] = 9007199254740993n; });
      check((await publicInfo(bigEpoch)).home.epoch === '9007199254740993', 'Public epoch precision');
      for(const change of [fields => { fields[5] = 0; }, fields => { fields[6] = new Uint8Array(); },
        fields => { fields[3] = 2; }, fields => { fields[8] = numbered.expiresAt + 1; }]) {
        const invalid = await resign(numbered.profile, signer, change);
        await rejects(() => publicInfo(invalid));
      }
      const invalidHome = await resign(numbered.profile, signer, fields => { fields['com.blahim'][1][1] = 0; });
      await rejectsWith(() => publicInfo(invalidHome), 'invalidProfile');
      // Custody works on any DC; acting as or numbering an account needs its home.
      const otherDC = Array(32).fill(8), otherHex = '08'.repeat(32);
      const elsewhere = await perform('inspect', {dc: otherDC}, numbered.profile);
      check(elsewhere.id === created.id && elsewhere.namespace === '' && elsewhere.account === account &&
        equal(elsewhere.profile, numbered.profile), 'Inspect away from home');
      check(numbered.namespace !== '', 'Namespace at home');
      const renewedElsewhere = await perform('renew', {dc: otherDC, now: base.now + 5}, numbered.profile);
      check((await publicInfo(renewedElsewhere.profile)).home.account === account, 'Renewal away from home keeps the hosting');
      await rejectsWith(() => perform('account', {dc: otherDC, account}, numbered.profile), 'wrongHome');
      await rejectsWith(() => perform('home', {}, numbered.profile), 'wrongHome');
      const moved = await perform('home', {dc: otherDC}, numbered.profile);
      const movedInfo = await publicInfo(moved.profile);
      check(moved.account === '' && moved.namespace !== '' && moved.namespace !== numbered.namespace &&
        movedInfo.home.dc === otherHex && movedInfo.home.epoch === '2' && movedInfo.home.account === null, 'Home change starts a new hosting');
      check((await perform('inspect', {}, moved.profile)).namespace === '', 'Former home has no namespace');
    }
    if(kind !== 'user') await rejectsWith(() => perform('home', {dc: Array(32).fill(8)}), 'wrongHome');
    if(kind === 'bot') {
      check(JSON.stringify(created.recommendedTraits) === '[]', 'bot defaults to no recommendedTraits');
      check(JSON.stringify(publicProfile.recommendedTraits) === '[]', 'bot verifyProfile returns recommendedTraits');
      const withTraits = await diem.identityOperation({
        ...request, recommendedTraits: ['guestchat', 'message_hook'],
      }, signer);
      check(JSON.stringify(withTraits.recommendedTraits) === '["guestchat","message_hook"]', 'bot create recommendedTraits');
      check(JSON.stringify(blah(withTraits.profile)[3]) === '["guestchat","message_hook"]', 'bot CBOR key 3');
      const updated = await perform('update', {recommendedTraits: ['connect']}, withTraits.profile);
      check(JSON.stringify(updated.recommendedTraits) === '["connect"]', 'bot update recommendedTraits');
      check(JSON.stringify((await publicInfo(updated.profile)).recommendedTraits) === '["connect"]', 'bot verifyProfile updated traits');
      const renewedTraits = await perform('renew', {now: base.now + 10}, updated.profile);
      check(JSON.stringify(renewedTraits.recommendedTraits) === '["connect"]', 'bot renew keeps recommendedTraits');
      const cleared = await perform('update', {recommendedTraits: []}, updated.profile);
      check(JSON.stringify(cleared.recommendedTraits) === '[]' && blah(cleared.profile)[3] === undefined, 'bot clears recommendedTraits');
      await rejectsWith(() => perform('update', {recommendedTraits: ['BadTrait']}, updated.profile), 'invalidProfile');
    } else {
      check(created.recommendedTraits === null && publicProfile.recommendedTraits === null, `${kind} recommendedTraits is null`);
      await rejects(() => perform('create', {recommendedTraits: ['guestchat']}));
    }
    const renewed = await perform('renew', {now: base.now + 10}, numbered.profile);
    check(renewed.id === created.id && renewed.expiresAt > created.expiresAt, `${kind} renewal`);
    const added = await perform('addDevice', {device: second.devices[0].key}, renewed.profile);
    const removed = await perform('removeDevice', {device: fromHex(second.devices[0].id)}, added.profile);
    check(added.devices.length === 2 && removed.devices.length === 1, `${kind} devices`);
    const addedInfo = await publicInfo(added.profile), removedInfo = await publicInfo(removed.profile);
    check(BigInt(removedInfo.generation) > BigInt(addedInfo.generation) &&
      BigInt(removedInfo.revision) > BigInt(addedInfo.revision), `${kind} public version after revocation`);
    const untrustedDevice = decode(added.profile), otherCertificate = decode(untrustedDevice[3][1]);
    otherCertificate[1][0] ^= 1; untrustedDevice[3][1] = bytes(encode(otherCertificate));
    await rejectsWith(() => publicInfo(encode(untrustedDevice)), 'invalidSignature');
    // Each kind numbers accounts from its own MTProto ID space.
    const outside = {channel: ['997852516352', '1002147483649'],
      community: ['1002147483648', '3000000000000', '5']}[kind] ?? ['9223372036854775807'];
    for(const value of outside) await rejects(() => perform('account', {account: value}));
    if(kind === 'community') {
      const first = await perform('account', {account: '1002147483649'});
      check((await publicInfo(first.profile)).home.account === '1002147483649', 'community band start');
    }
    const invocation = encode({0: 4, 1: 1, 2: domain, 3: nonce, 4: expires, 5: dc, 6: keyID, 7: sessionID});
    const query = bytes([1, 2, 3, 4]);
    const invokeExtra = {challengeKind: 'invocation', challenge: invocation, approvedChallenge: invocation,
      expiresAt: expires, keyID: String(keyID), sessionID: String(sessionID), query};
    const info = diem.inspectChallenge('invocation', invocation);
    check(info.keyID === String(keyID) && info.domain === domain, 'Challenge inspection');
    await verify(await perform('prove', invokeExtra), signer,
      encode({0: 5, 1: 1, 2: bytes(invocation), 3: 1, 4: new Uint8Array(await crypto.subtle.digest('SHA-512', query))}));
    await diem.identityOperation({...request, operation: 'prove', profile: created.profile, ...invokeExtra}, {
      ...signer, publicKey: role => {
        check(role === 'device', 'Proof requested the identity key');
        return signer.publicKey(role);
      }
    });
    await rejects(() => perform('prove', {...invokeExtra, approvedChallenge: []}));
    await rejects(() => perform('prove', {...invokeExtra, dc: Array(32).fill(8)}));
    const sha512 = async payload => new Uint8Array(await crypto.subtle.digest('SHA-512', payload));
    // At home the DC numbers the query itself: an actor profile is ignored and v1 is signed.
    const unbound = encode({0: 5, 1: 1, 2: bytes(invocation), 3: 1, 4: await sha512(query)});
    await verify(await perform('prove', {...invokeExtra, actorProfile: actor.profile}), signer, unbound);
    await verify(await perform('prove', {...invokeExtra, actorProfile: [1, 2, 3]}), signer, unbound);
    await rejectsWith(() => perform('inspect', {actorProfile: actor.profile}), 'invalidChallenge');
    if(kind === 'channel' || kind === 'community') {
      // Relayed: the challenge comes from the connected DC, which is not the identity's home.
      const relayed = encode({0: 4, 1: 1, 2: domain, 3: nonce, 4: expires, 5: relayDC, 6: keyID, 7: sessionID});
      const relayExtra = {...invokeExtra, dc: relayDC, challenge: relayed, approvedChallenge: relayed};
      const relayedV1 = encode({0: 5, 1: 1, 2: bytes(relayed), 3: 1, 4: await sha512(query)});
      await verify(await perform('prove', relayExtra), signer, relayedV1);
      // With the caller's profile, version 2 binds its identity and home epoch as the actor.
      const relayedV2 = encode({0: 5, 1: 2, 2: bytes(relayed), 3: 1, 4: await sha512(query),
        5: [fromHex(actor.id), 1], 6: []});
      await verify(await perform('prove', {...relayExtra, actorProfile: actor.profile}), signer, relayedV2);
      const moved = await diem.identityOperation({...actorRequest, operation: 'home', profile: actor.profile,
        dc: Array(32).fill(10)}, actorSigner);
      const movedBack = await diem.identityOperation({...actorRequest, operation: 'home', profile: moved.profile}, actorSigner);
      await verify(await perform('prove', {...relayExtra, actorProfile: movedBack.profile}), signer,
        encode({0: 5, 1: 2, 2: bytes(relayed), 3: 1, 4: await sha512(query), 5: [fromHex(actor.id), 3], 6: []}));
      // The actor must be a valid user profile whose live home is the connected DC.
      await rejectsWith(() => perform('prove', {...relayExtra, actorProfile: first.profile}), 'wrongHome');
      await rejectsWith(() => perform('prove', {...relayExtra, actorProfile: moved.profile}), 'wrongHome');
      await rejectsWith(() => perform('prove', {...relayExtra, now: base.now + 31, actorProfile: shortActor.profile}), 'invalidProfile');
      await rejects(() => perform('prove', {...relayExtra, actorProfile: remoteChannel.profile}));
      await rejectsWith(() => perform('prove', {...relayExtra, actorProfile: encode(forgedActor)}), 'invalidSignature');
      await rejects(() => perform('prove', {...relayExtra, actorProfile: [1, 2, 3]}));
    } else {
      await rejectsWith(() => perform('prove', {...invokeExtra, dc: relayDC, actorProfile: actor.profile}), 'wrongHome');
    }

    const profileDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', decode(decode(created.profile)[4])[0]));
    const challenges = [
      ['login', {0: 3, 1: 1, 2: 1, 3: nonce, 4: expires, 5: fromHex(created.id), 6: fromHex(created.devices[0].id), 7: profileDigest, 8: base.dcDomain, 9: dc, 10: keyID, 11: sessionID}],
      ['oauthConsent', {0: 6, 1: 2, 2: base.dcDomain, 3: dc, 4: nonce, 5: expires, 6: 42, 7: 'Example app', 8: 9007199254740993n, 9: 'https://app.example.org/callback', 10: ['openid', 'profile'], 11: 'a'.repeat(43), 12: 'state', 13: 'oidc-nonce', 14: null, 15: null}],
      ['accountLink', {0: 8, 1: 1, 2: base.dcDomain, 3: dc, 4: nonce, 5: expires, 6: 3, 7: 1, 8: fromHex(created.id), 9: nonce, 10: '9007199254740993', 11: '123', 12: 'External account'}],
      ['dcAdmin', {0: 9, 1: 1, 2: base.dcDomain, 3: dc, 4: nonce, 5: expires, 6: 2, 7: 9007199254740993n, 8: bytes([123, 125])}]
    ];
    for(const [challengeKind, fields] of challenges) {
      const challenge = encode(fields);
      const info = diem.inspectChallenge(challengeKind, challenge);
      check(info.dcDomain === base.dcDomain && info.expiresAt === String(expires), 'Approval inspection');
      if(challengeKind === 'oauthConsent') check(info.appVersion === '9007199254740993' && info.scopes.length === 2, 'OAuth fields');
      if(challengeKind === 'accountLink') check(info.externalID === '9007199254740993' && info.operation === 'confirm', 'Account-link fields');
      if(challengeKind === 'dcAdmin') check(info.revision === '9007199254740993' && equal(info.document, bytes([123, 125])), 'DC admin fields');
      const extra = {challengeKind, challenge, approvedChallenge: challenge, expiresAt: expires,
        keyID: String(keyID), sessionID: String(sessionID)};
      await verify(await perform('prove', extra), signer, challenge);
      await rejectsWith(() => perform('prove', {...extra, actorProfile: actor.profile}), 'invalidChallenge');
      await rejects(() => perform('prove', {...extra, approvedChallenge: encode({...fields, 100: 0})}));
      await rejects(() => perform('prove', {...extra, now: expires}));
      await rejects(() => perform('prove', {...extra, dcDomain: 'other.example.org'}));
      diem.inspectChallenge(challengeKind, encode({...fields, 100: 0}));
      const extended = encode({...fields, 100: 0});
      await verify(await perform('prove', {...extra, challenge: extended, approvedChallenge: extended}), signer, extended);
      if(challengeKind === 'login') {
        await rejects(() => perform('prove', {...extra, keyID: '1'}));
        const wrong = {...fields}; wrong[6] = new Uint8Array(32);
        await rejects(() => perform('prove', {...extra, challenge: encode(wrong), approvedChallenge: encode(wrong)}));
      }
    }
  }

  {
    // Application profiles: a user fixture re-signed with application content.
    const signer = await backend();
    const request = {...base, kind: 'user', domain: 'app.example.org'};
    const user = await diem.identityOperation(request, signer);
    const asApplication = (application, domains) => resign(user.profile, signer, fields => {
      if(domains) fields[9] = domains;
      fields['com.blahim'] = {0: 6, ...application};
    });
    const key32 = new Uint8Array(32).fill(5), key65 = new Uint8Array(65).fill(6); key65[0] = 4;
    const key97 = new Uint8Array(97).fill(7); key97[0] = 4;
    const full = {2: 'Example App', 3: 'https://app.example.org/download', 4: {0: new Uint8Array(32).fill(1), 1: dc},
      5: {0: false, 1: ['https://app.example.org/cb', 'org.example.app:/cb'],
        2: [{0: 'ed', 1: 1, 2: key32}, {0: 'es', 1: 2, 2: key65}, {0: 'p3', 1: 7, 2: key97}]},
      6: {0: 'https://push.example.org/credentials', 1: {0: 'org.example.app', 1: 'https://push.example.org/apns',
        2: 'https://push.example.org/apns-sandbox'}, 2: {0: 'https://push.example.org/web', 1: key65}},
      7: [1, 9007199254740993n]};
    const profile = await asApplication(full);
    const info = await publicInfo(profile);
    check(info.kind === 'application' && info.id === user.id && info.home === null &&
      info.domains.length === 1 && info.domains[0] === 'app.example.org', 'Application profile facts');
    const application = info.application;
    check(application.name === 'Example App' && application.downloadURL === 'https://app.example.org/download' &&
      application.bot.id === '01'.repeat(32) && application.bot.dc === base.dc.map(v => v.toString(16).padStart(2, '0')).join('') &&
      JSON.stringify(application.versions) === JSON.stringify(['1', '9007199254740993']), 'Application name, bot and versions');
    check(application.oauth.publicClient === false && application.oauth.redirectURIs.length === 2 &&
      application.oauth.clientKeys.length === 3 && application.oauth.clientKeys[0].algorithm === 'EdDSA' &&
      equal(bytes(application.oauth.clientKeys[0].publicKey), key32) && application.oauth.clientKeys[1].algorithm === 'ES256' &&
      application.oauth.clientKeys[1].keyID === 'es' && application.oauth.clientKeys[2].algorithm === 'ES384' &&
      equal(bytes(application.oauth.clientKeys[2].publicKey), key97), 'Application OAuth: stored EdDSA and ES256, and ES384');
    check(application.push.credentialsURL === 'https://push.example.org/credentials' &&
      application.push.apns.topic === 'org.example.app' && application.push.apns.sandboxURL === 'https://push.example.org/apns-sandbox' &&
      application.push.webPush.proxyURL === 'https://push.example.org/web' &&
      equal(bytes(application.push.webPush.vapidPublicKey), key65), 'Application push');
    const minimal = await publicInfo(await asApplication({2: 'Minimal', 3: null, 4: null, 5: null, 6: null, 7: null}));
    check(minimal.application.downloadURL === null && minimal.application.bot === null && minimal.application.oauth === null &&
      minimal.application.push === null && minimal.application.versions === null &&
      minimal.application.attributeAccess === null, 'Absent application fields');
    check((await publicInfo(await asApplication({...full, 7: []}))).application.versions.length === 0, 'Empty versions');
    check((await publicInfo(await asApplication({...full, 7: [-5, 0]}))).application.versions[0] === '-5', 'Negative version');
    for(const [code, access] of [[1, 'read'], [2, 'readWrite'], [null, null], [0, null], [3, null]]) {
      check((await publicInfo(await asApplication({...full, 8: code}))).application.attributeAccess === access,
        `Attribute access ${code}`);
    }
    check(info.application !== null && (await publicInfo(user.profile)).application === null, 'Content only for applications');
    for(const bad of [{...full, 3: 'http://app.example.org/'}, {...full, 7: [2, 2]}, {...full, 7: [3, 1]},
      {...full, 8: 'read'}, {...full, 8: -1}, {...full, 2: ''}, {...full, 5: {...full[5], 1: []}}, {...full, 5: {...full[5], 2: [full[5][2][0], full[5][2][0]]}},
      {...full, 6: {...full[6], 2: {0: 'https://push.example.org/web', 1: key32}}}, {...full, 4: {0: new Uint8Array(31), 1: dc}}]) {
      await rejectsWith(async() => publicInfo(await asApplication(bad)), 'invalidProfile');
    }
    await rejectsWith(async() => publicInfo(await asApplication({2: 'Missing'})), 'invalidProfile');
    // The wire pair is derived natively; recompute SHA-256("Blah/app-id:1" || id) independently.
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256',
      new Uint8Array([...new TextEncoder().encode('Blah/app-id:1'), ...fromHex(info.id)])));
    const apiID = ((digest[0] << 24 | digest[1] << 16 | digest[2] << 8 | digest[3]) & 0x3fffffff) + 0x40000000;
    const apiHash = Array.from(digest.slice(4, 20), v => v.toString(16).padStart(2, '0')).join('');
    const pair = diem.applicationWirePair(info);
    check(pair.apiID === apiID && pair.apiHash === apiHash && apiID >= 0x40000000 && apiHash.length === 32, 'Application wire pair');
    check(typeof pair.apiID === 'number', 'Wire pair api_id is a number');
    const fromID = diem.applicationWirePair(info.id);
    check(fromID.apiID === apiID && fromID.apiHash === apiHash, 'Wire pair from an identity');
    for(const invalid of [await publicInfo(user.profile), {kind: 'application', id: 'xyz'}, info.id.toUpperCase(), info.id.slice(2),
      '', null, undefined, 5, {id: info.id}]) {
      let thrown = false;
      try { diem.applicationWirePair(invalid); } catch(error) { thrown = error instanceof TypeError; }
      check(thrown, 'Wire pair rejects non-application input');
    }

    // Application `identityOperation` lifecycle: create, inspect, update, domains, renew,
    // enroll, device management, legacy client keys, and validation.
    const rejectsTypeError = async action => {
      try { await action(); } catch(error) {
        check(error instanceof TypeError, `Expected TypeError, got ${error}`);
        return;
      }
      throw new Error('Expected TypeError');
    };
    const appSigner = await backend();
    const minCreated = await diem.identityOperation({
      operation: 'create', kind: 'application', domain: 'minapp.example.org',
      now: base.now, application: {name: 'Minimal App'}
    }, appSigner);
    check(minCreated.namespace === '' && minCreated.account === '' && minCreated.proof.length === 0 &&
      minCreated.domains.length === 1 && minCreated.domains[0] === 'minapp.example.org' &&
      minCreated.application?.name === 'Minimal App' && minCreated.application.downloadURL === null &&
      minCreated.application.bot === null && minCreated.application.oauth === null &&
      minCreated.application.push === null && minCreated.application.versions === null &&
      minCreated.application.attributeAccess === null && !(8 in content(minCreated.profile)['com.blahim']),
      'Minimal application create without DC fields or profile');
    const minPublic = await publicInfo(minCreated.profile);
    check(minPublic.kind === 'application' && minPublic.id === minCreated.id && minPublic.home === null &&
      JSON.stringify(minPublic.application) === JSON.stringify(minCreated.application) &&
      diem.applicationWirePair(minCreated.id).apiID === diem.applicationWirePair(minPublic).apiID,
      'Created minimal application verifies and derives wire pair');

    const botIDHex = 'ab'.repeat(32), botDCHex = 'cd'.repeat(32);
    const fullAppInput = {
      name: 'Full App',
      downloadURL: 'https://fullapp.example.org/download',
      bot: {id: botIDHex, dc: botDCHex},
      oauth: {
        publicClient: false,
        redirectURIs: ['https://fullapp.example.org/cb', 'http://127.0.0.1:8080/cb', 'org.example.fullapp:/oauth'],
        clientKeys: [{keyID: 'k-es384', algorithm: 'ES384', publicKey: key97}]
      },
      push: {
        credentialsURL: 'https://push.fullapp.example.org/creds',
        apns: {
          topic: 'org.example.fullapp',
          productionURL: 'https://push.fullapp.example.org/apns',
          sandboxURL: 'https://push.fullapp.example.org/apns-sandbox'
        },
        webPush: {proxyURL: 'https://push.fullapp.example.org/web', vapidPublicKey: key65}
      },
      versions: ['-9223372036854775808', '-5', '0', '9223372036854775807'],
      attributeAccess: 'readWrite'
    };
    const appDomains = ['fullapp.example.org', 'alias.example.org'];
    const fullCreated = await diem.identityOperation({
      operation: 'create', kind: 'application', domain: 'fullapp.example.org',
      domains: appDomains, now: base.now, application: fullAppInput
    }, appSigner);
    const fullVerified = await publicInfo(fullCreated.profile);
    check(fullCreated.domains.join() === appDomains.join() &&
      fullCreated.application?.oauth?.clientKeys.length === 1 &&
      fullCreated.application.oauth.clientKeys[0].algorithm === 'ES384' &&
      equal(bytes(fullCreated.application.oauth.clientKeys[0].publicKey), key97) &&
      equal(bytes(fullCreated.application.push.webPush.vapidPublicKey), key65) &&
      JSON.stringify(fullCreated.application.versions) === JSON.stringify(fullAppInput.versions) &&
      fullCreated.application.attributeAccess === 'readWrite' && content(fullCreated.profile)['com.blahim'][8] === 2 &&
      JSON.stringify(fullCreated.application) === JSON.stringify(fullVerified.application),
      'Full application create round-trips all fields');

    // `create` with raw canonical `fields` and optional ignored DC fields.
    const fieldsBytes = encode({
      9: ['fieldsapp.example.org', 'alt.example.org'],
      'com.blahim': {0: 6, 2: 'Fields App', 3: null, 4: null, 5: null, 6: null, 7: [10, 20]}
    });
    const fieldsCreated = await diem.identityOperation({
      operation: 'create', kind: 'application', domain: 'fieldsapp.example.org',
      now: base.now, fields: fieldsBytes
    }, appSigner);
    check(fieldsCreated.application?.name === 'Fields App' &&
      JSON.stringify(fieldsCreated.application.versions) === JSON.stringify(['10', '20']) &&
      fieldsCreated.domains.join() === 'fieldsapp.example.org,alt.example.org',
      'Application create from raw canonical fields');
    const withBaseDC = await diem.identityOperation({
      ...base, operation: 'create', kind: 'application', domain: 'dcignored.example.org',
      application: {name: 'Ignored DC'}
    }, appSigner);
    check(withBaseDC.namespace === '' && withBaseDC.account === '', 'DC fields ignored cleanly for applications');
    for(const badDC of [{dc: [1, 2]}, {dcDomain: 123}, {generation: '0'}]) {
      await rejectsTypeError(() => diem.identityOperation({
        operation: 'create', kind: 'application', domain: 'minapp.example.org',
        now: base.now, application: {name: 'Bad DC'}, ...badDC
      }, appSigner));
    }
    await rejectsWith(() => diem.identityOperation({
      operation: 'create', kind: 'application', domain: 'other.example.org',
      now: base.now, fields: fieldsBytes
    }, appSigner), 'invalidName');
    await rejectsWith(() => diem.identityOperation({
      operation: 'create', kind: 'application', domain: 'fieldsapp.example.org',
      now: base.now, fields: encode({9: ['fieldsapp.example.org'], 'com.blahim': {0: 1, 1: null}})
    }, appSigner), 'invalidProfile');
    await rejectsWith(() => diem.identityOperation({
      operation: 'create', kind: 'application', domain: 'minapp.example.org',
      now: base.now, application: {name: 'Both'}, fields: fieldsBytes
    }, appSigner), 'invalidProfile');
    await rejectsWith(() => diem.identityOperation({
      operation: 'create', kind: 'application', domain: 'fieldsapp.example.org',
      now: base.now, fields: fieldsBytes, domains: ['fieldsapp.example.org']
    }, appSigner), 'invalidProfile');
    await rejectsWith(() => diem.identityOperation({
      operation: 'create', kind: 'application', domain: 'minapp.example.org',
      now: base.now, domains: ['other.example.org'], application: {name: 'Unlisted'}
    }, appSigner), 'invalidName');
    await rejectsWith(() => diem.identityOperation({
      operation: 'create', kind: 'application', domain: 'minapp.example.org',
      now: base.now, application: null
    }, appSigner), 'invalidProfile');
    await rejectsWith(() => diem.identityOperation({
      operation: 'create', kind: 'application', domain: 'minapp.example.org',
      now: base.now
    }, appSigner), 'invalidProfile');
    await rejectsWith(() => diem.identityOperation({
      operation: 'create', kind: 'application', domain: 'minapp.example.org',
      now: base.now, application: {name: 'No ID'}
    }, signers(null, appSigner.device)), 'identityKeyRequired');

    // `inspect`: domain & kind checks, plus null `application` on non-applications.
    const inspectedApp = await diem.identityOperation({
      operation: 'inspect', kind: 'application', domain: 'alias.example.org',
      profile: fullCreated.profile, now: base.now
    }, appSigner);
    check(inspectedApp.id === fullCreated.id && inspectedApp.namespace === '' && inspectedApp.account === '' &&
      equal(inspectedApp.profile, fullCreated.profile) &&
      JSON.stringify(inspectedApp.application) === JSON.stringify(fullCreated.application),
      'Application inspect returns unchanged profile and decoded content');
    check((await diem.identityOperation({...request, operation: 'inspect', profile: user.profile}, signer)).application === null,
      'Non-application inspect returns null application');
    await rejectsWith(() => diem.identityOperation({
      operation: 'inspect', kind: 'application', domain: 'missing.example.org',
      profile: fullCreated.profile, now: base.now
    }, appSigner), 'invalidName');
    await rejectsWith(() => diem.identityOperation({
      operation: 'inspect', kind: 'application', domain: 'app.example.org',
      profile: user.profile, now: base.now
    }, signer), 'invalidProfile');
    await rejectsWith(() => diem.identityOperation({
      operation: 'inspect', kind: 'user', domain: 'fullapp.example.org',
      profile: fullCreated.profile, now: base.now, dc: base.dc, dcDomain: base.dcDomain, generation: base.generation
    }, appSigner), 'invalidProfile');
    await rejects(() => diem.identityOperation({
      operation: 'inspect', kind: 'application', domain: 'fullapp.example.org',
      profile: fullCreated.profile, now: base.now
    }, second));

    // `update` (with seedless device-only signer), preserving extra Diem fields and updating domains/content.
    const seedlessApp = signers(null, appSigner.device);
    const withOtherAppField = await resign(fullCreated.profile, appSigner, fields => {
      fields['com.other.app'] = 'kept';
    });
    const updatedContent = await diem.identityOperation({
      operation: 'update', kind: 'application', domain: 'fullapp.example.org',
      profile: withOtherAppField, now: base.now + 10,
      application: {...fullCreated.application, name: 'Updated App', downloadURL: null, versions: []}
    }, seedlessApp);
    check(updatedContent.application?.name === 'Updated App' && updatedContent.application.downloadURL === null &&
      updatedContent.application.versions?.length === 0 &&
      updatedContent.application.attributeAccess === 'readWrite' &&
      updatedContent.domains.join() === appDomains.join() &&
      content(updatedContent.profile)['com.other.app'] === 'kept' &&
      content(updatedContent.profile)[5] === content(withOtherAppField)[5] + 1,
      'Seedless update changes application content, preserves domains and keeps other app fields');
    const updatedWithDomains = await diem.identityOperation({
      operation: 'update', kind: 'application', domain: 'fullapp.example.org',
      profile: updatedContent.profile, now: base.now + 20,
      domains: ['renamed-app.example.org', 'second-app.example.org'],
      application: {name: 'Renamed App', versions: ['5'], attributeAccess: 'read'}
    }, seedlessApp);
    check(updatedWithDomains.domains.join() === 'renamed-app.example.org,second-app.example.org' &&
      updatedWithDomains.application?.name === 'Renamed App' &&
      updatedWithDomains.application.attributeAccess === 'read',
      'Update with domains replaces domains and content atomically');
    const updatedViaFields = await diem.identityOperation({
      operation: 'update', kind: 'application', domain: 'renamed-app.example.org',
      profile: updatedWithDomains.profile, now: base.now + 30,
      fields: encode({9: ['fields-updated.example.org'], 'com.blahim': {0: 6, 2: 'Via Fields', 3: null, 4: null, 5: null, 6: null, 7: null}})
    }, seedlessApp);
    check(updatedViaFields.domains.join() === 'fields-updated.example.org' &&
      updatedViaFields.application?.name === 'Via Fields' &&
      updatedViaFields.application.attributeAccess === null,
      'Update via raw fields replaces domains and content');
    await rejectsWith(() => diem.identityOperation({
      operation: 'update', kind: 'application', domain: 'fields-updated.example.org',
      profile: updatedViaFields.profile, now: base.now + 35, application: {name: 'Both'}, fields: fieldsBytes
    }, seedlessApp), 'invalidProfile');
    await rejectsWith(() => diem.identityOperation({
      operation: 'update', kind: 'application', domain: 'fields-updated.example.org',
      profile: updatedViaFields.profile, now: base.now + 35, fields: fieldsBytes, domains: ['fields-updated.example.org']
    }, seedlessApp), 'invalidProfile');
    await rejectsWith(() => diem.identityOperation({
      operation: 'update', kind: 'application', domain: 'fields-updated.example.org',
      profile: updatedViaFields.profile, now: base.now + 35
    }, seedlessApp), 'invalidProfile');
    await rejectsWith(() => diem.identityOperation({
      operation: 'update', kind: 'application', domain: 'fields-updated.example.org',
      profile: updatedViaFields.profile, now: base.now + 35,
      fields: encode({9: ['fields-updated.example.org'], 'com.blahim': {0: 1, 1: null}})
    }, seedlessApp), 'invalidProfile');
    await rejectsWith(() => diem.identityOperation({
      ...request, operation: 'update', profile: user.profile
    }, signer), 'invalidProfile');
    await rejectsWith(() => diem.identityOperation({
      ...request, operation: 'create', profile: [], application: {name: 'Wrong Kind'}
    }, signer), 'invalidProfile');

    // `domains`, `renew`, `enroll`, `addDevice`, `removeDevice` on applications.
    const appRenamed = await diem.identityOperation({
      operation: 'domains', kind: 'application', domain: 'fields-updated.example.org',
      profile: updatedViaFields.profile, now: base.now + 40,
      domains: ['one.example.org', 'two.example.org']
    }, seedlessApp);
    check(appRenamed.domains.join() === 'one.example.org,two.example.org', 'Application domains replacement');
    for(const badDomains of [[], ['one.example.org', 'one.example.org'], ['bad_domain.example.org']]) {
      await rejects(() => diem.identityOperation({
        operation: 'domains', kind: 'application', domain: 'one.example.org',
        profile: appRenamed.profile, now: base.now + 45, domains: badDomains
      }, seedlessApp));
    }
    const appRenewed = await diem.identityOperation({
      operation: 'renew', kind: 'application', domain: 'one.example.org',
      profile: appRenamed.profile, now: base.now + 50,
      profileLifetime: 60 * 86400, deviceLifetime: 90 * 86400
    }, appSigner);
    check(appRenewed.expiresAt === base.now + 50 + 60 * 86400 &&
      appRenewed.devices[0].expiresAt === base.now + 50 + 90 * 86400 &&
      content(appRenewed.profile)[5] === content(appRenamed.profile)[5] + 1,
      'Application renew advances revision by 1 and extends profile and device lifetimes');
    const appSeedlessRenewed = await diem.identityOperation({
      operation: 'renew', kind: 'application', domain: 'one.example.org',
      profile: appRenewed.profile, now: base.now + 60
    }, seedlessApp);
    check(content(appSeedlessRenewed.profile)[5] === content(appRenewed.profile)[5] + 1,
      'Seedless device-only renew advances revision by 1');

    const appNextDevice = await diem.deviceKeys.generate();
    const appEnrolledSigner = signers(appSigner.identity, appNextDevice);
    const appEnrolled = await diem.identityOperation({
      operation: 'enroll', kind: 'application', domain: 'one.example.org',
      profile: appSeedlessRenewed.profile, now: base.now + 200 * 86400
    }, appEnrolledSigner);
    check(appEnrolled.id === appRenamed.id && appEnrolled.devices.length === 2 &&
      appEnrolled.devices.some(d => d.current) &&
      appEnrolled.expiresAt > base.now + 200 * 86400 &&
      appEnrolled.application?.name === 'Via Fields',
      'Application enroll recovers expired profile with new device and keeps content');
    await rejectsWith(() => diem.identityOperation({
      operation: 'enroll', kind: 'application', domain: 'one.example.org',
      profile: appSeedlessRenewed.profile, now: base.now + 200 * 86400
    }, signers(null, appNextDevice)), 'identityKeyRequired');
    await rejectsWith(() => diem.identityOperation({
      operation: 'enroll', kind: 'application', domain: 'one.example.org',
      profile: appSeedlessRenewed.profile, now: base.now + 200 * 86400
    }, signers(alice.identity, appNextDevice)), 'identityMismatch');
    await rejectsWith(() => diem.identityOperation({
      operation: 'enroll', kind: 'application', domain: 'app.example.org',
      profile: user.profile, now: base.now + 200 * 86400
    }, signers(signer.identity, appNextDevice)), 'invalidProfile');

    const appAdded = await diem.identityOperation({
      operation: 'addDevice', kind: 'application', domain: 'one.example.org',
      profile: appEnrolled.profile, now: base.now + 200 * 86400 + 10,
      device: second.devices[0].key
    }, appEnrolledSigner);
    check(appAdded.devices.length === 3, 'Application addDevice certifies additional device');
    const appRemoved = await diem.identityOperation({
      operation: 'removeDevice', kind: 'application', domain: 'one.example.org',
      profile: appAdded.profile, now: base.now + 200 * 86400 + 20,
      device: fromHex(second.devices[0].id)
    }, appEnrolledSigner);
    check(appRemoved.devices.length === 2 &&
      content(appRemoved.profile)[3] === content(appAdded.profile)[3] + 1 &&
      content(appRemoved.profile)[5] === content(appAdded.profile)[5] + 1,
      'Application removeDevice advances generation and revision');
    await rejectsWith(() => diem.identityOperation({
      operation: 'addDevice', kind: 'application', domain: 'one.example.org',
      profile: appEnrolled.profile, now: base.now + 200 * 86400 + 10,
      device: second.devices[0].key
    }, signers(null, appNextDevice)), 'identityKeyRequired');

    // Legacy OAuth client keys: create/update/domains refuse them, while inspect/renew/enroll/addDevice/removeDevice preserve them.
    for(const legacyClientKey of [
      {keyID: 'ed-1', algorithm: 'EdDSA', publicKey: key32},
      {keyID: 'p256-1', algorithm: 'ES256', publicKey: key65}
    ]) {
      const legacyOAuth = {publicClient: false, redirectURIs: ['https://app.example.org/cb'], clientKeys: [legacyClientKey]};
      await rejectsWith(() => diem.identityOperation({
        operation: 'create', kind: 'application', domain: 'legacyapp.example.org',
        now: base.now, application: {name: 'Legacy OAuth', oauth: legacyOAuth}
      }, appSigner), 'invalidProfile');
      await rejectsWith(() => diem.identityOperation({
        operation: 'update', kind: 'application', domain: 'one.example.org',
        profile: appRemoved.profile, now: base.now + 200 * 86400 + 30,
        application: {name: 'Legacy OAuth', oauth: legacyOAuth}
      }, appEnrolledSigner), 'invalidProfile');
    }
    const legacyFields = {
      0: 6, 2: 'Published Legacy', 3: null, 4: null,
      5: {0: false, 1: ['https://legacy.example.org/cb'], 2: [{0: 'ed', 1: 1, 2: key32}, {0: 'es', 1: 2, 2: key65}]},
      6: null, 7: null
    };
    const publishedLegacyApp = await resign(minCreated.profile, appSigner, fields => {
      fields[9] = ['legacyapp.example.org'];
      fields['com.blahim'] = legacyFields;
    });
    const inspectedLegacy = await diem.identityOperation({
      operation: 'inspect', kind: 'application', domain: 'legacyapp.example.org',
      profile: publishedLegacyApp, now: base.now
    }, appSigner);
    check(inspectedLegacy.application?.oauth?.clientKeys.length === 2, 'Published legacy app inspects');
    const renewedLegacy = await diem.identityOperation({
      operation: 'renew', kind: 'application', domain: 'legacyapp.example.org',
      profile: publishedLegacyApp, now: base.now + 10
    }, appSigner);
    check(renewedLegacy.application?.oauth?.clientKeys[0].algorithm === 'EdDSA' &&
      renewedLegacy.application.oauth.clientKeys[1].algorithm === 'ES256',
      'Renew preserves legacy OAuth client keys');
    const legacyExtraDevice = await diem.deviceKeys.generate();
    const enrolledLegacy = await diem.identityOperation({
      operation: 'enroll', kind: 'application', domain: 'legacyapp.example.org',
      profile: renewedLegacy.profile, now: base.now + 200 * 86400
    }, signers(appSigner.identity, legacyExtraDevice));
    check(enrolledLegacy.application?.oauth?.clientKeys.length === 2, 'Enroll preserves legacy OAuth client keys');
    const addedLegacy = await diem.identityOperation({
      operation: 'addDevice', kind: 'application', domain: 'legacyapp.example.org',
      profile: enrolledLegacy.profile, now: base.now + 200 * 86400 + 10,
      device: second.devices[0].key
    }, signers(appSigner.identity, legacyExtraDevice));
    const removedLegacy = await diem.identityOperation({
      operation: 'removeDevice', kind: 'application', domain: 'legacyapp.example.org',
      profile: addedLegacy.profile, now: base.now + 200 * 86400 + 20,
      device: fromHex(second.devices[0].id)
    }, signers(appSigner.identity, legacyExtraDevice));
    check(removedLegacy.application?.oauth?.clientKeys.length === 2, 'Device changes preserve legacy OAuth client keys');
    await rejectsWith(() => diem.identityOperation({
      operation: 'domains', kind: 'application', domain: 'legacyapp.example.org',
      profile: removedLegacy.profile, now: base.now + 200 * 86400 + 30,
      domains: ['newlegacy.example.org']
    }, signers(appSigner.identity, legacyExtraDevice)), 'invalidProfile');
    const upgradedLegacy = await diem.identityOperation({
      operation: 'update', kind: 'application', domain: 'legacyapp.example.org',
      profile: removedLegacy.profile, now: base.now + 200 * 86400 + 40,
      application: {
        ...removedLegacy.application,
        oauth: {...removedLegacy.application.oauth, clientKeys: [{keyID: 'p384', algorithm: 'ES384', publicKey: key97}]}
      }
    }, signers(null, legacyExtraDevice));
    check(upgradedLegacy.application?.oauth?.clientKeys[0].algorithm === 'ES384', 'Update replaces legacy keys with ES384');
    const upgradedRenamed = await diem.identityOperation({
      operation: 'domains', kind: 'application', domain: 'legacyapp.example.org',
      profile: upgradedLegacy.profile, now: base.now + 200 * 86400 + 50,
      domains: ['upgraded.example.org']
    }, signers(null, legacyExtraDevice));
    check(upgradedRenamed.domains[0] === 'upgraded.example.org', 'Domains works after replacing legacy keys');

    // Unsupported hosted operations on applications.
    const appInvocation = encode({0: 4, 1: 1, 2: 'minapp.example.org', 3: nonce, 4: expires, 5: dc, 6: keyID, 7: sessionID});
    for(const [op, extra] of [
      ['account', {account: '1000000'}],
      ['home', {}],
      ['home', {dc: base.dc, dcDomain: base.dcDomain, generation: base.generation}],
      ['repoint', {dc: Array(32).fill(8), dcDomain: base.dcDomain, generation: base.generation}],
      ['prove', {challengeKind: 'invocation', challenge: appInvocation, approvedChallenge: appInvocation,
        expiresAt: expires, keyID: String(keyID), sessionID: String(sessionID), query: bytes([1, 2])}],
      ['prove', {dc: base.dc, dcDomain: base.dcDomain, generation: base.generation,
        challengeKind: 'invocation', challenge: appInvocation, approvedChallenge: appInvocation,
        expiresAt: expires, keyID: String(keyID), sessionID: String(sessionID), query: bytes([1, 2])}]
    ]) {
      await rejectsWith(() => diem.identityOperation({
        operation: op, kind: 'application', domain: 'minapp.example.org',
        profile: minCreated.profile, now: base.now, ...extra
      }, appSigner), 'wrongHome');
    }
    await rejectsWith(() => diem.identityOperation({
      operation: 'succeed', kind: 'application', domain: 'minapp.example.org',
      profile: minCreated.profile, now: base.now
    }, appSigner), 'invalidProfile');

    // JS shape rejections (`TypeError`) and protocol validation rejections (`invalidProfile`).
    for(const badShape of [
      [], 'App', 42,
      {name: 123},
      {name: 'App', downloadURL: 123},
      {name: 'App', bot: 'bad'},
      {name: 'App', bot: {id: 1, dc: botDCHex}},
      {name: 'App', oauth: 'bad'},
      {name: 'App', oauth: {publicClient: 'yes', redirectURIs: ['https://a.example/']}},
      {name: 'App', oauth: {publicClient: true, redirectURIs: [123]}},
      {name: 'App', oauth: {publicClient: true, redirectURIs: ['https://a.example/'], clientKeys: [{keyID: 'k', algorithm: 'ES384', publicKey: 'bad'}]}},
      {name: 'App', push: {credentialsURL: 123}},
      {name: 'App', push: {credentialsURL: 'https://p.example/', apns: {topic: 1, productionURL: 'https://p.example/', sandboxURL: 'https://p.example/'}}},
      {name: 'App', push: {credentialsURL: 'https://p.example/', webPush: {proxyURL: 'https://p.example/', vapidPublicKey: [256]}}},
      {name: 'App', versions: [1, 2]},
      {name: 'App', attributeAccess: 2}
    ]) {
      await rejectsTypeError(() => diem.identityOperation({
        operation: 'create', kind: 'application', domain: 'badapp.example.org',
        now: base.now, application: badShape
      }, appSigner));
    }
    for(const badApp of [
      {name: ''},
      {name: 'x'.repeat(257)},
      {name: 'App', downloadURL: 'http://app.example.org/'},
      {name: 'App', bot: {id: 'zz'.repeat(32), dc: botDCHex}},
      {name: 'App', bot: {id: botIDHex.toUpperCase(), dc: botDCHex}},
      {name: 'App', bot: {id: '11'.repeat(31), dc: botDCHex}},
      {name: 'App', oauth: {publicClient: true, redirectURIs: []}},
      {name: 'App', oauth: {publicClient: true, redirectURIs: ['https://a.example/cb?code=1']}},
      {name: 'App', oauth: {publicClient: true, redirectURIs: ['https://a.example/cb', 'https://a.example/cb']}},
      {name: 'App', oauth: {publicClient: false, redirectURIs: ['https://a.example/cb'], clientKeys: [{keyID: 'k', algorithm: 'RS256', publicKey: key97}]}},
      {name: 'App', oauth: {publicClient: false, redirectURIs: ['https://a.example/cb'], clientKeys: [{keyID: 'k', algorithm: 'ES384', publicKey: key65}]}},
      {name: 'App', oauth: {publicClient: false, redirectURIs: ['https://a.example/cb'], clientKeys: [{keyID: 'k', algorithm: 'ES384', publicKey: new Uint8Array(97)}]}},
      {name: 'App', push: {credentialsURL: 'http://push.example.org/creds'}},
      {name: 'App', push: {credentialsURL: 'https://push.example.org/creds', webPush: {proxyURL: 'https://push.example.org/web', vapidPublicKey: key32}}},
      {name: 'App', versions: ['2', '2']},
      {name: 'App', versions: ['3', '1']},
      {name: 'App', versions: ['-0']},
      {name: 'App', versions: ['01']},
      {name: 'App', versions: ['+1']},
      {name: 'App', versions: ['9223372036854775808']},
      {name: 'App', versions: Array.from({length: 257}, (_, i) => String(i))},
      {name: 'App', attributeAccess: ''},
      {name: 'App', attributeAccess: 'write'}
    ]) {
      await rejectsWith(() => diem.identityOperation({
        operation: 'create', kind: 'application', domain: 'badapp.example.org',
        now: base.now, application: badApp
      }, appSigner), 'invalidProfile');
    }
  }

  // `create` with caller-supplied fields keeps the content, re-stamping only the home expiry.
  {
    const signer = await backend();
    const home = {0: bytes(dc), 1: 7, 2: 1, 3: 4242};
    const given = {9: ['moved.example.org', 'other.example.org'], 'com.blahim': {0: 1, 1: home}};
    const request = {...base, kind: 'user', domain: 'moved.example.org', fields: encode(given)};
    const adopted = await diem.identityOperation(request, signer);
    const map = blah(adopted.profile);
    check(map[1][1] === 7 && map[1][3] === 4242 && map[1][2] === base.now + 180 * 86400, 'Create adopts supplied home');
    check(adopted.domains.join() === 'moved.example.org,other.example.org' && adopted.account === '4242', 'Create adopts supplied domains');
    for(const kind of ['channel', 'community']) await rejects(() => diem.identityOperation({...request, kind}, signer));
    await rejects(() => diem.identityOperation({...request, domain: 'unlisted.example.org'}, signer));
  }

  // DC setup data: domains (9) and Blah's map, which a DC profile signs as given.
  const dcData = encode({9: ['dc.example.org'], 'com.blahim': {0: 5, 2: [{0: 'dc.example.org', 1: 443, 2: true, 3: 1, 4: '/apiws'}],
    3: [{0: 'dc.example.org', 1: 8443, 2: true, 3: 0, 4: null}], 4: 'transport-public-key', 5: 1}});
  // P-384 devices: equal certificate sizes for the byte-bound fixture below.
  const p384 = async() => {
    const pair = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-384'}, false, ['sign']);
    return {privateKey: pair.privateKey, publicKey: bytes(await crypto.subtle.exportKey('raw', pair.publicKey))};
  };
  const deviceKey = device => bytes(encode({0: 'Diem/key', 1: 3, 2: 2, 3: {65: 2, 97: 7, 1952: 5}[device.publicKey.length], 4: device.publicKey}));
  // The DC's operator: Alice's seed with a P-384 setup device.
  const operatorDevice = await p384(), operator = signers(alice.identity, operatorDevice);
  const input = {data: dcData, profile: null, seed: alice.seed, device: operatorDevice, now: base.now};
  const created = await diem.dcSetup(input);
  check(blah(created.profile)[0] === 5 && created.devices.length === 1, 'DC creation without a server device');
  const dcRequest = {...base, kind: 'user', domain: 'dc.example.org', dcDomain: 'dc.example.org',
    dc: fromHex(created.id), profile: created.profile};
  const operateDC = (operation, extra = {}) => diem.identityOperation({...dcRequest, operation, ...extra}, operator);
  const account = await operateDC('inspect');
  check(account.account === '777000' && account.id === created.id, 'DC is a fixed user account');
  await operateDC('inspect', {kind: 'dc'});
  const dcInvocation = encode({0: 4, 1: 1, 2: dcRequest.domain, 3: nonce, 4: expires,
    5: fromHex(created.id), 6: keyID, 7: sessionID});
  const dcQuery = bytes([1, 2, 3, 4]);
  await verify(await operateDC('prove', {challengeKind: 'invocation', challenge: dcInvocation,
    approvedChallenge: dcInvocation, expiresAt: expires, keyID: String(keyID), sessionID: String(sessionID),
    query: dcQuery}), operator, encode({0: 5, 1: 1, 2: bytes(dcInvocation), 3: 1,
    4: new Uint8Array(await crypto.subtle.digest('SHA-512', dcQuery))}));
  const dcRenewed = await operateDC('renew', {now: base.now + 10});
  check(blah(dcRenewed.profile)[0] === 5 && dcRenewed.account === '777000', 'User renewal preserves DC kind');
  await rejects(() => operateDC('account', {account: '1000000'}));
  check((await operateDC('inspect', {dc: base.dc})).namespace === '', 'DC inspected away from itself');
  await rejects(() => operateDC('home', {dc: base.dc}));
  await rejects(() => operateDC('prove', {dc: base.dc, challengeKind: 'invocation', challenge: dcInvocation,
    approvedChallenge: dcInvocation, expiresAt: expires, keyID: String(keyID), sessionID: String(sessionID), query: dcQuery}));
  check(created.expiresAt === base.now + 90 * 86400, 'Default 90-day DC profile');
  check(created.devices.every(device => device.notBefore === base.now && device.expiresAt === base.now + 90 * 86400), 'Default 90-day DC certificate');
  const discovered = await diem.verifyDCProfile('dc.example.org', created.profile, base.now, {verify: alice.verify});
  const publicDC = await publicInfo(created.profile);
  check(publicDC.kind === 'dc' && publicDC.id === created.id && publicDC.home.dc === created.id &&
    publicDC.home.account === '777000' && publicDC.home.epoch === '1', 'Public DC self-hosting');
  check((await publicInfo(created.profile, created.expiresAt)).lapsed, 'Lapsed public DC verifies');
  await rejectsWith(() => diem.verifyProfile(created.profile, base.now, {verify: async() => false}), 'invalidSignature');
  for(const now of [-1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
    await rejectsWith(() => publicInfo(created.profile, now), 'Invalid profile verification request');
  }
  for(const profile of [[], [256], [-1], [1.5], new Array(10), new Uint8Array(262_145)]) {
    await rejects(() => publicInfo(profile));
  }
  await rejectsWith(() => diem.verifyProfile(created.profile, base.now, {}), 'Invalid profile verification request');
  // BridgeJS preserves backend exceptions, whose stack formatting differs by browser.
  await rejects(() => diem.verifyProfile(created.profile, base.now, {verify: async() => { throw new Error('Verifier refused'); }}));
  const concurrent = await Promise.allSettled([publicInfo(created.profile),
    diem.verifyProfile(first.profile, base.now, {verify: async() => false}), publicInfo(first.profile)]);
  check(concurrent[0].status === 'fulfilled' && concurrent[1].status === 'rejected' &&
    concurrent[2].status === 'fulfilled', 'Public verification callbacks stay per operation');
  check(discovered.id === created.id && discovered.namespaceGeneration === '1', 'Verified DC identity and namespace');
  check(discovered.endpoints[0].path === '/apiws' && discovered.endpoints[0].transport === 'webSocket', 'Verified DC endpoints');
  for(const [domain, profile, now] of [
    ['other.example.org', created.profile, base.now],
    ['dc.example.org', first.profile, base.now],
    ['dc.example.org', created.profile, base.now - 1],
    ['dc.example.org', created.profile, created.expiresAt]
  ]) await rejects(() => diem.verifyDCProfile(domain, profile, now, {verify: alice.verify}));
  await rejects(() => diem.verifyDCProfile('dc.example.org', created.profile, base.now, {verify: async() => false}));
  const changed = [...created.profile]; changed[changed.length - 1] ^= 1;
  await rejects(() => diem.verifyDCProfile('dc.example.org', changed, base.now, {verify: alice.verify}));
  const renewed = await diem.dcSetup({...input, profile: created.profile, now: base.now + 91 * 86400,
    profileLifetime: 45 * 86400, deviceLifetime: 120 * 86400});
  check(renewed.id === created.id && renewed.expiresAt > created.expiresAt && renewed.devices.length === 1, 'Expired DC recovery');
  const freshDevice = await p384();
  const fresh = await diem.dcSetup({...input, device: freshDevice, profile: created.profile,
    now: base.now + 10, removeDevices: [fromHex(created.devices[0].id)]});
  check(fresh.devices.length === 1 && fresh.devices[0].id !== created.devices[0].id && fresh.id === created.id,
    'DC renewal enrolls a fresh device and prunes stale setup authority');
  check(content(fresh.profile)[3] === content(created.profile)[3] + 1 &&
    content(fresh.profile)[5] === content(created.profile)[5] + 1 &&
    equal(content(fresh.profile)[6], new Uint8Array(await crypto.subtle.digest('SHA-256', decode(decode(created.profile)[4])[0]))),
    'DC revocation advances generation and preserves the revision chain');
  const full = decode(created.profile), template = decode(decode(full[3][0])[0]);
  // One capacity fixture, rather than publishing every intermediate device count. Under an
  // ML-DSA-87 identity Diem's 262,144-byte record bound, not the nominal 128 devices, limits
  // a profile: it holds about 53 P-384 devices.
  let fullProfile = encode(full);
  for(;;) {
    const message = bytes(encode({...template, 4: deviceKey(await p384())}));
    full[3].push(bytes(encode({0: message, 1: await alice.sign('identity', message)})));
    const next = encode(full);
    if(next.length > 262_144) { full[3].pop(); break; }
    fullProfile = next;
  }
  check(full[3].length > 45 && full[3].length < 128, 'An ML-DSA-87 profile is bounded by bytes');
  await publicInfo(fullProfile);
  const atCapacity = await diem.dcSetup({...input, profile: fullProfile, device: freshDevice,
    now: base.now + 10, removeDevices: [fromHex(created.devices[0].id)]});
  check(atCapacity.devices.length === full[3].length && atCapacity.devices.some(device => device.current) &&
    !atCapacity.devices.some(device => device.id === created.devices[0].id), 'DC renewal prunes before adding at the byte bound');
  check(content(atCapacity.profile)[3] === 2 && content(atCapacity.profile)[5] === 2 &&
    equal(content(atCapacity.profile)[6], content(fresh.profile)[6]), 'Capacity renewal preserves generation and revision chain');
  await publicInfo(atCapacity.profile, base.now + 10);
  const freshID = new Uint8Array(await crypto.subtle.digest('SHA-256', deviceKey(freshDevice)));
  await rejectsWith(() => diem.dcSetup({...input, profile: fullProfile, device: freshDevice,
    removeDevices: [freshID]}), 'identityMismatch');
  // Diem refuses to sign a record over its 262,144-byte bound, so a renewal that would
  // outgrow it without pruning fails instead of producing a profile no verifier accepts.
  await rejectsWith(() => diem.dcSetup({...input, profile: fullProfile, device: freshDevice}),
    'invalidEncoding');
  check(equal(encode(fields(renewed.profile)), dcData), 'DC fields survive renewal');
  check(renewed.expiresAt === base.now + (91 + 45) * 86400, 'Chosen DC profile lifetime');
  check(renewed.devices[0].expiresAt === base.now + (91 + 120) * 86400, 'Chosen DC certificate lifetime');
  // Media endpoints (key 7): an optional input on creation and renewal, never dropped silently.
  {
    const later = base.now + 10;
    const media = async profile => JSON.stringify((await diem.verifyDCProfile('dc.example.org', profile, later,
      {verify: alice.verify})).mediaEndpoints.map(({host, port, tls, transport, path}) => [host, port, tls, transport, path ?? null]));
    check(await media(created.profile) === '[]' && !(7 in blah(created.profile)), 'A DC without media endpoints has no key 7');
    const webSocket = {host: 'media.example.org', port: 443, tls: true, transport: 'webSocket', path: '/apiws'};
    const tcp = {host: 'media.example.org', port: 443, tls: false, transport: 'tcp'};
    const both = JSON.stringify([['media.example.org', 443, true, 'webSocket', '/apiws'], ['media.example.org', 443, false, 'tcp', null]]);
    const listed = await diem.dcSetup({...input, mediaEndpoints: [webSocket, tcp]});
    check(await media(listed.profile) === both, 'DC creation lists media endpoints');
    const {7: _, ...rest} = blah(listed.profile);
    check(equal(encode(rest), encode(blah(created.profile))), 'Media endpoints leave the other fields unchanged');
    // Setup data without key 7, as an older server sends it, keeps the profile's.
    const again = {...input, profile: listed.profile, now: later};
    check(await media((await diem.dcSetup(again)).profile) === both, 'DC renewal keeps media endpoints');
    check(await media((await diem.dcSetup({...again, mediaEndpoints: null})).profile) === both, 'Null keeps media endpoints');
    const operated = await diem.identityOperation({...dcRequest, operation: 'renew', profile: listed.profile, now: later}, operator);
    check(await media(operated.profile) === both, 'User renewal keeps media endpoints');
    const verified = (await diem.verifyDCProfile('dc.example.org', listed.profile, later, {verify: alice.verify})).mediaEndpoints;
    check(await media((await diem.dcSetup({...input, now: later, profile: created.profile, mediaEndpoints: verified})).profile) === both,
      'DC renewal adds media endpoints as verified');
    const removed = await diem.dcSetup({...again, mediaEndpoints: []});
    check(!(7 in blah(removed.profile)), 'An empty list removes media endpoints');
    // Setup data's own key 7 replaces the profile's; the input replaces both.
    const data = encode({9: ['dc.example.org'], 'com.blahim': {...blah(created.profile),
      7: [{0: 'files.example.org', 1: 8443, 2: true, 3: 0, 4: null}]}});
    const fromData = JSON.stringify([['files.example.org', 8443, true, 'tcp', null]]);
    check(await media((await diem.dcSetup({...input, data, now: later})).profile) === fromData &&
      await media((await diem.dcSetup({...again, data})).profile) === fromData, 'Setup data lists media endpoints');
    check(await media((await diem.dcSetup({...again, data, mediaEndpoints: [webSocket, tcp]})).profile) === both,
      'The input replaces the setup data\'s media endpoints');
    const eight = Array.from({length: 8}, (_, index) => ({...tcp, host: `media${index}.example.org`}));
    check(JSON.parse(await media((await diem.dcSetup({...input, now: later, mediaEndpoints: eight})).profile)).length === 8, 'Eight media endpoints');
    for(const mediaEndpoints of [[tcp, tcp], [{...tcp, host: ''}], [{...tcp, port: 0}], [{...tcp, port: 65_536}],
      [{...tcp, path: '/apiws'}], [{...webSocket, path: null}]]) {
      await rejectsWith(() => diem.dcSetup({...input, mediaEndpoints}), 'invalidProfile');
    }
    for(const mediaEndpoints of [[...eight, tcp], {}, [null], [{...tcp, port: '443'}], [{...tcp, tls: 1}],
      [{...tcp, transport: 'http'}], [{...webSocket, path: 1}]]) {
      await rejectsWith(() => diem.dcSetup({...input, mediaEndpoints}), 'Invalid media');
    }
    await rejects(() => diem.dcSetup({...input, data: encode({9: ['dc.example.org'],
      'com.blahim': {...blah(created.profile), 7: []}})}));
  }
  for(const lifetimes of [
    {profileLifetime: 0}, {deviceLifetime: 0}, {profileLifetime: -1}, {deviceLifetime: 1.5},
    {profileLifetime: 121 * 86400, deviceLifetime: 120 * 86400},
    {deviceLifetime: Number.MAX_SAFE_INTEGER}
  ]) await rejects(() => diem.dcSetup({...input, ...lifetimes}));
  await rejects(() => diem.dcSetup({...input, profile: first.profile}));
  await rejects(() => diem.dcSetup({...input, data: encode(fields(first.profile))}));
  await rejects(() => diem.dcSetup({...input, data: encode({...fields(created.profile), 10: null})}));
  // Callers author only domains and application fields; the old integer layout is refused.
  await rejects(() => diem.dcSetup({...input, data: encode({9: ['dc.example.org'], 16: 5, 20: 'transport-public-key', 21: 1})}));
  await rejects(() => diem.dcSetup({...input, data: new Array(10)}));
  await rejects(() => diem.dcSetup({...input, now: 1.5}));
  const wrongSigner = await backend();
  await rejects(() => diem.dcSetup({...input, seed: wrongSigner.seed, profile: created.profile}));
  const corrupt = [...created.profile]; corrupt[corrupt.length - 1] ^= 1;
  await rejects(() => diem.dcSetup({...input, profile: corrupt}));
}
