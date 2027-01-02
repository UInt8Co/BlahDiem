// BridgeJS generates both sides of the ABI; this adapter only normalizes JS inputs.
// Diem's client (seeds, device keys, hosting, device linking) comes from the pinned diem
// checkout; Blah adds its operations and its device-link protocol.
import {init} from './.build-embedded/plugins/PackageToJS/outputs/Package/index.js';
import {diemClient} from './.build-embedded/checkouts/diem/Web/client.js';
import {bytes, idBytes, validTime} from './.build-embedded/checkouts/diem/Web/bytes.js';
import {signingBackend} from './.build-embedded/checkouts/diem/Web/crypto-support.js';
import {blahLinkProtocol} from './device-link-protocol.js';

const operations = new Set(['create', 'enroll', 'inspect', 'renew', 'update', 'account', 'home', 'domains', 'addDevice', 'removeDevice', 'prove', 'succeed', 'repoint']);
const kinds = new Set(['user', 'channel', 'community', 'bot', 'stickerSet', 'dc', 'application']);
const challengeKinds = new Set(['invocation', 'login', 'oauthConsent', 'accountLink', 'dcAdmin']);
const optional = ['dc', 'dcDomain', 'generation', 'account', 'device', 'challenge', 'query', 'keyID', 'sessionID', 'expiresAt', 'challengeKind', 'approvedChallenge', 'domains', 'fields', 'actorProfile', 'dcProfile', 'application', 'recommendedTraits'];

function plainObject(value, name) {
  if(typeof value !== 'object' || value === null || Array.isArray(value)) throw new TypeError(`Invalid ${name}`);
  return value;
}

function normalizeApplication(value) {
  if(value == null) return null;
  const app = plainObject(value, 'application');
  if(typeof app.name !== 'string') throw new TypeError('Invalid application name');
  const downloadURL = app.downloadURL ?? null;
  if(downloadURL !== null && typeof downloadURL !== 'string') throw new TypeError('Invalid application downloadURL');
  let bot = null;
  if(app.bot != null) {
    const b = plainObject(app.bot, 'application bot');
    if(typeof b.id !== 'string' || typeof b.dc !== 'string') throw new TypeError('Invalid application bot');
    bot = {id: b.id, dc: b.dc};
  }
  let oauth = null;
  if(app.oauth != null) {
    const o = plainObject(app.oauth, 'application oauth');
    if(typeof o.publicClient !== 'boolean' || !Array.isArray(o.redirectURIs) || o.redirectURIs.length > 64 ||
      o.redirectURIs.some(uri => typeof uri !== 'string')) throw new TypeError('Invalid application oauth');
    const rawKeys = o.clientKeys ?? [];
    if(!Array.isArray(rawKeys) || rawKeys.length > 32) throw new TypeError('Invalid application clientKeys');
    const clientKeys = rawKeys.map(entry => {
      const key = plainObject(entry, 'application clientKey');
      if(typeof key.keyID !== 'string' || typeof key.algorithm !== 'string') throw new TypeError('Invalid application clientKey');
      return {keyID: key.keyID, algorithm: key.algorithm, publicKey: bytes(key.publicKey, 'client key', 256)};
    });
    oauth = {publicClient: o.publicClient, redirectURIs: [...o.redirectURIs], clientKeys};
  }
  let push = null;
  if(app.push != null) {
    const p = plainObject(app.push, 'application push');
    if(typeof p.credentialsURL !== 'string') throw new TypeError('Invalid application push');
    let apns = null;
    if(p.apns != null) {
      const a = plainObject(p.apns, 'application apns');
      if(typeof a.topic !== 'string' || typeof a.productionURL !== 'string' || typeof a.sandboxURL !== 'string') {
        throw new TypeError('Invalid application apns');
      }
      apns = {topic: a.topic, productionURL: a.productionURL, sandboxURL: a.sandboxURL};
    }
    let webPush = null;
    if(p.webPush != null) {
      const w = plainObject(p.webPush, 'application webPush');
      if(typeof w.proxyURL !== 'string') throw new TypeError('Invalid application webPush');
      webPush = {proxyURL: w.proxyURL, vapidPublicKey: bytes(w.vapidPublicKey, 'VAPID public key', 256)};
    }
    push = {credentialsURL: p.credentialsURL, apns, webPush};
  }
  let versions = null;
  if(app.versions != null) {
    if(!Array.isArray(app.versions) || app.versions.length > 512 || app.versions.some(version => typeof version !== 'string')) {
      throw new TypeError('Invalid application versions');
    }
    versions = [...app.versions];
  }
  const attributeAccess = app.attributeAccess ?? null;
  if(attributeAccess !== null && typeof attributeAccess !== 'string') throw new TypeError('Invalid application attributeAccess');
  return {name: app.name, downloadURL, bot, oauth, push, versions, attributeAccess};
}

/** A DC's media endpoints: null keeps the current ones, an empty list removes them. */
function normalizeMediaEndpoints(value) {
  if(value == null) return null;
  if(!Array.isArray(value) || value.length > 8) throw new TypeError('Invalid mediaEndpoints');
  return value.map(entry => {
    const {host, port, tls, transport, path = null} = plainObject(entry, 'media endpoint');
    if(typeof host !== 'string' || !Number.isInteger(port) || typeof tls !== 'boolean' ||
      (transport !== 'tcp' && transport !== 'webSocket') || (path !== null && typeof path !== 'string')) {
      throw new TypeError('Invalid media endpoint');
    }
    return {host, port, tls, transport, path};
  });
}

function backend(crypto) {
  for(const name of ['random', 'publicKey', 'sign', 'verify']) {
    if(typeof crypto?.[name] !== 'function') throw new TypeError(`Missing crypto.${name}`);
  }
  return crypto;
}

/** Works in Window, DedicatedWorker and SharedWorker; no DOM or global callbacks. */
export async function createDiem(wasmURL = new URL('./diem.wasm', import.meta.url)) {
  const {exports} = await init({module: fetch(wasmURL), getImports: () => ({})});
  const diem = diemClient(exports, wasmURL, {deviceLinkProtocol: blahLinkProtocol});
  return {
    ...diem,
    async identityOperation(input, crypto) {
      const isApplication = input?.kind === 'application';
      if(!operations.has(input?.operation) || !kinds.has(input.kind) || typeof input.domain !== 'string' || input.domain.length > 253 ||
        ((!isApplication || input.dcDomain != null) && (typeof input.dcDomain !== 'string' || input.dcDomain.length > 253)) ||
        ((!isApplication || input.generation != null) && (typeof input.generation !== 'string' || !/^[1-9][0-9]{0,19}$/.test(input.generation))) ||
        !validTime(input.now)) throw new TypeError('Invalid identity request');
      const request = {...input, profileLifetime: input.profileLifetime ?? 180 * 86400,
        deviceLifetime: input.deviceLifetime ?? 180 * 86400};
      if(request.operation === 'create' && request.profile == null) request.profile = [];
      for(const name of optional) request[name] ??= null;
      if(!isApplication && request.dc === null) throw new TypeError('Invalid home identity');
      for(const name of ['dc', 'profile', 'device', 'challenge', 'query', 'approvedChallenge', 'fields', 'actorProfile', 'dcProfile']) {
        if(request[name] === null && optional.includes(name)) continue;
        // A DC administration challenge can carry a 128 KiB document; profiles, their fields
        // and queries take Diem's record limit.
        request[name] = bytes(request[name], name, name === 'challenge' || name === 'approvedChallenge' ? 140_000 : undefined);
      }
      if(request.dc !== null && request.dc.length !== 32) throw new TypeError('Invalid home identity');
      request.application = normalizeApplication(request.application);
      if(request.recommendedTraits !== null) {
        if(!Array.isArray(request.recommendedTraits) || request.recommendedTraits.length > 16 ||
          request.recommendedTraits.some(value => typeof value !== 'string' || value.length > 64)) {
          throw new TypeError('Invalid recommendedTraits');
        }
        request.recommendedTraits = [...request.recommendedTraits];
      }
      for(const name of ['keyID', 'sessionID', 'account']) {
        if(request[name] !== null && (typeof request[name] !== 'string' || !/^[0-9]{1,20}$/.test(request[name]))) {
          throw new TypeError(`Invalid ${name}`);
        }
      }
      if(request.expiresAt !== null && !validTime(request.expiresAt)) {
        throw new TypeError('Invalid challenge expiration');
      }
      if(request.operation === 'prove' && !challengeKinds.has(request.challengeKind)) {
        throw new TypeError('Invalid challenge kind');
      }
      for(const field of ['domains']) {
        if(request[field] !== null && (!Array.isArray(request[field]) || request[field].length > 16 ||
          request[field].some(value => typeof value !== 'string' || value.length > 253))) {
          throw new TypeError('Invalid profile domains');
        }
      }
      return exports.identityOperation(request, backend(crypto));
    },
    async dcSetup(input) {
      if(!validTime(input?.now) || (input.succeed != null && typeof input.succeed !== 'boolean') ||
        (input.succeed && input.profile == null)) throw new TypeError('Invalid DC setup request');
      const profile = input.profile == null ? null : bytes(input.profile, 'profile');
      const mediaEndpoints = normalizeMediaEndpoints(input.mediaEndpoints);
      // An existing DC keeps the identity its seed restores (Ed25519) until it succeeds to
      // the seed's ML-DSA-87 identity; a new one is ML-DSA-87.
      const existing = profile && (await exports.verifyProfile(profile, input.now, {verify: diem.verify})).identityKey;
      let identity, succession = null;
      if(input.succeed) ({record: succession, successor: identity} = await diem.seeds.succession(input.seed, existing));
      else identity = await diem.seeds.identity(input.seed, existing || undefined);
      try {
        return await exports.dcSetup({data: bytes(input.data, 'data'), profile, now: input.now,
          profileLifetime: input.profileLifetime ?? 90 * 86400,
          deviceLifetime: input.deviceLifetime ?? 90 * 86400,
          removeDevices: (input.removeDevices ?? []).map(value => bytes(value, 'device ID', 32)),
          succession: succession && Array.from(succession), mediaEndpoints},
          signingBackend(identity, input.device));
      } finally { identity.signer.destroy?.(); }
    },
    async verifyProfile(encoding, now, crypto) {
      if(!validTime(now) || typeof crypto?.verify !== 'function') {
        throw new TypeError('Invalid profile verification request');
      }
      return exports.verifyProfile(bytes(encoding, 'profile'), now, crypto);
    },
    async verifyDCProfile(domain, encoding, now, crypto, pinned) {
      if(typeof domain !== 'string' || domain.length > 253 || !validTime(now) || typeof crypto?.verify !== 'function') {
        throw new TypeError('Invalid DC discovery request');
      }
      return exports.verifyDCProfile(domain, bytes(encoding, 'profile'), now, crypto,
        pinned == null ? null : idBytes(pinned, 'pinned DC identity'));
    },
    applicationWirePair(source) {
      const id = typeof source === 'string' ? source : source?.kind === 'application' ? source.id : null;
      if(typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id)) throw new TypeError('Invalid application identity');
      return exports.applicationWirePair(Array.from(id.match(/../g), pair => parseInt(pair, 16)));
    },
    inspectChallenge(kind, encoding) {
      if(!challengeKinds.has(kind)) throw new TypeError('Invalid challenge kind');
      return exports.inspectChallenge(kind, bytes(encoding, 'challenge', 140_000));
    }
  };
}
