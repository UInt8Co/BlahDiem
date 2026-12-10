// Independent ECDSA low-S rules: orders and their halves, big-endian.
const fromHex = text => new Uint8Array(text.match(/../g).map(pair => parseInt(pair, 16)));
const curves = {
  65: {size: 32, hash: 'SHA-256', namedCurve: 'P-256',
    n: fromHex('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'),
    half: fromHex('7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8')},
  97: {size: 48, hash: 'SHA-384', namedCurve: 'P-384',
    n: fromHex('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973'),
    half: fromHex('7fffffffffffffffffffffffffffffffffffffffffffffffe3b1a6c0fa1b96efac0d06d9245853bd76760cb5666294b9')}
};
const curveNamed = name => Object.values(curves).find(curve => curve.namedCurve === name);
const isZero = (b, o, size) => b.subarray(o, o + size).every(byte => byte === 0);
const compare = (b, o, t) => { for(let i = 0; i < t.length; i++) if(b[o + i] !== t[i]) return b[o + i] - t[i]; return 0; };
const isLowS = (curve, s) => s.length === 2 * curve.size && !isZero(s, 0, curve.size) &&
  compare(s, 0, curve.n) < 0 && !isZero(s, curve.size, curve.size) && compare(s, curve.size, curve.half) <= 0;
// (r, n - s): the other of an ECDSA signature's two valid forms.
const twin = (curve, raw) => {
  const s = new Uint8Array(raw), size = curve.size;
  let borrow = 0;
  for(let i = size - 1; i >= 0; i--) { const d = curve.n[i] - s[size + i] - borrow; s[size + i] = d & 0xff; borrow = d < 0 ? 1 : 0; }
  return s;
};
const normalize = (curve, raw) => {
  const s = new Uint8Array(raw);
  return s.length === 2 * curve.size && compare(s, curve.size, curve.half) > 0 ? twin(curve, s) : s;
};
export const twinP256 = raw => twin(curves[65], raw);
export const normalizeP256 = raw => normalize(curves[65], raw);
export const normalizeP384 = raw => normalize(curves[97], raw);

// ML-DSA needs the runtime's `diem.verify`; `backend(diem)` installs it.
let mlDSA = async() => { throw new Error('No ML-DSA verifier installed'); };

/** Independent Ed25519, P-256 and P-384 verification (low-S only); ML-DSA-65 and ML-DSA-87
 * through Diem. */
export async function verify(key, message, signature) {
  const sig = new Uint8Array(signature), raw = new Uint8Array(key), curve = curves[raw.length];
  if(raw.length === 1952 || raw.length === 2592) return mlDSA(raw, message, sig);
  if(raw.length === 32) {
    const publicKey = await crypto.subtle.importKey('raw', raw, 'Ed25519', false, ['verify']);
    return crypto.subtle.verify('Ed25519', publicKey, sig, new Uint8Array(message));
  }
  if(!curve || !isLowS(curve, sig)) return false;
  const publicKey = await crypto.subtle.importKey('raw', raw, {name: 'ECDSA', namedCurve: curve.namedCurve}, false, ['verify']);
  return crypto.subtle.verify({name: 'ECDSA', hash: curve.hash}, publicKey, sig, new Uint8Array(message));
}

/** Signs with any Diem CryptoKey or a seed identity's software signer. */
export async function sign(key, message) {
  const data = new Uint8Array(message);
  if(!(key instanceof CryptoKey)) return new Uint8Array(await key.sign(data));
  const {name, namedCurve} = key.algorithm;
  if(name !== 'ECDSA') return new Uint8Array(await crypto.subtle.sign(name, key, data));
  const curve = curveNamed(namedCurve);
  return normalize(curve, await crypto.subtle.sign({name, hash: curve.hash}, key, data));
}

const keyLength = {1: 32, 5: 1952, 8: 2592};
/** The raw key of a Diem identity encoding (Ed25519, ML-DSA-65 or ML-DSA-87). */
export const rawIdentityKey = encoding => encoding.slice(-keyLength[encoding[16]]);

export function signers(identity, device) {
  return {
    random: n => crypto.getRandomValues(new Uint8Array(n)),
    publicKey: role => role === 'identity' ? (identity ? rawIdentityKey(identity.publicKey) : new Uint8Array()) : device.publicKey,
    sign: (role, bytes) => sign(role === 'identity' ? identity.signer : device.privateKey, bytes),
    verify
  };
}

/** A seed-derived ML-DSA-87 identity with one generated (ML-DSA-65 or P-384) device. */
export async function backend(diem) {
  mlDSA = diem.verify;
  const seed = diem.seeds.generate().entropy;
  const identity = await diem.seeds.identity(seed);
  const device = await diem.deviceKeys.generate();
  return {...signers(identity, device), seed, identity, device};
}
