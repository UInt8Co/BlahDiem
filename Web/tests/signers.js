const P256_N = new Uint8Array([
  0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
]);
const P256_HALF_N = new Uint8Array([
  0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8
]);
const isZero32 = (b, o) => { let a = 0; for(let i = 0; i < 32; i++) a |= b[o + i]; return a === 0; };
const compare32 = (b, o, t) => { for(let i = 0; i < 32; i++) if(b[o + i] !== t[i]) return b[o + i] - t[i]; return 0; };
const isLowSP256 = s => s.length === 64 && !isZero32(s, 0) && compare32(s, 0, P256_N) < 0 &&
  !isZero32(s, 32) && compare32(s, 32, P256_HALF_N) <= 0;
// (r, n - s): the other of a P-256 signature's two valid forms.
export const twinP256 = raw => {
  const s = new Uint8Array(raw);
  let borrow = 0;
  for(let i = 31; i >= 0; i--) { const d = P256_N[i] - s[32 + i] - borrow; s[32 + i] = d & 0xff; borrow = d < 0 ? 1 : 0; }
  return s;
};
export const normalizeP256 = raw => {
  const s = new Uint8Array(raw);
  return s.length === 64 && compare32(s, 32, P256_HALF_N) > 0 ? twinP256(s) : s;
};

export async function verify(key, message, signature) {
  const sig = new Uint8Array(signature);
  if(key.length !== 32 && !isLowSP256(sig)) return false;
  const algorithm = key.length === 32 ? 'Ed25519' : {name: 'ECDSA', namedCurve: 'P-256'};
  const publicKey = await crypto.subtle.importKey('raw', new Uint8Array(key), algorithm, false, ['verify']);
  return crypto.subtle.verify(key.length === 32 ? 'Ed25519' : {name: 'ECDSA', hash: 'SHA-256'},
    publicKey, sig, new Uint8Array(message));
}

export function signers(identity, device) {
  return {
    random: n => crypto.getRandomValues(new Uint8Array(n)),
    publicKey: role => role === 'identity' ? identity?.publicKey.slice(-32) ?? new Uint8Array() : device.publicKey,
    sign: async(role, bytes) => {
      const sig = new Uint8Array(await crypto.subtle.sign(
        role === 'identity' ? 'Ed25519' : {name: 'ECDSA', hash: 'SHA-256'},
        role === 'identity' ? identity.signer : device.privateKey, new Uint8Array(bytes)));
      return role === 'identity' ? sig : normalizeP256(sig);
    },
    verify
  };
}

export async function backend(diem) {
  const seed = diem.seeds.generate().entropy;
  const identity = await diem.seeds.identity(seed);
  const device = await diem.deviceKeys.generate();
  return {...signers(identity, device), seed, identity, device};
}
