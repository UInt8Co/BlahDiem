import {decode} from './cbor.js';

// Fixed, public test keys at the WebCrypto boundary; production session internals stay opaque.
// The link worker draws two 32-byte random values: the X-Wing recipient seed (through
// @noble/post-quantum) and the code secret. The native fixture uses its code secret as the
// X-Wing seed too, so every 32-byte draw returns it. The joining device is the fixture's
// P-384 key: ML-DSA-65 generation is refused, so Diem falls back to P-384 in every browser.
export async function installFixtureCrypto(vector) {
  const url = value => btoa(String.fromCharCode(...value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const secret = decode(vector.code)[3];
  if(decode(decode(vector.request)[3])[3] !== 6 || secret.length !== 32 ||
    secret.some((byte, i) => byte !== vector.recipientSecret[i])) {
    throw new Error('Native fixture must use an X-Wing recipient seeded with its code secret');
  }
  const signingPoint = decode(decode(vector.request)[2])[4];
  const signingPrivateKey = await crypto.subtle.importKey('jwk', {
    kty: 'EC', crv: 'P-384', x: url(signingPoint.slice(1, 49)), y: url(signingPoint.slice(49)), d: url(vector.deviceSecret)
  }, {name: 'ECDSA', namedCurve: 'P-384'}, false, ['sign']);
  const signingPublicKey = await crypto.subtle.importKey('raw', signingPoint,
    {name: 'ECDSA', namedCurve: 'P-384'}, true, []);
  const generateKey = SubtleCrypto.prototype.generateKey;
  SubtleCrypto.prototype.generateKey = function(algorithm, ...args) {
    if(algorithm.name === 'ML-DSA-65') return Promise.reject(new DOMException('Fixture device is P-384', 'NotSupportedError'));
    if(algorithm.name === 'ECDSA') return Promise.resolve({privateKey: signingPrivateKey, publicKey: signingPublicKey});
    return generateKey.call(this, algorithm, ...args);
  };
  const getRandomValues = Crypto.prototype.getRandomValues;
  Crypto.prototype.getRandomValues = function(array) {
    if(array.byteLength === 32) { new Uint8Array(array.buffer, array.byteOffset, 32).set(secret); return array; }
    return getRandomValues.call(this, array);
  };
  return () => {
    SubtleCrypto.prototype.generateKey = generateKey;
    Crypto.prototype.getRandomValues = getRandomValues;
  };
}
