import { randomBytes, webcrypto } from 'node:crypto';

const pair = await webcrypto.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' },
  true,
  ['sign', 'verify']
);
const publicJwk = await webcrypto.subtle.exportKey('jwk', pair.publicKey);
const privateJwk = await webcrypto.subtle.exportKey('jwk', pair.privateKey);
const publicBytes = new Uint8Array(65);
publicBytes[0] = 4;
publicBytes.set(decode(publicJwk.x), 1);
publicBytes.set(decode(publicJwk.y), 33);

console.log(`VAPID_PUBLIC_KEY=${encode(publicBytes)}`);
console.log(`VAPID_PRIVATE_KEY=${privateJwk.d}`);
console.log(`API_TOKEN=${encode(randomBytes(32))}`);

function decode(value) {
  const binary = Buffer.from(value.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  return new Uint8Array(binary);
}

function encode(value) {
  return Buffer.from(value).toString('base64url');
}
