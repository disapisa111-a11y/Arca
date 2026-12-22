import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import worker from './worker.mjs';
import { sendDueReminders } from './worker.mjs';

const origin = 'https://disapisa111-a11y.github.io';
const env = () => ({
  API_TOKEN: 'test-token',
  VAPID_PUBLIC_KEY: 'test-public-key',
  ALLOWED_ORIGIN: origin,
  REMINDERS: new MemoryKV()
});

class MemoryKV {
  values = new Map();
  async get(key, type) {
    const value = this.values.get(key);
    return value === undefined ? null : type === 'json' ? JSON.parse(value) : value;
  }
  async put(key, value) { this.values.set(key, value); }
  async delete(key) { this.values.delete(key); }
  async list({ prefix }) {
    return {
      keys: [...this.values.keys()].filter(name => name.startsWith(prefix)).map(name => ({ name })),
      list_complete: true
    };
  }
}

test('serves VAPID public configuration to the app origin', async () => {
  const response = await worker.fetch(new Request('https://worker.example/config', {
    headers: { Origin: origin }
  }), env());
  assert.equal(response.status, 200);
  assert.equal((await response.json()).vapidPublicKey, 'test-public-key');
  assert.equal(response.headers.get('Access-Control-Allow-Origin'), origin);
});

test('rejects browser requests from other origins', async () => {
  const response = await worker.fetch(new Request('https://worker.example/config', {
    headers: { Origin: 'https://other.example' }
  }), env());
  assert.equal(response.status, 403);
});

test('requires the private API token to register a subscription', async () => {
  const response = await worker.fetch(new Request('https://worker.example/subscribe', {
    method: 'POST',
    headers: { Origin: origin, Authorization: 'Bearer wrong', 'Content-Type': 'application/json' },
    body: '{}'
  }), env());
  assert.equal(response.status, 401);
});

test('rejects invalid reminder schedules', async () => {
  const subscription = await makeSubscription();
  const response = await worker.fetch(new Request('https://worker.example/subscribe', {
    method: 'POST',
    headers: { Origin: origin, Authorization: 'Bearer test-token', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      subscription,
      time: '19:00',
      timezone: 'UTC',
      days: []
    })
  }), env());
  assert.equal(response.status, 400);
});

test('stores a valid subscription and its schedule', async () => {
  const testEnv = env(), subscription = await makeSubscription();
  const response = await worker.fetch(new Request('https://worker.example/subscribe', {
    method: 'POST',
    headers: { Origin: origin, Authorization: 'Bearer test-token', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      subscription,
      time: '19:00',
      timezone: 'UTC',
      days: [1, 3, 5],
      language: 'en'
    })
  }), testEnv);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true });
  const records = [...testEnv.REMINDERS.values.values()].map(value => JSON.parse(value));
  assert.equal(records.length, 1);
  assert.deepEqual(records[0].days, [1, 3, 5]);
  assert.equal(records[0].language, 'en');
});

test('encrypts and sends one VAPID-authenticated reminder per local day', async () => {
  const vapid = await webcrypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const vapidPublic = new Uint8Array(await webcrypto.subtle.exportKey('raw', vapid.publicKey));
  const privateJwk = await webcrypto.subtle.exportKey('jwk', vapid.privateKey);
  const subscription = await makeSubscription();
  const store = new MemoryKV();
  await store.put('sub:test', JSON.stringify({
    subscription,
    time: '19:00',
    timezone: 'UTC',
    days: [1],
    language: 'en',
    lastSentDate: ''
  }));
  const testEnv = {
    REMINDERS: store,
    VAPID_PUBLIC_KEY: base64url(vapidPublic),
    VAPID_PRIVATE_KEY: privateJwk.d,
    VAPID_SUBJECT: 'mailto:test@example.com'
  };
  const originalFetch = globalThis.fetch;
  const requests = [];
  globalThis.fetch = async (url, options) => {
    requests.push({ url, options });
    return new Response(null, { status: 201 });
  };
  try {
    const now = new Date('2025-01-06T19:00:00.000Z');
    await sendDueReminders(testEnv, now);
    await sendDueReminders(testEnv, now);
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.equal(requests.length, 1);
  const { options } = requests[0];
  assert.equal(options.headers['Content-Encoding'], 'aes128gcm');
  const encrypted = new Uint8Array(options.body);
  assert.equal(encrypted[20], 65);
  assert.equal(new DataView(encrypted.buffer).getUint32(16), 4096);
  assert.ok(encrypted.length > 21 + 65 + 16);
  const [header, claims, signature] = options.headers.Authorization.slice('vapid t='.length).split(', k=')[0].split('.');
  const publicKey = await webcrypto.subtle.importKey(
    'raw',
    vapidPublic,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );
  assert.equal(await webcrypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    publicKey,
    fromBase64url(signature),
    new TextEncoder().encode(`${header}.${claims}`)
  ), true);
  assert.equal(JSON.parse(new TextDecoder().decode(fromBase64url(claims))).aud, 'https://fcm.googleapis.com');
  assert.equal((await store.get('sub:test', 'json')).lastSentDate, '2025-01-06');
});

function base64url(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

async function makeSubscription() {
  const pair = await webcrypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  return {
    endpoint: 'https://fcm.googleapis.com/fcm/send/test',
    keys: {
      p256dh: base64url(new Uint8Array(await webcrypto.subtle.exportKey('raw', pair.publicKey))),
      auth: base64url(webcrypto.getRandomValues(new Uint8Array(16)))
    }
  };
}

function fromBase64url(value) {
  return new Uint8Array(Buffer.from(value, 'base64url'));
}
