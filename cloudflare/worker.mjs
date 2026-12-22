const encoder = new TextEncoder();
const defaultOrigin = 'https://disapisa111-a11y.github.io';
const pushProviders = host => host === 'fcm.googleapis.com'
  || host === 'web.push.apple.com'
  || host.endsWith('.push.services.mozilla.com')
  || host.endsWith('.notify.windows.com')
  || host.endsWith('.push.apple.com');

function json(body, status, origin) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Headers': 'Authorization, Content-Type',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Vary': 'Origin'
    }
  });
}

function base64UrlDecode(value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(normalized + '='.repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function base64UrlEncode(value) {
  let binary = '';
  for (const byte of new Uint8Array(value)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function concat(...arrays) {
  const result = new Uint8Array(arrays.reduce((size, array) => size + array.length, 0));
  let offset = 0;
  for (const array of arrays) {
    result.set(array, offset);
    offset += array.length;
  }
  return result;
}

async function hmac(keyBytes, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
}

async function hkdfExpand(prk, info, length) {
  let previous = new Uint8Array();
  const blocks = [];
  for (let counter = 1; blocks.reduce((size, block) => size + block.length, 0) < length; counter++) {
    previous = await hmac(prk, concat(previous, info, Uint8Array.of(counter)));
    blocks.push(previous);
  }
  return concat(...blocks).slice(0, length);
}

async function encryptPayload(subscription, payload) {
  const clientPublic = base64UrlDecode(subscription.keys.p256dh);
  const authSecret = base64UrlDecode(subscription.keys.auth);
  const receiverKey = await crypto.subtle.importKey(
    'raw',
    clientPublic,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );
  const ephemeral = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const ephemeralPublic = new Uint8Array(await crypto.subtle.exportKey('raw', ephemeral.publicKey));
  const sharedSecret = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'ECDH', public: receiverKey },
    ephemeral.privateKey,
    256
  ));
  const keyInfo = concat(encoder.encode('WebPush: info\0'), clientPublic, ephemeralPublic);
  const inputKey = await hkdfExpand(await hmac(authSecret, sharedSecret), keyInfo, 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const pseudoRandomKey = await hmac(salt, inputKey);
  const contentKey = await hkdfExpand(pseudoRandomKey, encoder.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdfExpand(pseudoRandomKey, encoder.encode('Content-Encoding: nonce\0'), 12);
  const aesKey = await crypto.subtle.importKey('raw', contentKey, 'AES-GCM', false, ['encrypt']);
  const plaintext = concat(encoder.encode(payload), Uint8Array.of(2));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, aesKey, plaintext));
  const header = new Uint8Array(21 + ephemeralPublic.length);
  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, 4096, false);
  header[20] = ephemeralPublic.length;
  header.set(ephemeralPublic, 21);
  return concat(header, ciphertext);
}

async function vapidToken(endpoint, env) {
  const publicKey = base64UrlDecode(env.VAPID_PUBLIC_KEY);
  if (publicKey.length !== 65 || publicKey[0] !== 4) throw new Error('Invalid VAPID public key');
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    {
      kty: 'EC',
      crv: 'P-256',
      x: base64UrlEncode(publicKey.slice(1, 33)),
      y: base64UrlEncode(publicKey.slice(33)),
      d: env.VAPID_PRIVATE_KEY,
      ext: true
    },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const audience = new URL(endpoint).origin;
  const header = base64UrlEncode(encoder.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const claims = base64UrlEncode(encoder.encode(JSON.stringify({
    aud: audience,
    exp: Math.floor(Date.now() / 1000) + 12 * 60 * 60,
    sub: env.VAPID_SUBJECT
  })));
  const unsigned = `${header}.${claims}`;
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    encoder.encode(unsigned)
  );
  return `${unsigned}.${base64UrlEncode(signature)}`;
}

async function sendPush(subscription, payload, env) {
  const body = await encryptPayload(subscription, JSON.stringify(payload));
  return fetch(subscription.endpoint, {
    method: 'POST',
    headers: {
      Authorization: `vapid t=${await vapidToken(subscription.endpoint, env)}, k=${env.VAPID_PUBLIC_KEY}`,
      'Content-Encoding': 'aes128gcm',
      'Content-Type': 'application/octet-stream',
      TTL: '86400',
      Urgency: 'normal'
    },
    body
  });
}

async function subscriptionKey(endpoint) {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(endpoint));
  return `sub:${base64UrlEncode(digest)}`;
}

function tokenMatches(supplied, expected) {
  if (typeof supplied !== 'string' || typeof expected !== 'string') return false;
  let difference = supplied.length ^ expected.length;
  const length = Math.max(supplied.length, expected.length);
  for (let index = 0; index < length; index++) {
    difference |= (supplied.charCodeAt(index) || 0) ^ (expected.charCodeAt(index) || 0);
  }
  return difference === 0;
}

function validEndpoint(endpoint) {
  try {
    const url = new URL(endpoint);
    return url.protocol === 'https:' && pushProviders(url.hostname);
  } catch {
    return false;
  }
}

function validSchedule(value) {
  if (!value || !/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(value.time)) return false;
  if (typeof value.timezone !== 'string' || value.timezone.length > 80) return false;
  if (!Array.isArray(value.days) || !value.days.length
    || value.days.some(day => !Number.isInteger(day) || day < 0 || day > 6)) return false;
  try {
    new Intl.DateTimeFormat('en', { timeZone: value.timezone }).format(new Date());
  } catch {
    return false;
  }
  return true;
}

async function handleRequest(request, env) {
  const allowedOrigin = env.ALLOWED_ORIGIN || defaultOrigin;
  const requestOrigin = request.headers.get('Origin');
  const corsOrigin = allowedOrigin;
  if (requestOrigin && requestOrigin !== allowedOrigin) return json({ error: 'Origin not allowed' }, 403, corsOrigin);
  if (request.method === 'OPTIONS') return new Response(null, {
    status: 204,
    headers: {
      'Access-Control-Allow-Origin': corsOrigin,
      'Access-Control-Allow-Headers': 'Authorization, Content-Type',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Max-Age': '86400',
      'Vary': 'Origin'
    }
  });

  const url = new URL(request.url);
  if (request.method === 'GET' && url.pathname === '/config') {
    if (!env.VAPID_PUBLIC_KEY) return json({ error: 'Push is not configured' }, 503, corsOrigin);
    return json({ vapidPublicKey: env.VAPID_PUBLIC_KEY }, 200, corsOrigin);
  }
  if (request.method !== 'POST' || !['/subscribe', '/unsubscribe'].includes(url.pathname)) {
    return json({ error: 'Not found' }, 404, corsOrigin);
  }

  const authorization = request.headers.get('Authorization') || '';
  if (!authorization.startsWith('Bearer ')
    || !tokenMatches(authorization.slice(7), env.API_TOKEN)) {
    return json({ error: 'Unauthorized' }, 401, corsOrigin);
  }
  const contentLength = Number(request.headers.get('Content-Length') || 0);
  if (contentLength > 8192) return json({ error: 'Request too large' }, 413, corsOrigin);

  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: 'Invalid JSON' }, 400, corsOrigin);
  }

  if (url.pathname === '/unsubscribe') {
    if (!validEndpoint(body?.endpoint)) return json({ error: 'Invalid push endpoint' }, 400, corsOrigin);
    await env.REMINDERS.delete(await subscriptionKey(body.endpoint));
    return json({ ok: true }, 200, corsOrigin);
  }

  const subscription = body?.subscription;
  if (!subscription || !validEndpoint(subscription.endpoint)
    || typeof subscription.keys?.p256dh !== 'string'
    || typeof subscription.keys?.auth !== 'string') {
    return json({ error: 'Invalid push subscription' }, 400, corsOrigin);
  }
  try {
    const clientPublicKey = base64UrlDecode(subscription.keys.p256dh);
    if (clientPublicKey.length !== 65 || base64UrlDecode(subscription.keys.auth).length !== 16) {
      return json({ error: 'Invalid subscription keys' }, 400, corsOrigin);
    }
    await crypto.subtle.importKey(
      'raw',
      clientPublicKey,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );
  } catch {
    return json({ error: 'Invalid subscription keys' }, 400, corsOrigin);
  }
  if (!validSchedule(body)) return json({ error: 'Invalid reminder schedule' }, 400, corsOrigin);

  const language = ['ru', 'en', 'kk', 'es', 'zh'].includes(body.language) ? body.language : 'ru';
  const key = await subscriptionKey(subscription.endpoint);
  const existing = await env.REMINDERS.get(key, 'json');
  await env.REMINDERS.put(key, JSON.stringify({
    subscription,
    time: body.time,
    timezone: body.timezone,
    days: [...new Set(body.days)],
    language,
    lastSentDate: existing?.lastSentDate || ''
  }));
  return json({ ok: true }, 200, corsOrigin);
}

export async function sendDueReminders(env, now) {
  const messages = {
    ru: ['Напоминание','Пора заглянуть в «Арку прокачки» и проверить свой план.'],
    en: ['Reminder','Time to open Level-Up Arc and check your plan.'],
    kk: ['Еске салу','«Даму аркасын» ашып, жоспарыңды тексеретін уақыт келді.'],
    es: ['Recordatorio','Es hora de abrir Arco de poder y revisar tu plan.'],
    zh: ['提醒','打开升级篇章，看看你的计划吧。']
  };
  let cursor;
  do {
    const page = await env.REMINDERS.list({ prefix: 'sub:', cursor });
    for (const entry of page.keys) {
      const record = await env.REMINDERS.get(entry.name, 'json');
      if (!record || !validSchedule(record)) continue;
      const parts = new Intl.DateTimeFormat('en-CA', {
        timeZone: record.timezone,
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hourCycle: 'h23'
      }).formatToParts(now);
      const local = Object.fromEntries(parts.map(part => [part.type, part.value]));
      const weekday = new Intl.DateTimeFormat('en-US', {
        timeZone: record.timezone,
        weekday: 'short'
      }).format(now);
      const weekdayIndex = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'].indexOf(weekday);
      const localDate = `${local.year}-${local.month}-${local.day}`;
      const currentMinute = Number(local.hour) * 60 + Number(local.minute);
      const [scheduledHour, scheduledMinute] = record.time.split(':').map(Number);
      const scheduledMinuteOfDay = scheduledHour * 60 + scheduledMinute;
      if (currentMinute < scheduledMinuteOfDay
        || currentMinute > scheduledMinuteOfDay + 5
        || !record.days.includes(weekdayIndex)
        || record.lastSentDate === localDate) continue;

      const [title, body] = messages[record.language] || messages.ru;
      let response;
      try {
        response = await sendPush(record.subscription, { title, body, url: './' }, env);
      } catch {
        console.error('Push delivery failed before receiving a provider response');
        continue;
      }
      if (response.status === 404 || response.status === 410) {
        await env.REMINDERS.delete(entry.name);
      } else if (!response.ok) {
        console.error(`Push delivery failed with HTTP ${response.status}`);
      } else {
        record.lastSentDate = localDate;
        await env.REMINDERS.put(entry.name, JSON.stringify(record));
      }
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
  async scheduled(_event, env, context) {
    context.waitUntil(sendDueReminders(env, new Date()));
  }
};
