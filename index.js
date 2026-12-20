// Web Push without dependencies: VAPID (RFC 8292) + aes128gcm payload encryption (RFC 8291).
import { createCipheriv, createECDH, createPrivateKey, hkdfSync, randomBytes, sign } from 'node:crypto';

const b64 = value => Buffer.from(value, 'base64url');
const text = value => Buffer.from(value, 'utf8');

export function vapidKeys() {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return { publicKey: ecdh.getPublicKey().toString('base64url'), privateKey: ecdh.getPrivateKey().toString('base64url') };
}

export function vapidHeader(endpoint, { publicKey, privateKey, subject }, now = Date.now()) {
  const pub = b64(publicKey);
  if (pub.length !== 65 || b64(privateKey).length !== 32) throw new Error('Invalid VAPID keys');
  const key = createPrivateKey({ format: 'jwk', key: {
    kty: 'EC', crv: 'P-256', d: privateKey,
    x: pub.subarray(1, 33).toString('base64url'), y: pub.subarray(33).toString('base64url')
  } });
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const unsigned = part({ typ: 'JWT', alg: 'ES256' }) + '.' +
    part({ aud: new URL(endpoint).origin, exp: Math.floor(now / 1000) + 12 * 3600, sub: subject });
  const signature = sign('sha256', Buffer.from(unsigned), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  return `vapid t=${unsigned}.${signature}, k=${publicKey}`;
}

export function encryptPayload(payload, { p256dh, auth }, { salt = randomBytes(16), serverKey } = {}) {
  const clientPublic = b64(p256dh), authSecret = b64(auth);
  if (clientPublic.length !== 65 || authSecret.length !== 16) throw new Error('Invalid subscription keys');
  const ecdh = createECDH('prime256v1');
  if (serverKey) ecdh.setPrivateKey(serverKey); else ecdh.generateKeys();
  const serverPublic = ecdh.getPublicKey();
  const shared = ecdh.computeSecret(clientPublic);
  const ikm = Buffer.from(hkdfSync('sha256', shared, authSecret,
    Buffer.concat([text('WebPush: info\0'), clientPublic, serverPublic]), 32));
  const cek = Buffer.from(hkdfSync('sha256', ikm, salt, text('Content-Encoding: aes128gcm\0'), 16));
  const nonce = Buffer.from(hkdfSync('sha256', ikm, salt, text('Content-Encoding: nonce\0'), 12));
  const cipher = createCipheriv('aes-128-gcm', cek, nonce);
  const body = Buffer.concat([cipher.update(Buffer.concat([text(payload), Buffer.from([2])])), cipher.final(), cipher.getAuthTag()]);
  const header = Buffer.alloc(21);
  salt.copy(header, 0);
  header.writeUInt32BE(4096, 16);
  header[20] = serverPublic.length;
  return Buffer.concat([header, serverPublic, body]);
}

// Accepts the browser's PushSubscription JSON ({endpoint, keys:{p256dh, auth}}) or the same fields flattened.
// Returns the push service HTTP status. 404 and 410 mean the subscription is gone.
export async function sendPush(subscription, payload, vapid, { ttl = 86400 } = {}) {
  const response = await fetch(subscription.endpoint, {
    method: 'POST',
    headers: {
      Authorization: vapidHeader(subscription.endpoint, vapid),
      'Content-Encoding': 'aes128gcm',
      'Content-Type': 'application/octet-stream',
      TTL: String(ttl),
      Urgency: 'normal'
    },
    body: encryptPayload(JSON.stringify(payload), subscription.keys ?? subscription),
    signal: AbortSignal.timeout(5000)
  });
  return response.status;
}
