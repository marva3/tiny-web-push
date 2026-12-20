import test from 'node:test';
import assert from 'node:assert/strict';
import {createDecipheriv, createECDH, createPublicKey, hkdfSync, randomBytes, verify} from 'node:crypto';
import {encryptPayload, sendPush, vapidHeader, vapidKeys} from '../index.js';

const b64 = value => Buffer.from(value, 'base64url');

test('encryption matches the example in RFC 8291, section 5', () => {
  const body = encryptPayload('When I grow up, I want to be a watermelon', {
    p256dh: 'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4',
    auth: 'BTBZMqHH6r4Tts7J_aSIgg'
  }, {salt: b64('DGv6ra1nlYgDCS1FRnbzlw'), serverKey: b64('yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw')});
  assert.equal(body.toString('base64url'),
    'DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN');
});

test('a browser can decrypt what we send (round trip)', () => {
  const browser = createECDH('prime256v1'); browser.generateKeys();
  const auth = randomBytes(16);
  const message = JSON.stringify({title: 'Привет', body: 'Zamonaviy 🚀'});
  const body = encryptPayload(message, {p256dh: browser.getPublicKey().toString('base64url'), auth: auth.toString('base64url')});
  const salt = body.subarray(0, 16), serverPublic = body.subarray(21, 86);
  const ikm = Buffer.from(hkdfSync('sha256', browser.computeSecret(serverPublic), auth,
    Buffer.concat([Buffer.from('WebPush: info\0'), browser.getPublicKey(), serverPublic]), 32));
  const decipher = createDecipheriv('aes-128-gcm',
    Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0'), 16)),
    Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0'), 12)));
  decipher.setAuthTag(body.subarray(-16));
  const plain = Buffer.concat([decipher.update(body.subarray(86, -16)), decipher.final()]);
  assert.equal(plain.at(-1), 2);
  assert.equal(plain.subarray(0, -1).toString('utf8'), message);
});

test('VAPID header carries a valid ES256 signature and the right claims', () => {
  const keys = vapidKeys();
  const now = 1_800_000_000_000;
  const header = vapidHeader('https://push.example.com/send/abc', {...keys, subject: 'mailto:ops@example.com'}, now);
  const [, t, k] = header.match(/^vapid t=([^,]+), k=(.+)$/);
  assert.equal(k, keys.publicKey);
  const [head, claims, signature] = t.split('.');
  assert.deepEqual(JSON.parse(b64(head)), {typ: 'JWT', alg: 'ES256'});
  assert.deepEqual(JSON.parse(b64(claims)), {aud: 'https://push.example.com', exp: now / 1000 + 12 * 3600, sub: 'mailto:ops@example.com'});
  const pub = b64(keys.publicKey);
  const publicKey = createPublicKey({format: 'jwk', key: {kty: 'EC', crv: 'P-256', x: pub.subarray(1, 33).toString('base64url'), y: pub.subarray(33).toString('base64url')}});
  assert.ok(verify('sha256', Buffer.from(head + '.' + claims), {key: publicKey, dsaEncoding: 'ieee-p1363'}, b64(signature)));
});

test('invalid keys are rejected', () => {
  assert.throws(() => vapidHeader('https://x.example', {publicKey: 'AAAA', privateKey: 'AAAA', subject: 'mailto:a@b.c'}), /Invalid VAPID keys/);
  assert.throws(() => encryptPayload('x', {p256dh: 'AAAA', auth: 'AAAA'}), /Invalid subscription keys/);
});

test('sendPush posts an encrypted body and returns the status (both subscription shapes)', async () => {
  const browser = createECDH('prime256v1'); browser.generateKeys();
  const keys = {p256dh: browser.getPublicKey().toString('base64url'), auth: randomBytes(16).toString('base64url')};
  const vapid = {...vapidKeys(), subject: 'mailto:ops@example.com'};
  const calls = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, options) => { calls.push({url, options}); return {status: calls.length === 1 ? 201 : 410}; };
  try {
    assert.equal(await sendPush({endpoint: 'https://push.example.com/a', keys}, {n: 1}, vapid, {ttl: 60}), 201);
    assert.equal(await sendPush({endpoint: 'https://push.example.com/b', ...keys}, {n: 2}, vapid), 410);
  } finally { globalThis.fetch = original; }
  assert.equal(calls[0].url, 'https://push.example.com/a');
  assert.equal(calls[0].options.method, 'POST');
  assert.equal(calls[0].options.headers['Content-Encoding'], 'aes128gcm');
  assert.equal(calls[0].options.headers.TTL, '60');
  assert.equal(calls[1].options.headers.TTL, '86400');
  assert.match(calls[0].options.headers.Authorization, /^vapid t=.+, k=.+$/);
  assert.ok(Buffer.isBuffer(calls[0].options.body) && calls[0].options.body.length > 86);
});
