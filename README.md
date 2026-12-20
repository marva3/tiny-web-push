# tiny-web-push

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-5%20passing-brightgreen.svg)](test)
[![Dependencies](https://img.shields.io/badge/dependencies-0-blue.svg)](package.json)
[![Size](https://img.shields.io/badge/size-62%20lines-lightgrey.svg)](index.js)

Send Web Push notifications from Node.js with **one file and zero dependencies**. VAPID signing and payload encryption are done with `node:crypto`, delivery with the built-in `fetch`.

It was written for a school app that tells students when a lesson was marked as missed. It is small enough to read in five minutes, which is the point: you can see exactly what goes over the wire.

## Install

It is a single file. Copy [`index.js`](index.js) into your project, or install straight from GitHub:

```sh
npm install github:marva3/tiny-web-push
```

Needs Node.js 18 or newer (tested on Node 22).

## Use

**1. Make a VAPID key pair once** and keep the private key secret:

```js
import {vapidKeys} from 'tiny-web-push';
console.log(vapidKeys()); // { publicKey: '…', privateKey: '…' }
```

**2. Subscribe in the browser** with the public key, and send the result to your server:

```js
const registration = await navigator.serviceWorker.register('/sw.js');
const subscription = await registration.pushManager.subscribe({
  userVisibleOnly: true,
  applicationServerKey: PUBLIC_KEY,           // the base64url public key
});
await fetch('/api/push/subscribe', {method: 'POST', body: JSON.stringify(subscription)});
```

**3. Send from the server:**

```js
import {sendPush} from 'tiny-web-push';

const vapid = {publicKey: process.env.VAPID_PUBLIC, privateKey: process.env.VAPID_PRIVATE, subject: 'mailto:you@example.com'};

const status = await sendPush(subscription, {title: 'Lesson missed', body: 'Algebra, 14:00'}, vapid);
if (status === 404 || status === 410) {
  // the user unsubscribed or the browser dropped it: delete this subscription from your database
}
```

`subscription` can be exactly what `subscription.toJSON()` gives you (`{endpoint, keys: {p256dh, auth}}`), or the same fields flattened.

**4. Show it in your service worker:**

```js
self.addEventListener('push', event => {
  const {title, body} = event.data.json();
  event.waitUntil(self.registration.showNotification(title, {body}));
});
```

## API

| Function | What it does |
|---|---|
| `vapidKeys()` | New VAPID key pair, base64url. |
| `vapidHeader(endpoint, vapid, now?)` | The `Authorization: vapid t=…, k=…` header value. Token is valid for 12 hours. |
| `encryptPayload(payload, {p256dh, auth}, opts?)` | Encrypts a string for one subscription and returns the request body (`aes128gcm`). |
| `sendPush(subscription, payload, vapid, {ttl}?)` | Encrypts, signs, POSTs. Returns the HTTP status of the push service. Times out after 5 s. `ttl` defaults to 24 h. |

TypeScript types are included.

## What is implemented

- [RFC 8291](https://www.rfc-editor.org/rfc/rfc8291) message encryption (`aes128gcm`), checked against the example from the RFC in the test suite.
- [RFC 8292](https://www.rfc-editor.org/rfc/rfc8292) VAPID with ES256, signature verified in tests.
- [RFC 8188](https://www.rfc-editor.org/rfc/rfc8188) record format, one record, up to 4096 bytes including padding overhead.

## What is not

- The legacy `aesgcm` encoding and old GCM/FCM server keys. Every current browser uses `aes128gcm` with VAPID.
- Retries, queues and batching. `sendPush` makes one request and tells you the status. Wrap it however you like.
- Topics, urgency levels other than `normal`, and payloads over about 4 KB. Send a short message and let the page fetch the details.

If you need those, the [`web-push`](https://github.com/web-push-libs/web-push) package is the full-featured option and a fine choice.

## Tests

```sh
npm test
```

## License

MIT
