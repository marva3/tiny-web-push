export interface VapidKeys { publicKey: string; privateKey: string }
export interface VapidConfig extends VapidKeys { subject: string }
export interface SubscriptionKeys { p256dh: string; auth: string }
/** What `subscription.toJSON()` gives you in the browser, or the same fields flattened. */
export type PushSubscription = {endpoint: string; keys: SubscriptionKeys} | ({endpoint: string} & SubscriptionKeys);
export interface EncryptionOptions { salt?: Buffer; serverKey?: Buffer }

/** Generates a VAPID key pair, both values base64url encoded. */
export function vapidKeys(): VapidKeys;
/** Builds the `Authorization` header value for a push service endpoint. */
export function vapidHeader(endpoint: string, vapid: VapidConfig, now?: number): string;
/** Encrypts a payload for one subscription (RFC 8291, aes128gcm). Returns the request body. */
export function encryptPayload(payload: string, keys: SubscriptionKeys, options?: EncryptionOptions): Buffer;
/** Sends a notification. Resolves to the push service HTTP status; 404 and 410 mean the subscription is gone. */
export function sendPush(
  subscription: PushSubscription,
  payload: unknown,
  vapid: VapidConfig,
  options?: {ttl?: number}
): Promise<number>;
