import {
  createCipheriv, createDecipheriv, createHash, createPublicKey, diffieHellman,
  generateKeyPairSync, hkdfSync, randomBytes,
} from 'node:crypto';
import {
  bytes, choice, digest, exact, expect, MAX_BLOB, MAX_REVISION, MAX_TIME,
  number, operationId, slug,
} from '../format.js';

const DOMAIN = 'clinic-relay.capsule.v1';
const SPKI_LENGTH = 44;
export const PURPOSES = ['review', 'verification'];
export const MIN_LIFETIME = 60_000;
export const MAX_LIFETIME = 7 * 86400_000;
const headerFields = ['version', 'route', 'revision', 'request', 'purpose', 'recipientKey', 'expires'];

export function sha(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function sealingKey(encoded) {
  const der = bytes(encoded, 'sealing key', SPKI_LENGTH);
  let key;
  try {
    key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  } catch {
    expect(false, 'invalid_key', 'Sealing key must be X25519 SPKI DER');
  }
  expect(key.asymmetricKeyType === 'x25519' && key.export({ type: 'spki', format: 'der' }).equals(der),
    'invalid_key', 'Sealing key must be canonical X25519 SPKI DER');
  return { key, fingerprint: sha(der) };
}

export function checkedHeader(raw) {
  exact(raw, headerFields, 'capsule header');
  expect(raw.version === 1, 'invalid_version', 'Capsule version must be 1');
  return {
    version: 1,
    route: slug(raw.route, 'route'),
    revision: number(raw.revision, 'revision', 1, MAX_REVISION),
    request: operationId(raw.request, 'request'),
    purpose: choice(raw.purpose, 'purpose', PURPOSES),
    recipientKey: digest(raw.recipientKey, 'recipientKey'),
    expires: number(raw.expires, 'expires', 1, MAX_TIME),
  };
}

function associatedData(header) {
  return Buffer.from(JSON.stringify([DOMAIN, ...headerFields.map((key) => header[key])]));
}

export function parseCapsule(raw) {
  exact(raw, ['header', 'ephemeral', 'nonce', 'tag', 'ciphertext'], 'capsule');
  const header = checkedHeader(raw.header);
  const nonce = bytes(raw.nonce, 'nonce', 12);
  const tag = bytes(raw.tag, 'tag', 16);
  const blob = bytes(raw.ciphertext, 'ciphertext', 1, MAX_BLOB);
  const ephemeral = sealingKey(raw.ephemeral);
  const capsule = {
    header,
    ephemeral: raw.ephemeral,
    nonce: raw.nonce,
    tag: raw.tag,
    ciphertext: raw.ciphertext,
  };
  const canonical = JSON.stringify(capsule);
  return { capsule, canonical, digest: sha(canonical), nonce, tag, blob, ephemeral: ephemeral.key };
}

function kdf(privateKey, publicKey, nonce) {
  return hkdfSync('sha256', diffieHellman({ privateKey, publicKey }), nonce, DOMAIN, 32);
}

function encode(key) {
  return key.export({ type: 'spki', format: 'der' }).toString('base64');
}

export function seal(plaintext, route, { request, expires }) {
  expect(Buffer.isBuffer(plaintext) && plaintext.length > 0 && plaintext.length <= MAX_BLOB,
    'invalid_file_size', 'Opaque payload must contain 1 to 262144 bytes');
  const recipient = sealingKey(route.sealingKey);
  expect(recipient.fingerprint === route.sealingFingerprint, 'key_mismatch',
    'Route fingerprint does not match its public key');
  const header = checkedHeader({
    version: 1, route: route.route, revision: route.revision, request,
    purpose: route.purpose, recipientKey: recipient.fingerprint, expires,
  });
  const nonce = randomBytes(12);
  const ephemeral = generateKeyPairSync('x25519');
  const cipher = createCipheriv('aes-256-gcm', kdf(ephemeral.privateKey, recipient.key, nonce), nonce);
  cipher.setAAD(associatedData(header));
  const blob = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return {
    header,
    ephemeral: encode(ephemeral.publicKey),
    nonce: nonce.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: blob.toString('base64'),
  };
}

export function unseal(raw, privateKey) {
  const parsed = parseCapsule(raw);
  expect(privateKey?.type === 'private' && privateKey.asymmetricKeyType === 'x25519',
    'invalid_key', 'Opening key must be a private X25519 key');
  expect(sealingKey(encode(createPublicKey(privateKey))).fingerprint === raw.header.recipientKey,
    'key_mismatch', 'Sealed payload was made for a different key', 409);
  try {
    const decipher = createDecipheriv('aes-256-gcm',
      kdf(privateKey, parsed.ephemeral, parsed.nonce), parsed.nonce);
    decipher.setAAD(associatedData(parsed.capsule.header));
    decipher.setAuthTag(parsed.tag);
    return { bytes: Buffer.concat([decipher.update(parsed.blob), decipher.final()]), digest: parsed.digest };
  } catch {
    expect(false, 'unable_to_open', 'Capsule authentication failed', 422);
  }
}
