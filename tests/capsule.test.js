import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { connectSettings } from '../lib/channel/client.js';
import { MAX_BLOB } from '../lib/format.js';
import { parseCapsule, seal, sealingKey, unseal } from '../lib/sealed/capsule.js';
import { readLocal, saveNewFile } from '../lib/sealed/files.js';
import { id, openingKeys, OUTBOX } from './yard.js';

function route() {
  const pair = openingKeys();
  return {
    pair,
    descriptor: {
      route: 'patient-review', revision: 1, purpose: 'review',
      sealingKey: pair.publicKey, sealingFingerprint: sealingKey(pair.publicKey).fingerprint,
    },
    request: id(),
    expires: 1_797_000_075_000,
  };
}

test('opaque payload opens only with the intended key and canonical metadata', () => {
  const { pair, descriptor, request, expires } = route();
  const original = seal(OUTBOX, descriptor, { request, expires });
  const alternate = seal(OUTBOX, descriptor, { request, expires });
  assert.notEqual(original.ephemeral, alternate.ephemeral);
  assert.notEqual(original.nonce, alternate.nonce);
  assert.deepEqual(unseal(original, pair.privateKey).bytes, OUTBOX);
  assert.throws(() => unseal(original, openingKeys().privateKey), { code: 'key_mismatch' });
  const shuffled = { ...original, header: Object.fromEntries(Object.entries(original.header).reverse()) };
  assert.equal(parseCapsule(original).digest, parseCapsule(shuffled).digest);
  assert.deepEqual(unseal(shuffled, pair.privateKey).bytes, OUTBOX);
  const tampered = { ...original, header: { ...original.header, route: 'different-route' } };
  assert.notEqual(parseCapsule(original).digest, parseCapsule(tampered).digest);
  assert.throws(() => unseal(tampered, pair.privateKey), { code: 'unable_to_open' });
});

test('a descriptor fingerprint mismatch cannot silently substitute a recipient key', () => {
  const { descriptor, request, expires } = route();
  const replacement = { ...descriptor, sealingKey: openingKeys().publicKey };
  assert.throws(() => seal(OUTBOX, replacement, { request, expires }), { code: 'key_mismatch' });
  assert.throws(() => seal(OUTBOX, { ...descriptor, revision: -0 }, { request, expires }),
    { code: 'invalid_number' });
  assert.throws(() => seal(OUTBOX, descriptor, { request: 'invalid', expires }),
    { code: 'invalid_operation_id' });
  assert.throws(() => seal(OUTBOX, descriptor, { request, expires: 0 }), { code: 'invalid_number' });
});

test('wire parsing enforces bounded canonical binary fields and exact shape', () => {
  const { descriptor, request, expires, pair } = route();
  const maximum = Buffer.alloc(MAX_BLOB, 7);
  const sealed = seal(maximum, descriptor, { request, expires });
  assert.deepEqual(unseal(sealed, pair.privateKey).bytes, maximum);
  assert.throws(() => seal(Buffer.alloc(MAX_BLOB + 1), descriptor, { request, expires }),
    { code: 'invalid_file_size' });
  assert.throws(() => seal(Buffer.alloc(0), descriptor, { request, expires }), { code: 'invalid_file_size' });
  assert.throws(() => parseCapsule({ ...sealed, ciphertext: sealed.ciphertext.slice(0, -1) }),
    { code: 'invalid_encoding' });
  assert.throws(() => parseCapsule({ ...sealed, nonce: '\n' + sealed.nonce.slice(1) }),
    { code: 'invalid_encoding' });
  assert.throws(() => parseCapsule({ ...sealed, untrusted: true }), { code: 'invalid_shape' });
  assert.throws(() => parseCapsule({ ...sealed, ephemeral: Buffer.alloc(44).toString('base64') }),
    { code: 'invalid_key' });
});

test('file reads are bounded and exclusive writes preserve an existing destination', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'relay-capsule-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const file = join(directory, 'opaque.bin');
  writeFileSync(file, OUTBOX);
  chmodSync(file, 0o600);
  assert.deepEqual(readLocal(file, OUTBOX.length), OUTBOX);
  assert.throws(() => readLocal(file, OUTBOX.length - 1), { code: 'file_limit' });
  assert.throws(() => readLocal(directory, 8192), { code: 'file_limit' });
  assert.throws(() => saveNewFile(file, 'different'), { code: 'EEXIST' });
  assert.deepEqual(readFileSync(file), OUTBOX);
  const other = join(directory, 'output');
  saveNewFile(other, OUTBOX);
  assert.equal(statSync(other).mode & 0o777, 0o600);
  assert.deepEqual(readFileSync(other), OUTBOX);
});

test('client permits only loopback TLS and retains certificate verification', () => {
  const blank = {};
  assert.throws(() => connectSettings('http://127.0.0.1:444', blank), { code: 'invalid_address' });
  assert.throws(() => connectSettings('https://example.com:444', blank), { code: 'invalid_address' });
  assert.throws(() => connectSettings('https://someone@127.0.0.1', blank), { code: 'invalid_address' });
  assert.throws(() => connectSettings('https://127.0.0.1/alternate', blank), { code: 'invalid_address' });
  const local = connectSettings('https://127.0.0.1:9443', blank);
  assert.equal(local.host, '127.0.0.1');
  assert.equal(local.port, '9443');
  assert.equal(local.minVersion, 'TLSv1.3');
  assert.equal(local.rejectUnauthorized, true);
});
