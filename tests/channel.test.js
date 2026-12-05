import assert from 'node:assert/strict';
import { request } from 'node:https';
import test from 'node:test';
import { exchange } from '../lib/channel/client.js';
import { MAX_BODY } from '../lib/format.js';
import { parseCapsule, unseal } from '../lib/sealed/capsule.js';
import { id, NOW, OUTBOX, ROUTE, workbench } from './yard.js';

test('mTLS rejects a foreign CA and application requires an enrolled certificate and its role', async (t) => {
  const y = workbench(t, { extended: true });
  const http = await y.network();
  await assert.rejects(http.call('foreign', 'GET', '/v1/routes'));
  await assert.rejects(exchange(http.address, { ca: y.certs.receiver.ca }, 'GET', '/v1/routes'));
  const asUnregistered = await http.call('unregistered', 'GET', '/v1/routes');
  assert.equal(asUnregistered.status, 403);
  assert.equal(asUnregistered.value.error, 'unknown_credential');

  const capsule = y.capsule();
  const stolenRole = await http.call('receiver', 'POST', '/v1/deliveries', capsule);
  assert.equal(stolenRole.status, 403);
  assert.equal(stolenRole.value.error, 'role_denied');
  const otherRoute = await http.call('other', 'GET', '/v1/routes/' + ROUTE);
  assert.equal(otherRoute.status, 404);
  assert.deepEqual((await http.call('other', 'GET', '/v1/routes')).value.items, []);
  assert.deepEqual((await http.call('receiver', 'GET', '/v1/deliveries')).value.items, []);
  assert.deepEqual(y.errors, []);
});

test('through real TLS, a sender deposits, a recipient claims and independently confirms the exact capsule', async (t) => {
  const y = workbench(t, { extended: true });
  const http = await y.network();
  const route = await http.call('sender', 'GET', '/v1/routes/' + ROUTE);
  assert.equal(route.status, 200);
  const capsule = y.capsule({ route: route.value });
  const submission = await http.call('sender', 'POST', '/v1/deliveries', capsule);
  assert.equal(submission.status, 201);
  assert.equal(submission.value.status, 'available');
  assert.equal(submission.value.envelopeDigest, parseCapsule(capsule).digest);
  assert.equal(JSON.stringify(submission.value).includes('ciphertext'), false);

  const base = `/v1/deliveries/${submission.value.delivery}`;
  assert.equal((await http.call('other', 'GET', base)).status, 404);
  const token = id();
  const early = await http.call('receiver', 'GET', base + '?lease=' + token);
  assert.equal(early.status, 400);
  const leased = await http.call('receiver', 'POST', base + '/claim', { claim: token });
  assert.equal(leased.status, 200);
  assert.equal(leased.value.expiresAt, NOW + 30_000);
  const recipientProof = { lease: token, envelopeDigest: submission.value.envelopeDigest, outcome: 'accepted' };
  const before = await http.call('receiver', 'POST', base + '/receipt', recipientProof);
  assert.equal(before.value.error, 'no_download');
  assert.equal((await http.call('sender', 'GET', base + '/content?lease=' + token)).status, 403);
  assert.equal((await http.call('backup', 'GET', base + '/content?lease=' + token)).status, 404);
  const download = await http.call('receiver', 'GET', base + '/content?lease=' + token);
  assert.equal(download.status, 200);
  assert.deepEqual(unseal(download.value.capsule, y.key.privateKey).bytes, OUTBOX);
  assert.equal(download.value.envelopeDigest, recipientProof.envelopeDigest);
  assert.equal((await http.call('receiver', 'POST', base + '/receipt',
    { ...recipientProof, envelopeDigest: 'a'.repeat(64) })).value.error, 'digest_mismatch');
  const first = await http.call('receiver', 'POST', base + '/receipt', recipientProof);
  assert.equal(first.value.result, 'accepted');
  assert.deepEqual((await http.call('receiver', 'POST', base + '/receipt', recipientProof)).value, first.value);
  assert.equal((await http.call('receiver', 'POST', base + '/receipt',
    { ...recipientProof, outcome: 'unreadable' })).value.error, 'receipt_conflict');
  assert.equal((await http.call('receiver', 'GET', base + '/content?lease=' + token)).status, 409);
  const seen = await http.call('sender', 'GET', base);
  assert.equal(seen.value.status, 'acknowledged');
  const history = await http.call('sender', 'GET', base + '/history?limit=2');
  assert.deepEqual(history.value.items.map((entry) => entry.action), ['deposited', 'claimed']);
  assert.equal(history.value.more, true);
  const tail = await http.call('sender', 'GET', base + '/history?after=' + history.value.next);
  assert.deepEqual(tail.value.items.map((entry) => entry.action), ['download-authorized', 'receipt-recorded']);
  assert.equal(tail.value.more, false);
  assert.deepEqual(y.errors, []);

  const report = y.relay.admin.reconcile(submission.value.delivery);
  assert.equal(report.consistent, true);
  assert.equal(report.eventCount, 4);
  assert.equal(report.leaseCount, 1);
});

function custom(address, tls, type, data, { chunked = false, headersOnly = false } = {}) {
  return new Promise((resolve, reject) => {
    const req = request(new URL('/v1/deliveries', address), {
      method: 'POST', key: tls.key, cert: tls.cert, ca: tls.ca, agent: false,
      headers: { 'Content-Type': type, ...(chunked ? {} : { 'Content-Length': data.length }) },
    }, (res) => {
      const parts = [];
      res.on('data', (chunk) => parts.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(parts)) }));
      res.on('error', reject);
    });
    req.on('error', reject);
    if (chunked) {
      req.write(data.subarray(0, data.length >>> 1));
      req.end(data.subarray(data.length >>> 1));
    } else {
      req.end(headersOnly ? undefined : data);
    }
  });
}

test('bounded HTTP rejects malformed bodies, oversized streams, and repeated queries without creating deliveries', async (t) => {
  const y = workbench(t);
  const http = await y.network();
  const plain = await custom(http.address, y.certs.sender, 'text/plain', Buffer.from('{}'));
  assert.equal(plain.status, 415);
  const nonUtf = await custom(http.address, y.certs.sender, 'application/json', Buffer.from([0xc0, 0xaf]));
  assert.equal(nonUtf.status, 400);
  assert.equal(nonUtf.body.error, 'invalid_json');
  const large = await custom(http.address, y.certs.sender, 'application/json', Buffer.alloc(MAX_BODY + 1, 32), { headersOnly: true });
  assert.equal(large.status, 413);
  const streamed = await custom(http.address, y.certs.sender, 'application/json', Buffer.alloc(MAX_BODY + 1, 32), { chunked: true });
  assert.equal(streamed.status, 413);
  for (const query of ['limit=1&limit=2', 'limit=101', 'after=bad', 'token=unexpected']) {
    assert.equal((await http.call('sender', 'GET', '/v1/deliveries?' + query)).status, 400);
  }
  assert.deepEqual((await http.call('sender', 'GET', '/v1/deliveries')).value.items, []);
  assert.equal(y.relay.admin.history({ after: 0, limit: 10 }).items.some(({ action }) => action === 'deposited'), false);
  assert.deepEqual(y.errors, []);
});
