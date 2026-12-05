import assert from 'node:assert/strict';
import test from 'node:test';
import { id, NOW, openingKeys, OUTBOX, ROUTE, workbench } from './yard.js';

test('same sender and request may retry only the exact capsule, even after route change', async (t) => {
  const y = workbench(t);
  const request = id();
  const signed = y.capsule({ request });
  const first = y.deposit(signed);
  const duplicate = y.relay.deposit(y.peer('sender'), signed);
  assert.equal(duplicate.created, false);
  assert.deepEqual(duplicate.delivery, first);
  const changed = y.capsule({ request, bytes: Buffer.concat([OUTBOX, Buffer.of(1)]) });
  assert.throws(() => y.deposit(changed), { code: 'request_reused' });

  const rotated = y.relay.admin.revise({
    route: ROUTE, expectedRevision: 1, purpose: 'verification',
    maxLifetimeMs: 90_000, sealingKey: openingKeys().publicKey, enabled: true,
  });
  assert.equal(rotated.revision, 2);
  assert.throws(() => y.deposit(y.capsule()), { code: 'route_changed' });
  assert.equal(y.relay.deposit(y.peer('sender'), signed).delivery.status, 'superseded');
  assert.throws(() => y.relay.claim(y.peer('receiver'), first.delivery, { claim: id() }),
    { code: 'delivery_unavailable' });
  const second = y.deposit(y.capsule({ route: rotated }));
  assert.equal(second.revision, 2);
  await y.reopen();
  assert.equal(y.relay.inspect(y.peer('sender'), second.delivery).status, 'available');
  assert.equal(y.relay.inspect(y.peer('receiver'), first.delivery).status, 'superseded');
  assert.equal(y.relay.admin.reconcile(first.delivery).consistent, true);
});

test('enrolment does not silently change a certificate owner or restore revoked credentials', (t) => {
  const y = workbench(t);
  const same = { operator: 'lab', institution: 'central-lab',
    role: 'sender', fingerprint: y.fingerprint.sender };
  assert.deepEqual(y.relay.admin.enrol(same), same);
  assert.throws(() => y.relay.admin.enrol({ ...same, role: 'recipient' }), { code: 'operator_conflict' });
  assert.throws(() => y.relay.admin.enrol({ ...same, operator: 'other-lab' }), { code: 'credential_conflict' });
  assert.throws(() => y.relay.admin.create({
    route: 'reverse', sender: 'board', recipient: 'lab', purpose: 'review',
    sealingKey: y.key.publicKey, maxLifetimeMs: 60_000, enabled: true,
  }), { code: 'invalid_operator' });
  y.relay.admin.disable({ fingerprint: y.fingerprint.sender });
  assert.throws(() => y.relay.admin.enrol(same), { code: 'credential_conflict' });
  assert.throws(() => y.relay.route(y.peer('sender'), ROUTE), { code: 'unknown_credential' });
  assert.equal(y.relay.route(y.peer('receiver'), ROUTE).enabled, true);
  const history = y.relay.admin.history({ after: 0, limit: 20 });
  assert.equal(history.items.filter((item) => item.action === 'credential-enrolled').length, 2);
  assert.equal(history.items.filter((item) => item.action === 'credential-disabled').length, 1);
});

test('deposit verifies route purpose, recipient key, and lifetime before recording an event', (t) => {
  const y = workbench(t);
  const sample = y.capsule();
  const put = (fields) => ({ ...sample, header: { ...sample.header, ...fields } });
  assert.throws(() => y.deposit(put({ route: 'unavailable' })), { code: 'route_missing' });
  assert.throws(() => y.deposit(put({ purpose: 'verification' })), { code: 'route_mismatch' });
  assert.throws(() => y.deposit(put({ recipientKey: 'b'.repeat(64) })), { code: 'route_mismatch' });
  assert.throws(() => y.deposit(put({ expires: NOW })), { code: 'expiry_not_allowed' });
  assert.throws(() => y.deposit(put({ expires: NOW + 90_001 })), { code: 'expiry_not_allowed' });
  assert.deepEqual(y.relay.mailbox(y.peer('receiver'), {
    after: Number.MAX_SAFE_INTEGER, limit: 10,
  }).items, []);
  assert.equal(y.relay.admin.history({ after: 0, limit: 20 }).items.length, 4);
  assert.equal(y.relay.admin.history({ after: 0, limit: 20 })
    .items.filter((item) => item.action === 'trust-registered').length, 1);
});

test('credential withdrawal makes a held client certificate ineligible without preventing another enrolled reader', async (t) => {
  const y = workbench(t, { extended: true });
  const http = await y.network();
  const delivery = y.deposit(y.capsule());
  const base = `/v1/deliveries/${delivery.delivery}`;
  const claim = id();
  const replacement = id();
  assert.equal((await http.call('receiver', 'POST', base + '/claim', { claim })).status, 200);
  assert.equal((await http.call('backup', 'POST', base + '/claim', { claim: replacement })).value.error, 'claim_busy');

  const admin = y.relay.admin.disable({ fingerprint: y.fingerprint.receiver });
  assert.equal(admin.enabled, false);
  assert.deepEqual(y.relay.admin.disable({ fingerprint: y.fingerprint.receiver }), admin);
  const old = await http.call('receiver', 'GET', base + '/content?lease=' + claim);
  assert.equal(old.status, 403);
  assert.equal(old.value.error, 'unknown_credential');

  assert.equal((await http.call('backup', 'POST', base + '/claim', { claim: replacement })).status, 200);
  const fresh = await http.call('backup', 'GET', base + '/content?lease=' + replacement);
  assert.equal(fresh.status, 200);
  assert.equal(fresh.value.envelopeDigest, delivery.envelopeDigest);
  assert.equal(y.relay.admin.reconcile(delivery.delivery).leaseCount, 2);
});

test('expiry exactly at deadline blocks download and an expired claim cannot be reactivated', (t) => {
  const y = workbench(t);
  const receiver = y.peer('receiver');
  const delivery = y.deposit(y.capsule({ expires: NOW + 50_000 }));
  const first = y.relay.claim(receiver, delivery.delivery, { claim: id() });
  y.moveTime(first.expiresAt - 1);
  assert.equal(y.relay.download(receiver, delivery.delivery, first.lease).envelopeDigest, delivery.envelopeDigest);
  y.moveTime(first.expiresAt);
  assert.throws(() => y.relay.claim(receiver, delivery.delivery, { claim: first.lease }), { code: 'lease_expired' });
  assert.throws(() => y.relay.download(receiver, delivery.delivery, first.lease), { code: 'lease_expired' });
  const second = y.relay.claim(receiver, delivery.delivery, { claim: id() });
  assert.equal(second.expiresAt, NOW + 50_000);
  y.moveTime(second.expiresAt);
  assert.equal(y.relay.inspect(receiver, delivery.delivery).status, 'expired');
  assert.throws(() => y.relay.download(receiver, delivery.delivery, second.lease), { code: 'delivery_unavailable' });
  assert.throws(() => y.relay.acknowledge(receiver, delivery.delivery, {
    lease: first.lease, outcome: 'accepted', envelopeDigest: delivery.envelopeDigest,
  }), { code: 'delivery_unavailable' });
});

test('withdrawal wins before a late receipt, with original authorized download retained as history', (t) => {
  const y = workbench(t);
  const receiver = y.peer('receiver');
  const sender = y.peer('sender');
  const d = y.deposit(y.capsule());
  const lease = y.relay.claim(receiver, d.delivery, { claim: id() }).lease;
  y.relay.download(receiver, d.delivery, lease);
  const reason = { reason: 'wrong-context' };
  const withdrawn = y.relay.withdraw(sender, d.delivery, reason);
  assert.equal(withdrawn.status, 'withdrawn');
  assert.deepEqual(y.relay.withdraw(sender, d.delivery, reason), withdrawn);
  assert.throws(() => y.relay.withdraw(sender, d.delivery, { reason: 'sender-request' }),
    { code: 'withdrawal_conflict' });
  assert.throws(() => y.relay.acknowledge(receiver, d.delivery, {
    lease, outcome: 'accepted', envelopeDigest: d.envelopeDigest,
  }), { code: 'delivery_unavailable' });
  const history = y.relay.history(sender, d.delivery, { after: 0, limit: 10 }).items;
  assert.deepEqual(history.map(({ action }) => action),
    ['deposited', 'claimed', 'download-authorized', 'withdrawn']);
  assert.equal(y.relay.admin.reconcile(d.delivery).consistent, true);
});

test('a negative recipient report is terminal and revalidates the original digest', (t) => {
  const y = workbench(t);
  const receiver = y.peer('receiver');
  const sender = y.peer('sender');
  const d = y.deposit(y.capsule());
  const lease = y.relay.claim(receiver, d.delivery, { claim: id() }).lease;
  y.relay.download(receiver, d.delivery, lease);
  const input = { lease, envelopeDigest: d.envelopeDigest, outcome: 'unreadable' };
  const answer = y.relay.acknowledge(receiver, d.delivery, input);
  assert.equal(answer.result, 'unreadable');
  assert.equal(y.relay.inspect(sender, d.delivery).status, 'rejected');
  assert.throws(() => y.relay.withdraw(sender, d.delivery, { reason: 'wrong-context' }), { code: 'delivery_final' });
  assert.deepEqual(y.relay.acknowledge(receiver, d.delivery, input), answer);
  assert.throws(() => y.relay.claim(receiver, d.delivery, { claim: id() }), { code: 'delivery_unavailable' });
  assert.equal(y.relay.admin.reconcile(d.delivery).consistent, true);
});

test('route backlog distinguishes authorised reads from active leases and revoked custody', async (t) => {
  const y = workbench(t, { extended: true });
  const http = await y.network();
  const first = y.deposit(y.capsule());
  y.moveTime(NOW + 1000);
  y.deposit(y.capsule());
  const claimed = y.relay.claim(y.peer('receiver'), first.delivery, { claim: id() });
  y.relay.download(y.peer('receiver'), first.delivery, claimed.lease);
  const overview = '/v1/routes/' + ROUTE + '/backlog';
  const report = (await http.call('sender', 'GET', overview)).value;
  assert.equal(report.countsByRevision[0].collecting, 1);
  assert.equal(report.countsByRevision[0].waiting, 1);
  assert.equal(report.countsByRevision[0].oldestWaitingAt, NOW + 1000);
  assert.equal(report.countsByRevision[0].previouslyAuthorized, 1);
  assert.equal((await http.call('other', 'GET', overview)).status, 404);

  y.relay.admin.disable({ fingerprint: y.fingerprint.receiver });
  const after = (await http.call('backup', 'GET', overview)).value;
  assert.equal(after.countsByRevision[0].collecting, 0);
  assert.equal(after.countsByRevision[0].waiting, 2);
  y.relay.admin.revise({ route: ROUTE, purpose: 'review', expectedRevision: 1,
    maxLifetimeMs: 90_000, sealingKey: y.key.publicKey, enabled: false });
  const disabled = (await http.call('sender', 'GET', overview)).value;
  assert.equal(disabled.countsByRevision[0].statuses.superseded, 2);
  assert.equal(disabled.countsByRevision[0].noLongerAvailableAfterRead, 1);
  assert.equal(disabled.countsByRevision[1].waiting, 0);
});
