import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { exchange } from '../lib/channel/client.js';
import { certificateFingerprint } from '../lib/control/trust.js';
import { createRelay } from '../lib/relay.js';
import { collect } from '../lib/sealed/recipient.js';
import { localCertificates } from '../tools/local-certificates.js';
import { id, NOW, OUTBOX, workbench } from './yard.js';

test('each phase gates new business, in-flight completion, and history differently', async (t) => {
  const y = workbench(t, { transition: true });
  const http = await y.network();
  const d = y.deposit(y.capsule());
  const base = `/v1/deliveries/${d.delivery}`;
  const token = id();
  const lease = y.relay.claim(y.peer('receiver'), d.delivery, { claim: token });

  y.relay.admin.trust({ root: y.roots.a, label: 'root-a', phase: 'closing' });
  assert.throws(() => y.deposit(y.capsule()), { code: 'trust_closing' });
  assert.throws(() => y.relay.claim(y.peer('receiver'), d.delivery, { claim: id() }), { code: 'trust_closing' });
  const resumed = y.relay.download(y.peer('receiver'), d.delivery, token);
  assert.equal(resumed.envelopeDigest, d.envelopeDigest);
  const retry = y.relay.claim(y.peer('receiver'), d.delivery, { claim: token });
  assert.equal(retry.lease, lease.lease);
  assert.equal(y.relay.admin.trustSchedule().openLeases[0].disposition, 'continuable');

  y.relay.admin.trust({ root: y.roots.a, label: 'root-a', phase: 'retired' });
  assert.throws(() => y.relay.download(y.peer('receiver'), d.delivery, token), { code: 'trust_retired' });
  assert.throws(() => y.relay.acknowledge(y.peer('receiver'), d.delivery,
    { lease: token, outcome: 'accepted', envelopeDigest: d.envelopeDigest }), { code: 'trust_retired' });
  assert.throws(() => y.relay.claim(y.peer('receiver'), d.delivery, { claim: id() }), { code: 'trust_retired' });
  assert.throws(() => y.relay.withdraw(y.peer('sender'), d.delivery, { reason: 'sender-request' }),
    { code: 'trust_retired' });
  const schedule = y.relay.admin.trustSchedule();
  assert.equal(schedule.openLeases[0].rootPhase, 'retired');
  assert.equal(schedule.openLeases[0].disposition, 'reauthenticate');

  // Over the wire: the retired connection keeps read access while the same
  // operator's successor credential, proven under root-b, re-authenticates.
  assert.equal((await http.call('receiver', 'GET', base)).status, 200);
  const denied = await http.call('receiver', 'POST', base + '/claim', { claim: id() });
  assert.equal(denied.status, 403);
  assert.equal(denied.value.error, 'trust_retired');
  const successor = { ...y.certs.receiver2, ca: y.certs.bundle.ca };
  const renewed = await exchange(http.address, successor, 'POST', base + '/claim', { claim: id() });
  assert.equal(renewed.status, 200);
  const again = await exchange(http.address, successor, 'GET', base + '/content?lease=' + renewed.value.lease);
  assert.equal(again.status, 200);
  assert.equal(again.value.envelopeDigest, d.envelopeDigest);
  const receipt = await exchange(http.address, successor, 'POST', base + '/receipt',
    { lease: renewed.value.lease, outcome: 'accepted', envelopeDigest: d.envelopeDigest });
  assert.equal(receipt.value.result, 'accepted');

  const history = y.relay.history(y.peer('receiver'), d.delivery, { after: 0, limit: 20 }).items;
  assert.deepEqual(history.map((entry) => entry.action),
    ['deposited', 'claimed', 'download-authorized', 'claimed', 'download-authorized', 'receipt-recorded']);
  assert.equal(history[1].facts.root, y.roots.a);
  assert.equal(history[3].facts.root, y.roots.b);
  assert.equal(y.relay.admin.reconcile(d.delivery).consistent, true);
  assert.deepEqual(y.errors, []);
});

test('a final receipt committed under a root stays confirmable after the root retires', async (t) => {
  const y = workbench(t, { transition: true });
  const d = y.deposit(y.capsule());
  let delivered = false;
  const http = await y.network((service) => ({
    ...service,
    acknowledge(...args) {
      const committed = service.acknowledge(...args);
      if (!delivered) {
        delivered = true;
        throw new Error('simulated interruption after durable receipt');
      }
      return committed;
    },
  }));
  const config = {
    address: http.address, delivery: d.delivery, tls: y.certs.receiver, openKey: y.key.privateKey,
    journal: join(y.root, 'collector.sqlite'), out: join(y.root, 'received.bin'),
  };
  await assert.rejects(collect(config), { code: 'relay_failure' });
  assert.equal(y.relay.inspect(y.peer('sender'), d.delivery).status, 'acknowledged');

  y.relay.admin.trust({ root: y.roots.a, label: 'root-a', phase: 'closing' });
  y.relay.admin.trust({ root: y.roots.a, label: 'root-a', phase: 'retired' });
  const revived = await collect(config);
  assert.equal(revived.receipt.result, 'accepted');
  assert.equal(revived.verifiedBy, y.roots.a);
  assert.deepEqual((await collect(config)).receipt, revived.receipt);
  const history = y.relay.history(y.peer('receiver'), d.delivery, { after: 0, limit: 20 }).items;
  assert.deepEqual(history.map((entry) => entry.action),
    ['deposited', 'claimed', 'download-authorized', 'receipt-recorded']);
  assert.equal(y.relay.admin.reconcile(d.delivery).consistent, true);
  assert.equal(y.errors.length, 1);
  assert.match(y.errors[0].message, /after durable receipt/);
});

test('operator and route names are no substitute for root membership', async (t) => {
  const y = workbench(t, { transition: true });
  const http = await y.network();
  const stranger = { credential: y.fingerprint.receiver, root: 'f'.repeat(64) };
  assert.throws(() => y.relay.routes(stranger, { after: '', limit: 10 }), { code: 'trust_unregistered' });
  assert.throws(() => y.relay.deposit({ credential: y.fingerprint.sender, root: 'f'.repeat(64) }, y.capsule()),
    { code: 'trust_unregistered' });

  y.relay.admin.trust({ root: y.roots.a, label: 'root-a', phase: 'retired' });
  // Same operator name, same route, retired root: still refused. The
  // successor credential of the same operator keeps full access.
  assert.throws(() => y.deposit(y.capsule()), { code: 'trust_retired' });
  const made = y.deposit(y.capsule(), y.peer('sender2'));
  assert.equal(made.status, 'available');
  const denied = await http.call('receiver', 'POST', `/v1/deliveries/${made.delivery}/claim`, { claim: id() });
  assert.equal(denied.value.error, 'trust_retired');
  const successor = { ...y.certs.receiver2, ca: y.certs.bundle.ca };
  const granted = await exchange(http.address, successor, 'POST', `/v1/deliveries/${made.delivery}/claim`,
    { claim: id() });
  assert.equal(granted.status, 200);
  assert.deepEqual(y.errors, []);
});

test('trust phases move only forward and every transition is recorded', (t) => {
  const y = workbench(t, { transition: true });
  const again = y.relay.admin.trust({ root: y.roots.a, label: 'root-a', phase: 'active' });
  assert.equal(again.phase, 'active');
  assert.throws(() => y.relay.admin.trust({ root: y.roots.a, label: 'other-label', phase: 'closing' }),
    { code: 'trust_conflict' });
  assert.throws(() => y.relay.admin.trust({ root: 'e'.repeat(64), label: 'root-a', phase: 'active' }),
    { code: 'trust_conflict' });
  y.relay.admin.trust({ root: y.roots.a, label: 'root-a', phase: 'closing' });
  assert.throws(() => y.relay.admin.trust({ root: y.roots.a, label: 'root-a', phase: 'active' }),
    { code: 'trust_regression' });
  const retired = y.relay.admin.trust({ root: y.roots.a, label: 'root-a', phase: 'retired' });
  assert.equal(retired.phase, 'retired');
  assert.throws(() => y.relay.admin.trust({ root: y.roots.a, label: 'root-a', phase: 'closing' }),
    { code: 'trust_regression' });
  const events = y.relay.admin.history({ after: 0, limit: 50 }).items
    .filter((entry) => entry.action.startsWith('trust-'));
  assert.deepEqual(events.map((entry) => entry.action),
    ['trust-registered', 'trust-registered', 'trust-phased', 'trust-phased']);
  assert.deepEqual(events.at(-1).facts, { root: y.roots.a, label: 'root-a', from: 'closing', to: 'retired' });
  const schedule = y.relay.admin.trustSchedule();
  assert.deepEqual(schedule.roots.map((entry) => [entry.label, entry.phase]),
    [['root-a', 'retired'], ['root-b', 'active']]);
});

test('clients learn which configured root verified the service and never fall back', async (t) => {
  const y = workbench(t, { transition: true });
  const http = await y.network();
  const viaOld = await http.call('receiver', 'GET', '/v1/routes');
  assert.equal(viaOld.status, 200);
  assert.equal(viaOld.root, y.roots.a);
  const successor = { ...y.certs.receiver2, ca: y.certs.bundle.ca };
  const viaNew = await exchange(http.address, successor, 'GET', '/v1/routes');
  assert.equal(viaNew.status, 200);
  assert.equal(viaNew.root, y.roots.a);
  // The same successor credential configured with only its own root cannot
  // verify the service certificate and the request fails instead of falling
  // back to an unauthenticated connection.
  await assert.rejects(exchange(http.address, y.certs.receiver2, 'GET', '/v1/routes'));
  await assert.rejects(exchange(http.address, { ...y.certs.receiver, ca: y.certs.sender2.ca }, 'GET', '/v1/routes'));
  assert.deepEqual(y.errors, []);
});

const V1_SCHEMA = `
CREATE TABLE IF NOT EXISTS operators (
  id TEXT PRIMARY KEY,
  institution TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('sender', 'recipient'))
) STRICT;
CREATE TABLE IF NOT EXISTS credentials (
  fingerprint TEXT PRIMARY KEY,
  operator TEXT NOT NULL REFERENCES operators(id),
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1))
) STRICT;
CREATE TABLE IF NOT EXISTS routes (
  id TEXT PRIMARY KEY,
  sender TEXT NOT NULL REFERENCES operators(id),
  recipient TEXT NOT NULL REFERENCES operators(id),
  current INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS revisions (
  route TEXT NOT NULL REFERENCES routes(id),
  revision INTEGER NOT NULL,
  purpose TEXT NOT NULL,
  sealing_key TEXT NOT NULL,
  sealing_fingerprint TEXT NOT NULL,
  lifetime INTEGER NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (route, revision)
) STRICT;
CREATE TABLE IF NOT EXISTS deliveries (
  id INTEGER PRIMARY KEY,
  sender TEXT NOT NULL REFERENCES operators(id),
  recipient TEXT NOT NULL REFERENCES operators(id),
  request TEXT NOT NULL,
  route TEXT NOT NULL,
  revision INTEGER NOT NULL,
  envelope_digest TEXT NOT NULL,
  envelope_json TEXT NOT NULL,
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','acknowledged','withdrawn','rejected')),
  UNIQUE (sender, request),
  FOREIGN KEY (route, revision) REFERENCES revisions(route, revision)
) STRICT;
CREATE TABLE IF NOT EXISTS leases (
  id TEXT PRIMARY KEY,
  delivery INTEGER NOT NULL REFERENCES deliveries(id),
  operator TEXT NOT NULL REFERENCES operators(id),
  credential TEXT NOT NULL REFERENCES credentials(fingerprint),
  offered INTEGER NOT NULL,
  deadline INTEGER NOT NULL,
  downloaded_at INTEGER,
  finished_at INTEGER,
  result TEXT CHECK (result IN ('accepted', 'unreadable')),
  UNIQUE(delivery, id)
) STRICT;
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  kind TEXT NOT NULL,
  actor TEXT NOT NULL,
  route TEXT REFERENCES routes(id),
  delivery INTEGER REFERENCES deliveries(id),
  details TEXT NOT NULL
) STRICT;`;

test('a version 1 database migrates: legacy leases keep their weight and new leases record their root', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'clinic-relay-migration-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = localCertificates(directory);
  const rootA = certificateFingerprint(certs.server.ca);
  const sender = certificateFingerprint(certs.sender.cert);
  const receiver = certificateFingerprint(certs.receiver.cert);
  const database = join(directory, 'relay.sqlite');
  const legacy = new DatabaseSync(database);
  legacy.exec(V1_SCHEMA + ' PRAGMA user_version = 1;');
  legacy.prepare('INSERT INTO operators VALUES (?, ?, ?)').run('lab', 'central-lab', 'sender');
  legacy.prepare('INSERT INTO operators VALUES (?, ?, ?)').run('board', 'east-hospital', 'recipient');
  legacy.prepare('INSERT INTO credentials VALUES (?, ?, 1)').run(sender, 'lab');
  legacy.prepare('INSERT INTO credentials VALUES (?, ?, 1)').run(receiver, 'board');
  legacy.prepare('INSERT INTO routes VALUES (?, ?, ?, 1)').run('case-review', 'lab', 'board');
  legacy.prepare(`INSERT INTO revisions(route, revision, purpose, sealing_key, sealing_fingerprint, lifetime,
    enabled, recorded_at) VALUES (?, 1, 'review', ?, ?, 90000, 1, ?)`)
    .run('case-review', 'a'.repeat(44), 'b'.repeat(64), NOW - 1000);
  legacy.prepare(`INSERT INTO deliveries(sender, recipient, request, route, revision, envelope_digest,
    envelope_json, created, expires, state) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, 'pending')`)
    .run('lab', 'board', id(), 'case-review', 'c'.repeat(64), '{}', NOW - 1000, NOW + 75_000);
  legacy.prepare('INSERT INTO leases(id, delivery, operator, credential, offered, deadline) VALUES (?, 1, ?, ?, ?, ?)')
    .run(id(), 'board', receiver, NOW - 1000, NOW + 29_000);
  legacy.close();

  let at = NOW;
  const relay = createRelay({ database, clock: () => at });
  t.after(() => relay.close());
  const version = new DatabaseSync(database);
  try {
    assert.equal(version.prepare('PRAGMA user_version').get().user_version, 2);
    const columns = version.prepare("SELECT name FROM pragma_table_info('leases')").all().map((c) => c.name);
    assert.ok(columns.includes('root'));
  } finally {
    version.close();
  }
  relay.admin.trust({ root: rootA, label: 'root-a', phase: 'active' });
  const board = { credential: receiver, root: rootA };
  // The pre-migration lease has no recorded root; while live it still blocks.
  assert.throws(() => relay.claim(board, 1, { claim: id() }), { code: 'claim_busy' });
  let schedule = relay.admin.trustSchedule();
  assert.equal(schedule.openLeases.length, 1);
  assert.equal(schedule.openLeases[0].rootPhase, 'unknown');
  assert.equal(schedule.openLeases[0].disposition, 'continuable');
  at = NOW + 29_001;
  schedule = relay.admin.trustSchedule();
  assert.equal(schedule.openLeases[0].disposition, 'expired');
  const renewed = relay.claim(board, 1, { claim: id() });
  schedule = relay.admin.trustSchedule();
  const recorded = schedule.openLeases.find((lease) => lease.lease === renewed.lease);
  assert.equal(recorded.root, rootA);
  assert.equal(recorded.rootPhase, 'active');
  assert.equal(recorded.disposition, 'continuable');
});
