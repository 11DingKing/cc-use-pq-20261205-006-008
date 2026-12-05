import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { collect } from '../lib/sealed/recipient.js';
import { createRelay } from '../lib/relay.js';
import { id, NOW, OUTBOX, workbench } from './yard.js';

function setupCollect(y, http, delivery, name = 'received') {
  return {
    address: http.address, delivery, tls: y.certs.receiver, openKey: y.key.privateKey,
    journal: join(y.root, 'collector.sqlite'), out: join(y.root, `${name}.bin`),
  };
}

test('persistent collector safely repeats a receipt after a fail-after-commit response', async (t) => {
  const y = workbench(t);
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
  const config = setupCollect(y, http, d.delivery);
  await assert.rejects(collect(config), { code: 'relay_failure' });
  assert.equal(y.relay.inspect(y.peer('sender'), d.delivery).status, 'acknowledged');
  assert.deepEqual(readFileSync(config.out), OUTBOX);
  assert.equal(y.errors.length, 1);
  assert.match(y.errors[0].message, /after durable receipt/);

  const revived = await collect(config);
  assert.equal(revived.receipt.result, 'accepted');
  assert.equal(revived.verifiedBy, y.roots.a);
  assert.deepEqual((await collect(config)).receipt, revived.receipt);
  const history = y.relay.history(y.peer('sender'), d.delivery, { after: 0, limit: 20 }).items;
  assert.deepEqual(history.map((e) => e.action), [
    'deposited', 'claimed', 'download-authorized', 'receipt-recorded',
  ]);
  assert.equal(y.relay.admin.reconcile(d.delivery).consistent, true);
});

test('a file already verified survives an expired unacknowledged lease and can be confirmed under a fresh lease', async (t) => {
  const y = workbench(t);
  const d = y.deposit(y.capsule());
  let interrupted = true;
  const http = await y.network((service) => ({
    ...service,
    acknowledge(...args) {
      if (interrupted) {
        interrupted = false;
        throw new Error('simulated interruption before recording receipt');
      }
      return service.acknowledge(...args);
    },
  }));
  const config = setupCollect(y, http, d.delivery);
  await assert.rejects(collect(config), { code: 'relay_failure' });
  assert.equal(y.relay.inspect(y.peer('sender'), d.delivery).status, 'available');
  assert.deepEqual(readFileSync(config.out), OUTBOX);
  y.moveTime(NOW + 30_001);
  const receipt = await collect(config);
  assert.equal(receipt.receipt.result, 'accepted');
  assert.equal(receipt.receipt.issuedAt, NOW + 30_001);
  assert.deepEqual(readFileSync(config.out), OUTBOX);
  assert.equal(y.relay.admin.reconcile(d.delivery).leaseCount, 2);
});

test('a local file conflict stops collection before creating a relay receipt or granting a lease', async (t) => {
  const y = workbench(t);
  const d = y.deposit(y.capsule());
  const http = await y.network();
  const config = setupCollect(y, http, d.delivery);
  writeFileSync(config.out, 'previous unrelated data');
  await assert.rejects(collect(config), { code: 'output_conflict' });
  assert.equal(readFileSync(config.out, 'utf8'), 'previous unrelated data');
  assert.equal(y.relay.admin.reconcile(d.delivery).leaseCount, 0);
  assert.equal(y.relay.inspect(y.peer('sender'), d.delivery).status, 'available');
  assert.equal(existsSync(config.journal), true);
});

test('audit-write failure rolls back receipt state and allows exact retry after reopening the database', async (t) => {
  const y = workbench(t);
  const d = y.deposit(y.capsule());
  const lease = y.relay.claim(y.peer('receiver'), d.delivery, { claim: id() }).lease;
  y.relay.download(y.peer('receiver'), d.delivery, lease);
  const args = { lease, outcome: 'accepted', envelopeDigest: d.envelopeDigest };
  const inspect = new DatabaseSync(y.database);
  try {
    inspect.exec(`
      CREATE TRIGGER stop_receipt BEFORE INSERT ON events WHEN NEW.kind='receipt-recorded'
      BEGIN SELECT RAISE(ABORT, 'local failure during receipt commit'); END;
    `);
    assert.throws(() => y.relay.acknowledge(y.peer('receiver'), d.delivery, args), /receipt commit/);
    inspect.exec('DROP TRIGGER stop_receipt');
  } finally {
    inspect.close();
  }
  await y.reopen();
  assert.equal(y.relay.inspect(y.peer('sender'), d.delivery).status, 'available');
  assert.equal(y.relay.admin.reconcile(d.delivery).eventCount, 3);
  const receipt = y.relay.acknowledge(y.peer('receiver'), d.delivery, args);
  assert.equal(receipt.result, 'accepted');
  assert.equal(y.relay.admin.reconcile(d.delivery).eventCount, 4);
});

test('second database connection sees independent route and receipt state after concurrent-style gating', (t) => {
  const y = workbench(t);
  const d = y.deposit(y.capsule());
  const other = createRelay({ database: y.database, clock: () => NOW });
  t.after(() => other.close());
  const first = y.relay.claim(y.peer('receiver'), d.delivery, { claim: id() });
  assert.throws(() => other.claim(y.peer('receiver'), d.delivery, { claim: id() }), { code: 'claim_busy' });
  const authorized = other.download(y.peer('receiver'), d.delivery, first.lease);
  assert.equal(authorized.envelopeDigest, d.envelopeDigest);
  y.relay.withdraw(y.peer('sender'), d.delivery, { reason: 'sender-request' });
  assert.throws(() => other.download(y.peer('receiver'), d.delivery, first.lease),
    { code: 'delivery_unavailable' });
  assert.equal(other.admin.reconcile(d.delivery).consistent, true);
});

test('reconciliation detects inconsistent stored content and confirms an intact secondary delivery', (t) => {
  const y = workbench(t);
  const first = y.deposit(y.capsule());
  const second = y.deposit(y.capsule());
  const admin = new DatabaseSync(y.database);
  try {
    admin.prepare('UPDATE deliveries SET envelope_digest = ? WHERE id = ?').run('a'.repeat(64), first.delivery);
  } finally {
    admin.close();
  }
  const broken = y.relay.admin.reconcile(first.delivery);
  assert.equal(broken.consistent, false);
  assert.deepEqual(broken.problems, ['capsule-digest', 'deposit-event-mismatch']);
  assert.equal(y.relay.admin.reconcile(second.delivery).consistent, true);
});
