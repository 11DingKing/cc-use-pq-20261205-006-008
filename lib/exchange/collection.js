import { permit } from '../control/trust.js';
import { choice, digest, exact, expect, operationId } from '../format.js';
import { record } from './history.js';
import { available, findDelivery } from './mailbox.js';

const LEASE_MS = 30_000;

function leaseView(row) {
  return {
    lease: row.id, delivery: row.delivery, issuedAt: row.offered,
    expiresAt: row.deadline, downloadedAt: row.downloaded_at,
    result: row.result, finishedAt: row.finished_at,
  };
}

function usable(q, delivery, now) {
  expect(available(q, delivery, now) === 'available', 'delivery_unavailable',
    'Delivery is no longer available for collection', 409);
}

function ownedLease(q, actor, delivery, token) {
  const lease = q.get('SELECT * FROM leases WHERE id = ? AND delivery = ?', token, delivery.id);
  expect(lease && lease.operator === actor.id && lease.credential === actor.fingerprint,
    'lease_missing', 'Collection authority is absent for this certificate', 404);
  return lease;
}

function leaseEvent(q, actor, row, at, kind, details) {
  record(q, at, kind, actor.id, { route: row.route, delivery: row.id, details });
}

export function claim(q, actor, deliveryId, value, now, grant) {
  exact(value, ['claim'], 'collection claim');
  const token = operationId(value.claim, 'claim');
  const delivery = findDelivery(q, actor, deliveryId);
  const previous = q.get('SELECT * FROM leases WHERE id = ?', token);
  if (previous) {
    expect(previous.operator === actor.id && previous.delivery === deliveryId &&
      previous.credential === actor.fingerprint, 'claim_conflict', 'Claim identity is already used', 409);
    permit(grant, 'resume');
    expect(previous.deadline > now, 'lease_expired', 'Collection authority has expired', 409);
    return leaseView(previous);
  }
  permit(grant, 'start');
  usable(q, delivery, now);
  // A lease blocks further claims only while its own trust basis could still
  // use it; a retired root leaves the delivery open to qualified credentials.
  const active = q.get(`
    SELECT l.id FROM leases l
      JOIN credentials c ON c.fingerprint = l.credential
      LEFT JOIN trust_roots t ON t.fingerprint = l.root
    WHERE l.delivery = ? AND l.deadline > ? AND l.finished_at IS NULL AND c.enabled = 1
      AND (l.root IS NULL OR t.phase <> 'retired')
    LIMIT 1`, delivery.id, now);
  expect(!active, 'claim_busy', 'Another collection authority is still active', 409);
  const deadline = Math.min(now + LEASE_MS, delivery.expires);
  const row = q.get(`
    INSERT INTO leases(id, delivery, operator, credential, offered, deadline, root)
    VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *`,
  token, delivery.id, actor.id, actor.fingerprint, now, deadline, grant.root);
  leaseEvent(q, actor, delivery, now, 'claimed', { lease: token, deadline, root: grant.root });
  return leaseView(row);
}

export function authorizeRead(q, actor, deliveryId, token, now, grant) {
  const delivery = findDelivery(q, actor, deliveryId);
  permit(grant, 'resume');
  const lease = ownedLease(q, actor, delivery, token);
  usable(q, delivery, now);
  expect(lease.deadline > now, 'lease_expired', 'Collection authority has expired', 409);
  if (lease.downloaded_at === null) {
    q.run('UPDATE leases SET downloaded_at = ? WHERE id = ?', now, token);
    leaseEvent(q, actor, delivery, now, 'download-authorized', { lease: token, root: grant.root });
  }
  return { delivery: delivery.id, envelopeDigest: delivery.envelope_digest, capsule: JSON.parse(delivery.envelope_json) };
}

export function acknowledge(q, actor, deliveryId, value, now, grant) {
  exact(value, ['lease', 'outcome', 'envelopeDigest'], 'receipt request');
  const token = operationId(value.lease, 'lease');
  const outcome = choice(value.outcome, 'outcome', ['accepted', 'unreadable']);
  const envelopeDigest = digest(value.envelopeDigest, 'envelopeDigest');
  const delivery = findDelivery(q, actor, deliveryId);
  const lease = ownedLease(q, actor, delivery, token);
  expect(delivery.envelope_digest === envelopeDigest, 'digest_mismatch',
    'Receipt digest does not correspond to the delivery', 409);
  if (lease.finished_at !== null) {
    // An already submitted final receipt is a historical fact and stays
    // retrievable even after the issuing root has retired.
    expect(lease.result === outcome, 'receipt_conflict', 'A different receipt already exists', 409);
    return { ...leaseView(lease), envelopeDigest };
  }
  permit(grant, 'resume');
  usable(q, delivery, now);
  expect(lease.deadline > now, 'lease_expired', 'Collection authority has expired', 409);
  expect(lease.downloaded_at !== null, 'no_download', 'A download has not been authorized', 409);
  const updated = q.get('UPDATE leases SET finished_at = ?, result = ? WHERE id = ? RETURNING *',
    now, outcome, token);
  q.run('UPDATE deliveries SET state = ? WHERE id = ?',
    outcome === 'accepted' ? 'acknowledged' : 'rejected', delivery.id);
  leaseEvent(q, actor, delivery, now, 'receipt-recorded', { lease: token, outcome, envelopeDigest, root: grant.root });
  return { ...leaseView(updated), envelopeDigest };
}
