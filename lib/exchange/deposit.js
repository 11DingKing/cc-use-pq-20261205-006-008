import { currentRoute } from '../control/directory.js';
import { permit } from '../control/trust.js';
import { choice, exact, expect } from '../format.js';
import { record } from './history.js';
import { findDelivery, metadata } from './mailbox.js';

export function acceptDeposit(q, actor, capsule, now, grant) {
  const header = capsule.capsule.header;
  const existing = q.get('SELECT * FROM deliveries WHERE sender = ? AND request = ?', actor.id, header.request);
  if (existing) {
    // Retrying an already recorded capsule only reads back a historical fact,
    // so it stays available to every registered phase.
    expect(existing.envelope_digest === capsule.digest, 'request_reused',
      'Request identity already records a different capsule', 409);
    return { created: false, delivery: metadata(q, existing, now) };
  }
  permit(grant, 'start');
  const route = currentRoute(q, header.route);
  expect(route?.sender === actor.id, 'route_missing', 'Route is not registered for this credential', 404);
  expect(route.enabled && route.revision === header.revision, 'route_changed',
    'Route is no longer accepting this revision', 409);
  expect(route.purpose === header.purpose && route.sealing_fingerprint === header.recipientKey,
    'route_mismatch', 'Capsule purpose or recipient key does not match the route', 409);
  expect(header.expires > now && header.expires - now <= route.lifetime,
    'expiry_not_allowed', 'Capsule end time exceeds the route policy', 409);
  const row = q.get(`
    INSERT INTO deliveries(sender, recipient, request, route, revision, envelope_digest, envelope_json,
      created, expires, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending') RETURNING *`,
  actor.id, route.recipient, header.request, header.route, header.revision,
  capsule.digest, capsule.canonical, now, header.expires);
  record(q, now, 'deposited', actor.id, {
    route: row.route, delivery: row.id,
    details: { envelopeDigest: capsule.digest, revision: row.revision, root: grant.root },
  });
  return { created: true, delivery: metadata(q, row, now) };
}

export function withdraw(q, actor, deliveryId, value, now, grant) {
  exact(value, ['reason'], 'withdrawal');
  const reason = choice(value.reason, 'reason', ['superseded-copy', 'wrong-context', 'sender-request']);
  const row = findDelivery(q, actor, deliveryId);
  if (row.state === 'withdrawn') {
    const event = q.get("SELECT details FROM events WHERE delivery = ? AND kind = 'withdrawn'", row.id);
    expect(JSON.parse(event.details).reason === reason, 'withdrawal_conflict',
      'Delivery has already been withdrawn for a different reason', 409);
    return metadata(q, row, now);
  }
  permit(grant, 'resume');
  expect(row.state === 'pending', 'delivery_final', 'Delivery already has a terminal receipt', 409);
  const updated = q.get(`UPDATE deliveries SET state = 'withdrawn' WHERE id = ? RETURNING *`, row.id);
  record(q, now, 'withdrawn', actor.id, { route: row.route, delivery: row.id, details: { reason, root: grant.root } });
  return metadata(q, updated, now);
}
