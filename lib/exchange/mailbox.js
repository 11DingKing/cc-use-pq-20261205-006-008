import { currentRoute } from '../control/directory.js';
import { expect } from '../format.js';

export function findDelivery(q, actor, id) {
  const delivery = q.get('SELECT * FROM deliveries WHERE id = ?', id);
  expect(delivery && (delivery.sender === actor.id || delivery.recipient === actor.id),
    'delivery_missing', 'Delivery does not exist for this credential', 404);
  return delivery;
}

export function available(q, delivery, now) {
  if (delivery.state !== 'pending') {
    return delivery.state;
  }
  if (now >= delivery.expires) {
    return 'expired';
  }
  const route = currentRoute(q, delivery.route);
  if (!route?.enabled || route.revision !== delivery.revision) {
    return 'superseded';
  }
  return 'available';
}

export function metadata(q, delivery, now) {
  return {
    delivery: delivery.id,
    request: delivery.request,
    route: delivery.route,
    revision: delivery.revision,
    envelopeDigest: delivery.envelope_digest,
    sender: delivery.sender,
    recipient: delivery.recipient,
    createdAt: delivery.created,
    expiresAt: delivery.expires,
    status: available(q, delivery, now),
  };
}

export function showMailbox(q, actor, { after, limit }, now) {
  const rows = q.all(`
    SELECT * FROM deliveries
    WHERE id < ? AND (sender = ? OR recipient = ?) ORDER BY id DESC LIMIT ?`,
  after, actor.id, actor.id, limit + 1);
  const items = rows.slice(0, limit).map((row) => metadata(q, row, now));
  return { items, next: items.at(-1)?.delivery ?? after, more: rows.length > limit };
}
