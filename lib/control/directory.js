import { choice, exact, expect, MAX_REVISION, number, slug } from '../format.js';
import { MAX_LIFETIME, MIN_LIFETIME, PURPOSES, sealingKey } from '../sealed/capsule.js';
import { record } from '../exchange/history.js';
import { getOperator } from './trust.js';

export function currentRoute(q, id) {
  return q.get(`
    SELECT r.id, r.sender, r.recipient, v.* FROM routes r
      JOIN revisions v ON v.route = r.id AND v.revision = r.current
    WHERE r.id = ?`, id);
}

export function routeDescription(row) {
  return {
    route: row.id, revision: row.revision, sender: row.sender, recipient: row.recipient,
    purpose: row.purpose, sealingKey: row.sealing_key, sealingFingerprint: row.sealing_fingerprint,
    maxLifetimeMs: row.lifetime, enabled: Boolean(row.enabled),
  };
}

function routeSettings(input, creation) {
  const shared = ['purpose', 'sealingKey', 'maxLifetimeMs', 'enabled'];
  exact(input, creation ? [...shared, 'route', 'sender', 'recipient'] : [...shared, 'route', 'expectedRevision'],
    creation ? 'route creation' : 'route revision');
  expect(typeof input.enabled === 'boolean', 'invalid_enabled', 'enabled must be a boolean');
  return {
    route: slug(input.route, 'route'),
    purpose: choice(input.purpose, 'purpose', PURPOSES),
    key: input.sealingKey,
    fingerprint: sealingKey(input.sealingKey).fingerprint,
    maxLifetime: number(input.maxLifetimeMs, 'maxLifetimeMs', MIN_LIFETIME, MAX_LIFETIME),
    enabled: input.enabled ? 1 : 0,
  };
}

function writeRevision(q, settings, revision, now) {
  q.run(`
    INSERT INTO revisions(route, revision, purpose, sealing_key, sealing_fingerprint, lifetime, enabled, recorded_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, settings.route, revision, settings.purpose, settings.key,
  settings.fingerprint, settings.maxLifetime, settings.enabled, now);
  record(q, now, 'route-revision', 'local-admin', { route: settings.route, details: {
    revision, purpose: settings.purpose, sealingFingerprint: settings.fingerprint,
    maxLifetimeMs: settings.maxLifetime, enabled: Boolean(settings.enabled),
  } });
}

export function createRoute(q, input, now) {
  const settings = routeSettings(input, true);
  const sender = getOperator(q, slug(input.sender, 'sender'), 'sender');
  const recipient = getOperator(q, slug(input.recipient, 'recipient'), 'recipient');
  expect(sender.institution !== recipient.institution, 'same_institution', 'Route must connect institutions');
  expect(!currentRoute(q, settings.route), 'route_exists', 'Route already exists', 409);
  q.run('INSERT INTO routes VALUES (?, ?, ?, 1)', settings.route, sender.id, recipient.id);
  writeRevision(q, settings, 1, now);
  return routeDescription(currentRoute(q, settings.route));
}

export function reviseRoute(q, input, now) {
  const settings = routeSettings(input, false);
  const previous = currentRoute(q, settings.route);
  expect(previous, 'route_missing', 'Route is not registered', 404);
  const expected = number(input.expectedRevision, 'expectedRevision', 1, MAX_REVISION);
  expect(previous.revision === expected, 'revision_conflict', 'Route revision changed', 409);
  expect(expected < MAX_REVISION, 'revision_limit', 'Route revision exhausted', 409);
  const revision = expected + 1;
  writeRevision(q, settings, revision, now);
  q.run('UPDATE routes SET current = ? WHERE id = ?', revision, settings.route);
  return routeDescription(currentRoute(q, settings.route));
}

export function describeRoute(q, actor, id) {
  const route = currentRoute(q, id);
  expect(route && [route.sender, route.recipient].includes(actor.id),
    'route_missing', 'Route is not registered for this credential', 404);
  return routeDescription(route);
}

export function listedRoutes(q, actor, after, limit) {
  const rows = q.all(`
    SELECT r.id, r.sender, r.recipient, v.* FROM routes r
      JOIN revisions v ON v.route = r.id AND v.revision = r.current
    WHERE r.id > ? AND (r.sender = ? OR r.recipient = ?)
    ORDER BY r.id LIMIT ?`, after, actor.id, actor.id, limit + 1);
  const items = rows.slice(0, limit).map(routeDescription);
  return { items, next: items.at(-1)?.route ?? after, more: rows.length > limit };
}
