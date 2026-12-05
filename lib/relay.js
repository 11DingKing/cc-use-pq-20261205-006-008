import { openRepository } from './control/database.js';
import { createRoute, describeRoute, listedRoutes, reviseRoute } from './control/directory.js';
import { applyTrust, authenticated, disableCredential, enrol, qualified, trustSchedule } from './control/trust.js';
import { routeBacklog } from './exchange/backlog.js';
import { acknowledge, authorizeRead, claim } from './exchange/collection.js';
import { acceptDeposit, withdraw } from './exchange/deposit.js';
import { administrativeHistory, deliveryHistory } from './exchange/history.js';
import { reconcile } from './exchange/reconcile.js';
import { findDelivery, metadata, showMailbox } from './exchange/mailbox.js';
import { digest, MAX_TIME, number, operationId, slug } from './format.js';
import { parseCapsule } from './sealed/capsule.js';

export function createRelay({ database, clock = Date.now }) {
  const q = openRepository(database);
  const now = () => number(clock(), 'server time', 1, MAX_TIME);
  function withActor(transaction, peer, role, work) {
    return transaction(() => {
      const actor = authenticated(q, digest(peer.credential, 'TLS fingerprint'), role);
      const grant = qualified(q, digest(peer.root, 'trust root'));
      return work(actor, grant, now());
    });
  }
  return {
    close: q.close,
    admin: {
      enrol: (input) => q.write(() => enrol(q, input, now())),
      disable: (input) => q.write(() => disableCredential(q, input, now())),
      create: (input) => q.write(() => createRoute(q, input, now())),
      revise: (input) => q.write(() => reviseRoute(q, input, now())),
      trust: (input) => q.write(() => applyTrust(q, input, now())),
      trustSchedule: () => q.read(() => trustSchedule(q, now())),
      reconcile: (id) => reconcile(q, number(id, 'delivery', 1, Number.MAX_SAFE_INTEGER), now()),
      history: (page) => administrativeHistory(q, page),
    },
    route(peer, route) {
      return withActor(q.read, peer, null, (actor) => describeRoute(q, actor, slug(route, 'route')));
    },
    backlog(peer, route) {
      return withActor(q.read, peer, null, (actor, grant, at) => routeBacklog(q, actor, slug(route, 'route'), at));
    },
    routes(peer, page) {
      return withActor(q.read, peer, null, (actor) => listedRoutes(q, actor, page.after, page.limit));
    },
    deposit(peer, input) {
      return withActor(q.write, peer, 'sender', (actor, grant, at) =>
        acceptDeposit(q, actor, parseCapsule(input), at, grant));
    },
    mailbox(peer, page) {
      return withActor(q.read, peer, null, (actor, grant, at) => showMailbox(q, actor, page, at));
    },
    inspect(peer, id) {
      return withActor(q.read, peer, null, (actor, grant, at) => metadata(q, findDelivery(q, actor, id), at));
    },
    withdraw(peer, id, input) {
      return withActor(q.write, peer, 'sender', (actor, grant, at) => withdraw(q, actor, id, input, at, grant));
    },
    claim(peer, id, input) {
      return withActor(q.write, peer, 'recipient', (actor, grant, at) => claim(q, actor, id, input, at, grant));
    },
    download(peer, id, token) {
      return withActor(q.write, peer, 'recipient',
        (actor, grant, at) => authorizeRead(q, actor, id, operationId(token, 'lease'), at, grant));
    },
    acknowledge(peer, id, input) {
      return withActor(q.write, peer, 'recipient', (actor, grant, at) => acknowledge(q, actor, id, input, at, grant));
    },
    history(peer, id, page) {
      return withActor(q.read, peer, null, (actor) => {
        const delivery = findDelivery(q, actor, id);
        return deliveryHistory(q, delivery.id, page);
      });
    },
  };
}
