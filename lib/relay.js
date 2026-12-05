import { openRepository } from './control/database.js';
import { createRoute, describeRoute, listedRoutes, reviseRoute } from './control/directory.js';
import { authenticated, disableCredential, enrol } from './control/trust.js';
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
    return transaction(() => work(authenticated(q, digest(peer, 'TLS fingerprint'), role), now()));
  }
  return {
    close: q.close,
    admin: {
      enrol: (input) => q.write(() => enrol(q, input, now())),
      disable: (input) => q.write(() => disableCredential(q, input, now())),
      create: (input) => q.write(() => createRoute(q, input, now())),
      revise: (input) => q.write(() => reviseRoute(q, input, now())),
      reconcile: (id) => reconcile(q, number(id, 'delivery', 1, Number.MAX_SAFE_INTEGER), now()),
      history: (page) => administrativeHistory(q, page),
    },
    route(peer, route) {
      return withActor(q.read, peer, null, (actor) => describeRoute(q, actor, slug(route, 'route')));
    },
    backlog(peer, route) {
      return withActor(q.read, peer, null, (actor, at) => routeBacklog(q, actor, slug(route, 'route'), at));
    },
    routes(peer, page) {
      return withActor(q.read, peer, null, (actor) => listedRoutes(q, actor, page.after, page.limit));
    },
    deposit(peer, input) {
      return withActor(q.write, peer, 'sender', (actor, at) => acceptDeposit(q, actor, parseCapsule(input), at));
    },
    mailbox(peer, page) {
      return withActor(q.read, peer, null, (actor, at) => showMailbox(q, actor, page, at));
    },
    inspect(peer, id) {
      return withActor(q.read, peer, null, (actor, at) => metadata(q, findDelivery(q, actor, id), at));
    },
    withdraw(peer, id, input) {
      return withActor(q.write, peer, 'sender', (actor, at) => withdraw(q, actor, id, input, at));
    },
    claim(peer, id, input) {
      return withActor(q.write, peer, 'recipient', (actor, at) => claim(q, actor, id, input, at));
    },
    download(peer, id, token) {
      return withActor(q.write, peer, 'recipient',
        (actor, at) => authorizeRead(q, actor, id, operationId(token, 'lease'), at));
    },
    acknowledge(peer, id, input) {
      return withActor(q.write, peer, 'recipient', (actor, at) => acknowledge(q, actor, id, input, at));
    },
    history(peer, id, page) {
      return withActor(q.read, peer, null, (actor) => {
        const delivery = findDelivery(q, actor, id);
        return deliveryHistory(q, delivery.id, page);
      });
    },
  };
}
