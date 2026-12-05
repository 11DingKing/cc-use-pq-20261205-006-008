import { decimal, expect, MAX_PAGE, Rejected, slug } from '../format.js';

function selectQuery(url, fields) {
  const known = {};
  for (const [name, value] of url.searchParams) {
    expect(fields.includes(name) && !Object.hasOwn(known, name), 'invalid_query',
      'Unknown or repeated query parameter');
    known[name] = value;
  }
  return known;
}

function asPage(url, mode) {
  const { after, limit } = selectQuery(url, ['after', 'limit']);
  return {
    after: mode === 'route'
      ? (after ? slug(after, 'after') : '')
      : decimal(after ?? (mode === 'mailbox' ? String(Number.MAX_SAFE_INTEGER) : '0'),
        'after', 0, Number.MAX_SAFE_INTEGER),
    limit: decimal(limit ?? '25', 'limit', 1, MAX_PAGE),
  };
}

function noQuery(url, result) {
  selectQuery(url, []);
  return result;
}

export function plan(relay, method, url, peer) {
  const path = url.pathname;
  if (method === 'GET' && path === '/v1/routes') {
    return { run: () => relay.routes(peer, asPage(url, 'route')) };
  }
  if (method === 'GET' && path === '/v1/deliveries') {
    return { run: () => relay.mailbox(peer, asPage(url, 'mailbox')) };
  }
  if (method === 'POST' && path === '/v1/deliveries') {
    return noQuery(url, { body: true, run: (input) => {
      const outcome = relay.deposit(peer, input);
      return { status: outcome.created ? 201 : 200, value: outcome.delivery };
    }, formatted: true });
  }
  const backlog = /^\/v1\/routes\/([^/]+)\/backlog$/.exec(path);
  if (method === 'GET' && backlog) {
    return noQuery(url, { run: () => relay.backlog(peer, backlog[1]) });
  }
  const route = /^\/v1\/routes\/([^/]+)$/.exec(path);
  if (method === 'GET' && route) {
    return noQuery(url, { run: () => relay.route(peer, route[1]) });
  }
  const match = /^\/v1\/deliveries\/([^/]+)(?:\/(history|claim|content|receipt|withdraw))?$/.exec(path);
  if (match) {
    const delivery = decimal(match[1], 'delivery', 1, Number.MAX_SAFE_INTEGER);
    const operation = match[2];
    if (method === 'GET' && operation === undefined) {
      return noQuery(url, { run: () => relay.inspect(peer, delivery) });
    }
    if (method === 'GET' && operation === 'history') {
      return { run: () => relay.history(peer, delivery, asPage(url, 'history')) };
    }
    if (method === 'GET' && operation === 'content') {
      const { lease } = selectQuery(url, ['lease']);
      return { run: () => relay.download(peer, delivery, lease) };
    }
    if (method === 'POST' && operation === 'claim') {
      return noQuery(url, { body: true, run: (input) => relay.claim(peer, delivery, input) });
    }
    if (method === 'POST' && operation === 'receipt') {
      return noQuery(url, { body: true, run: (input) => relay.acknowledge(peer, delivery, input) });
    }
    if (method === 'POST' && operation === 'withdraw') {
      return noQuery(url, { body: true, run: (input) => relay.withdraw(peer, delivery, input) });
    }
  }
  throw new Rejected(404, 'route_missing', 'Unknown HTTP operation');
}
