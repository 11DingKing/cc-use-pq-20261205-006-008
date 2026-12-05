export function record(q, at, kind, actor, { route = null, delivery = null, details = {} } = {}) {
  const result = q.run(`
    INSERT INTO events(at, kind, actor, route, delivery, details) VALUES (?, ?, ?, ?, ?, ?)`,
  at, kind, actor, route, delivery, JSON.stringify(details));
  return Number(result.lastInsertRowid);
}

function output(row) {
  return {
    id: row.id, at: row.at, action: row.kind, actor: row.actor,
    route: row.route, delivery: row.delivery, facts: JSON.parse(row.details),
  };
}

function page(rows, after, limit) {
  const items = rows.slice(0, limit).map(output);
  return { items, next: items.at(-1)?.id ?? after, more: rows.length > limit };
}

export function deliveryHistory(q, deliveryId, { after, limit }) {
  return page(q.all(`
    SELECT * FROM events WHERE delivery = ? AND id > ? ORDER BY id LIMIT ?`,
  deliveryId, after, limit + 1), after, limit);
}

export function administrativeHistory(q, { after, limit }) {
  return q.read(() => page(q.all(`
    SELECT * FROM events WHERE id > ? ORDER BY id LIMIT ?`, after, limit + 1), after, limit));
}
