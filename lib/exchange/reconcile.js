import { expect } from '../format.js';
import { parseCapsule } from '../sealed/capsule.js';
import { metadata } from './mailbox.js';

function capsuleFacts(row, revision, problems) {
  if (!revision) {
    problems.push('missing-route-revision');
    return;
  }
  try {
    const { canonical, digest, capsule } = parseCapsule(JSON.parse(row.envelope_json));
    if (canonical !== row.envelope_json || digest !== row.envelope_digest) {
      problems.push('capsule-digest');
    }
    const { header } = capsule;
    if (header.route !== row.route || header.revision !== row.revision ||
        header.request !== row.request || header.expires !== row.expires ||
        header.purpose !== revision.purpose || header.recipientKey !== revision.sealing_fingerprint) {
      problems.push('capsule-route-binding');
    }
    if (row.created >= row.expires || row.expires - row.created > revision.lifetime) {
      problems.push('capsule-lifetime');
    }
  } catch {
    problems.push('invalid-stored-capsule');
  }
}

function collectEvents(q, row, problems) {
  const result = new Map();
  for (const event of q.all('SELECT * FROM events WHERE delivery = ? ORDER BY id', row.id)) {
    if (event.route !== row.route) {
      problems.push('event-route');
    }
    let fields;
    try {
      fields = JSON.parse(event.details);
      expect(fields && typeof fields === 'object' && !Array.isArray(fields), 'event_fields', 'Invalid event');
    } catch {
      problems.push('event-details');
      continue;
    }
    const bucket = result.get(event.kind) ?? [];
    bucket.push({ ...event, fields });
    result.set(event.kind, bucket);
  }
  return result;
}

function one(events, name, predicate, must, problems) {
  const matches = (events.get(name) ?? []).filter(predicate);
  if (matches.length !== (must ? 1 : 0)) {
    problems.push(name + '-count');
  }
  return matches[0];
}

function leaseFacts(q, row, lease, events, problems) {
  const belongs = (evt) => evt.fields.lease === lease.id;
  const claimed = one(events, 'claimed', belongs, true, problems);
  const downloaded = one(events, 'download-authorized', belongs, lease.downloaded_at !== null, problems);
  const finished = one(events, 'receipt-recorded', belongs, lease.finished_at !== null, problems);
  if (lease.operator !== row.recipient || lease.deadline <= lease.offered || lease.deadline > row.expires) {
    problems.push('invalid-lease-authority');
  }
  if (lease.root !== null) {
    // The trust basis recorded at claim time must still resolve to a
    // registered root, and every event for this lease must agree with it.
    if (!q.get('SELECT fingerprint FROM trust_roots WHERE fingerprint = ?', lease.root)) {
      problems.push('lease-root-unknown');
    }
    if (claimed && claimed.fields.root !== lease.root) {
      problems.push('claim-root-mismatch');
    }
    if (downloaded && downloaded.fields.root !== lease.root) {
      problems.push('download-root-mismatch');
    }
    if (finished && finished.fields.root !== lease.root) {
      problems.push('receipt-root-mismatch');
    }
  }
  if (claimed && (claimed.at !== lease.offered || claimed.fields.deadline !== lease.deadline ||
      claimed.actor !== lease.operator)) {
    problems.push('claim-event-mismatch');
  }
  if (downloaded && (downloaded.at !== lease.downloaded_at || downloaded.actor !== lease.operator ||
        !claimed || claimed.id >= downloaded.id || downloaded.at >= lease.deadline)) {
    problems.push('download-event-mismatch');
  }
  if (finished && (finished.at !== lease.finished_at || finished.fields.outcome !== lease.result ||
      finished.fields.envelopeDigest !== row.envelope_digest || finished.actor !== lease.operator ||
      !downloaded || downloaded.id >= finished.id || finished.at >= lease.deadline)) {
    problems.push('receipt-event-mismatch');
  }
}

function terminalFacts(row, events, leases, problems) {
  const withdrawn = one(events, 'withdrawn', () => true, row.state === 'withdrawn', problems);
  if (withdrawn && withdrawn.actor !== row.sender) {
    problems.push('withdrawal-actor');
  }
  const final = leases.filter((lease) => lease.finished_at !== null);
  const finalCount = ['acknowledged', 'rejected'].includes(row.state) ? 1 : 0;
  if (final.length !== finalCount) {
    problems.push('final-receipt-count');
  }
  if (finalCount && final[0]?.result !== (row.state === 'acknowledged' ? 'accepted' : 'unreadable')) {
    problems.push('final-receipt-outcome');
  }
}

export function reconcile(q, id, now) {
  return q.read(() => {
    const row = q.get('SELECT * FROM deliveries WHERE id = ?', id);
    expect(row, 'delivery_missing', 'Unknown delivery', 404);
    const problems = [];
    const route = q.get('SELECT * FROM routes WHERE id = ?', row.route);
    if (!route || row.sender !== route.sender || row.recipient !== route.recipient) {
      problems.push('delivery-principals');
    }
    const revision = q.get('SELECT * FROM revisions WHERE route = ? AND revision = ?', row.route, row.revision);
    capsuleFacts(row, revision, problems);
    const events = collectEvents(q, row, problems);
    const submitted = one(events, 'deposited', () => true, true, problems);
    if (submitted && (submitted.at !== row.created || submitted.fields.revision !== row.revision ||
        submitted.fields.envelopeDigest !== row.envelope_digest || submitted.actor !== row.sender)) {
      problems.push('deposit-event-mismatch');
    }
    if (submitted?.fields.root !== undefined &&
        !q.get('SELECT fingerprint FROM trust_roots WHERE fingerprint = ?', submitted.fields.root)) {
      problems.push('deposit-root-unknown');
    }
    const leases = q.all('SELECT * FROM leases WHERE delivery = ? ORDER BY offered, id', id);
    const identities = new Set(leases.map(({ id }) => id));
    for (const lease of leases) {
      leaseFacts(q, row, lease, events, problems);
    }
    for (const kind of ['claimed', 'download-authorized', 'receipt-recorded']) {
      if ((events.get(kind) ?? []).some((entry) => !identities.has(entry.fields.lease))) {
        problems.push('unbound-' + kind);
      }
    }
    terminalFacts(row, events, leases, problems);
    return {
      delivery: metadata(q, row, now),
      eventCount: [...events.values()].reduce((count, list) => count + list.length, 0),
      leaseCount: leases.length,
      consistent: problems.length === 0,
      problems: [...new Set(problems)],
    };
  });
}
