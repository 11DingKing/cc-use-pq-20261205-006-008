import { describeRoute } from '../control/directory.js';

// A summary reports operational custody without exposing any capsule contents.
const SUMMARY = `
WITH dispositions AS (
  SELECT d.revision, d.created,
    CASE
      WHEN d.state <> 'pending' THEN d.state
      WHEN d.expires <= ? THEN 'expired'
      WHEN r.current <> d.revision OR v.enabled = 0 THEN 'superseded'
      ELSE 'available'
    END AS disposition,
    CASE WHEN EXISTS (
      SELECT 1 FROM leases l JOIN credentials c ON c.fingerprint = l.credential
      LEFT JOIN trust_roots t ON t.fingerprint = l.root
      WHERE l.delivery = d.id AND l.deadline > ? AND l.finished_at IS NULL AND c.enabled = 1
        AND (l.root IS NULL OR t.phase <> 'retired')
    ) THEN 1 ELSE 0 END AS active_claim,
    CASE WHEN EXISTS (
      SELECT 1 FROM leases l WHERE l.delivery = d.id AND l.downloaded_at IS NOT NULL
    ) THEN 1 ELSE 0 END AS authorized_read
  FROM deliveries d JOIN routes r ON r.id = d.route
  JOIN revisions v ON v.route = d.route AND v.revision = d.revision
  WHERE d.route = ?
)
SELECT revision, disposition, count(*) AS count,
       sum(active_claim) AS leased, sum(authorized_read) AS downloads,
       min(CASE WHEN active_claim = 0 THEN created END) AS oldest_waiting
FROM dispositions GROUP BY revision, disposition ORDER BY revision, disposition`;

const STATUSES = ['available', 'acknowledged', 'rejected', 'withdrawn', 'expired', 'superseded'];

function blank(revision) {
  const statuses = Object.fromEntries(STATUSES.map((status) => [status, 0]));
  return {
    revision, statuses, waiting: 0, collecting: 0, previouslyAuthorized: 0,
    oldestWaitingAt: null, noLongerAvailableAfterRead: 0,
  };
}

function aggregate(summaries, row) {
  if (!summaries.has(row.revision)) {
    summaries.set(row.revision, blank(row.revision));
  }
  const summary = summaries.get(row.revision);
  summary.statuses[row.disposition] = row.count;
  summary.previouslyAuthorized += row.downloads;
  if (row.disposition === 'available') {
    summary.collecting = row.leased;
    summary.waiting = row.count - row.leased;
    summary.oldestWaitingAt = row.oldest_waiting;
  } else if (['withdrawn', 'superseded', 'expired'].includes(row.disposition)) {
    summary.noLongerAvailableAfterRead += row.downloads;
  }
}

export function routeBacklog(q, actor, routeId, now) {
  const route = describeRoute(q, actor, routeId);
  const summaries = new Map();
  for (const row of q.all(SUMMARY, now, now, route.route)) {
    aggregate(summaries, row);
  }
  if (!summaries.has(route.revision)) {
    summaries.set(route.revision, blank(route.revision));
  }
  return {
    route: route.route, currentRevision: route.revision, enabled: route.enabled, evaluatedAt: now,
    countsByRevision: [...summaries.values()],
  };
}
