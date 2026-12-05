import { X509Certificate } from 'node:crypto';
import { choice, digest, exact, expect, slug } from '../format.js';
import { record } from '../exchange/history.js';

const ROLE = ['sender', 'recipient'];
const PHASES = ['active', 'closing', 'retired'];
const RANK = { active: 0, closing: 1, retired: 2 };

// What a connection may do depends on the phase of the root its certificate
// provably chains to: start = new deposits and claims, resume = finish
// business already begun, read = historical results only.
const CAPABILITIES = {
  active: ['read', 'resume', 'start'],
  closing: ['read', 'resume'],
  retired: ['read'],
};

export function certificateFingerprint(pem) {
  return new X509Certificate(pem).fingerprint256.toLowerCase().replaceAll(':', '');
}

export function getOperator(q, id, role) {
  const found = q.get('SELECT * FROM operators WHERE id = ?', id);
  expect(found && (!role || found.role === role), 'invalid_operator', 'Operator is absent or ineligible', 404);
  return found;
}

export function enrol(q, input, now) {
  exact(input, ['operator', 'institution', 'role', 'fingerprint'], 'enrolment');
  const operator = slug(input.operator, 'operator');
  const institution = slug(input.institution, 'institution');
  const role = choice(input.role, 'role', ROLE);
  const fingerprint = digest(input.fingerprint, 'fingerprint');
  const actor = q.get('SELECT * FROM operators WHERE id = ?', operator);
  expect(!actor || (actor.role === role && actor.institution === institution),
    'operator_conflict', 'Operator identity already belongs to another institution or role', 409);
  if (!actor) {
    q.run('INSERT INTO operators VALUES (?, ?, ?)', operator, institution, role);
  }
  const cert = q.get('SELECT * FROM credentials WHERE fingerprint = ?', fingerprint);
  if (cert) {
    expect(cert.operator === operator && cert.enabled, 'credential_conflict',
      'Certificate is already bound or disabled', 409);
    return { operator, institution, role, fingerprint };
  }
  q.run('INSERT INTO credentials VALUES (?, ?, 1)', fingerprint, operator);
  record(q, now, 'credential-enrolled', 'local-admin', { details: { operator, institution, role, fingerprint } });
  return { operator, institution, role, fingerprint };
}

export function disableCredential(q, input, now) {
  exact(input, ['fingerprint'], 'credential withdrawal');
  const fingerprint = digest(input.fingerprint, 'fingerprint');
  const row = q.get('SELECT * FROM credentials WHERE fingerprint = ?', fingerprint);
  expect(row, 'credential_missing', 'Certificate is not enrolled', 404);
  if (row.enabled) {
    q.run('UPDATE credentials SET enabled = 0 WHERE fingerprint = ?', fingerprint);
    record(q, now, 'credential-disabled', 'local-admin', { details: { operator: row.operator, fingerprint } });
  }
  return { operator: row.operator, fingerprint, enabled: false };
}

export function authenticated(q, fingerprint, role) {
  const actor = q.get(`
    SELECT o.*, c.fingerprint FROM operators o JOIN credentials c ON c.operator = o.id
    WHERE c.fingerprint = ? AND c.enabled = 1`, fingerprint);
  expect(actor, 'unknown_credential', 'TLS certificate is not currently enrolled', 403);
  expect(!role || role === actor.role, 'role_denied', 'Credential cannot use this operation', 403);
  return actor;
}

function trustView(row) {
  return {
    root: row.fingerprint, label: row.label, phase: row.phase,
    registeredAt: row.registered_at, phasedAt: row.phased_at,
  };
}

export function applyTrust(q, input, now) {
  exact(input, ['root', 'label', 'phase'], 'trust registration');
  const root = digest(input.root, 'root');
  const label = slug(input.label, 'label');
  const phase = choice(input.phase, 'phase', PHASES);
  const existing = q.get('SELECT * FROM trust_roots WHERE fingerprint = ?', root);
  if (existing) {
    expect(existing.label === label, 'trust_conflict',
      'Root is already registered under another label', 409);
    expect(RANK[phase] >= RANK[existing.phase], 'trust_regression',
      'A trust phase cannot move backwards', 409);
    if (phase === existing.phase) {
      return trustView(existing);
    }
    q.run('UPDATE trust_roots SET phase = ?, phased_at = ? WHERE fingerprint = ?', phase, now, root);
    record(q, now, 'trust-phased', 'local-admin', {
      details: { root, label, from: existing.phase, to: phase },
    });
    return trustView(q.get('SELECT * FROM trust_roots WHERE fingerprint = ?', root));
  }
  expect(!q.get('SELECT fingerprint FROM trust_roots WHERE label = ?', label), 'trust_conflict',
    'Label is already assigned to another root', 409);
  q.run('INSERT INTO trust_roots(fingerprint, label, phase, registered_at, phased_at) VALUES (?, ?, ?, ?, ?)',
    root, label, phase, now, now);
  record(q, now, 'trust-registered', 'local-admin', { details: { root, label, phase } });
  return trustView(q.get('SELECT * FROM trust_roots WHERE fingerprint = ?', root));
}

// The qualification of one connection: which registered root it chains to and
// what that root may still do. Derived per request from the live certificate.
export function qualified(q, rootFingerprint) {
  const root = q.get('SELECT * FROM trust_roots WHERE fingerprint = ?', rootFingerprint);
  expect(root, 'trust_unregistered',
    'Connection root is not on the trust schedule', 403);
  return { root: root.fingerprint, label: root.label, phase: root.phase };
}

export function permit(grant, capability) {
  expect(CAPABILITIES[grant.phase].includes(capability),
    grant.phase === 'closing' ? 'trust_closing' : 'trust_retired',
    grant.phase === 'closing'
      ? `Root '${grant.label}' is closing: finish business already begun; new deposits and claims have stopped`
      : `Root '${grant.label}' is retired: only historical results remain available`, 403);
}

// Operator view of the schedule plus every unfinished lease, so it is visible
// which in-flight facts may continue and which must restart under a qualified
// credential.
export function trustSchedule(q, now) {
  const roots = q.all('SELECT * FROM trust_roots ORDER BY registered_at, rowid').map(trustView);
  const phaseOf = new Map(roots.map((root) => [root.root, root.phase]));
  const openLeases = q.all(`
    SELECT l.*, c.enabled AS credential_enabled FROM leases l
      JOIN credentials c ON c.fingerprint = l.credential
    WHERE l.finished_at IS NULL ORDER BY l.offered, l.id`).map((lease) => {
    const rootPhase = lease.root === null ? 'unknown' : phaseOf.get(lease.root) ?? 'unknown';
    const disposition = lease.deadline <= now ? 'expired'
      : lease.credential_enabled !== 1 ? 'disabled'
      : ['active', 'closing', 'unknown'].includes(rootPhase) ? 'continuable'
      : 'reauthenticate';
    return {
      lease: lease.id, delivery: lease.delivery, operator: lease.operator,
      credential: lease.credential, root: lease.root, rootPhase,
      issuedAt: lease.offered, expiresAt: lease.deadline, disposition,
    };
  });
  return { evaluatedAt: now, roots, openLeases };
}
