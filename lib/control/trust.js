import { X509Certificate } from 'node:crypto';
import { choice, digest, exact, expect, slug } from '../format.js';
import { record } from '../exchange/history.js';

const ROLE = ['sender', 'recipient'];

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
