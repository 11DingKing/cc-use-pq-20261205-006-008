import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { exchange } from '../lib/channel/client.js';
import { close, listen, newServer } from '../lib/channel/server.js';
import { certificateFingerprint } from '../lib/control/trust.js';
import { createRelay } from '../lib/relay.js';
import { seal } from '../lib/sealed/capsule.js';
import { localCertificates } from '../tools/local-certificates.js';

export const NOW = 1_797_000_000_000;
export const ROUTE = 'case-review';
export const OUTBOX = Buffer.from('synthetic opaque attachment; no clinical content');
export const id = () => randomBytes(16).toString('hex');

export function openingKeys() {
  const pair = generateKeyPairSync('x25519');
  return {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
  };
}

export function workbench(t, { extended = false, transition = false } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'clinic-relay-test-'));
  const database = join(root, 'relay.sqlite');
  const certs = localCertificates(root, { extended, transition });
  const key = openingKeys();
  const fingerprint = Object.fromEntries(Object.entries(certs)
    .filter(([, material]) => material.cert)
    .map(([name, material]) => [name, certificateFingerprint(material.cert)]));
  const roots = { a: certificateFingerprint(certs.server.ca) };
  if (transition) {
    roots.b = certificateFingerprint(certs.sender2.ca);
  }
  let at = NOW;
  let relay = createRelay({ database, clock: () => at });
  let network;
  const errors = [];
  relay.admin.trust({ root: roots.a, label: 'root-a', phase: 'active' });
  relay.admin.enrol({ operator: 'lab', institution: 'central-lab', role: 'sender', fingerprint: fingerprint.sender });
  relay.admin.enrol({ operator: 'board', institution: 'east-hospital', role: 'recipient',
    fingerprint: fingerprint.receiver });
  if (extended) {
    relay.admin.enrol({ operator: 'board', institution: 'east-hospital', role: 'recipient',
      fingerprint: fingerprint.backup });
    relay.admin.enrol({ operator: 'other', institution: 'west-hospital', role: 'recipient',
      fingerprint: fingerprint.other });
  }
  if (transition) {
    relay.admin.trust({ root: roots.b, label: 'root-b', phase: 'active' });
    relay.admin.enrol({ operator: 'lab', institution: 'central-lab', role: 'sender',
      fingerprint: fingerprint.sender2 });
    relay.admin.enrol({ operator: 'board', institution: 'east-hospital', role: 'recipient',
      fingerprint: fingerprint.receiver2 });
  }
  const route = relay.admin.create({
    route: ROUTE, sender: 'lab', recipient: 'board', purpose: 'review',
    sealingKey: key.publicKey, maxLifetimeMs: 90_000, enabled: true,
  });
  const peer = (name, rootId) => ({
    credential: fingerprint[name],
    root: rootId ?? (name.endsWith('2') ? roots.b : roots.a),
  });
  t.after(async () => {
    if (network) {
      await close(network);
    }
    relay.close();
    rmSync(root, { recursive: true, force: true });
  });
  return {
    root, certs, fingerprint, database, route, key, errors, roots, peer,
    get relay() { return relay; },
    moveTime(value) { at = value; },
    capsule(input = {}) {
      return seal(input.bytes ?? OUTBOX, input.route ?? route,
        { request: input.request ?? id(), expires: input.expires ?? NOW + 75_000 });
    },
    deposit(value, from = peer('sender')) {
      return relay.deposit(from, value).delivery;
    },
    async network(wrap = (value) => value) {
      assert.equal(network, undefined);
      network = newServer(wrap(relay), { ...certs.server, ca: certs.bundle.ca }, (error) => errors.push(error));
      const address = await listen(network, 0);
      return {
        address,
        call(peer, method, path, value) {
          return exchange(address, certs[peer], method, path, value);
        },
      };
    },
    async reopen() {
      if (network) {
        await close(network);
        network = undefined;
      }
      relay.close();
      relay = createRelay({ database, clock: () => at });
    },
  };
}
