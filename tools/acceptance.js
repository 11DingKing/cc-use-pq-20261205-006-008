import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { exchange } from '../lib/channel/client.js';
import { certificateFingerprint } from '../lib/control/trust.js';
import { createRelay } from '../lib/relay.js';
import { seal } from '../lib/sealed/capsule.js';
import { localCertificates } from './local-certificates.js';

const root = mkdtempSync(join(tmpdir(), 'clinic-relay-acceptance-'));
const certs = localCertificates(root, { extended: true, transition: true });
const rootA = certificateFingerprint(certs.server.ca);
const rootB = certificateFingerprint(certs.sender2.ca);
const operation = () => randomBytes(16).toString('hex');
const report = Buffer.from('synthetic report bytes for relay acceptance');
let child;
let address;

function configure(database) {
  return (work) => {
    const handle = createRelay({ database });
    try {
      return work(handle.admin);
    } finally {
      handle.close();
    }
  };
}

function openingKeyFile(name) {
  const keys = generateKeyPairSync('x25519');
  const file = join(root, name);
  writeFileSync(file, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  return { keys, file };
}

async function start(port, tlsPaths) {
  child = spawn(process.execPath, ['bin/relay.js', 'serve', '--database', tlsPaths.database,
    '--port', String(port), '--cert', tlsPaths.cert, '--key', tlsPaths.key, '--ca', tlsPaths.ca],
  { stdio: ['ignore', 'pipe', 'inherit'] });
  const starting = child;
  address = await new Promise((resolve, reject) => {
    let text = '';
    const timeout = setTimeout(() => reject(new Error('Relay did not start in 5 seconds')), 5000);
    starting.once('error', reject);
    starting.once('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`Relay stopped during startup (${code})`));
    });
    starting.stdout.on('data', (chunk) => {
      text += chunk;
      const endpoint = /"address": "(https:\/\/127\.0\.0\.1:[0-9]+)"/.exec(text)?.[1];
      if (endpoint) {
        clearTimeout(timeout);
        resolve(endpoint);
      }
    });
  });
}

async function stop() {
  if (!child || child.exitCode !== null || child.signalCode !== null) {
    return;
  }
  const exited = once(child, 'exit');
  child.kill('SIGTERM');
  const [code, signal] = await exited;
  assert.equal(signal, null);
  assert.equal(code, 0);
}

async function callAs(material, method, path, data, expected = 200) {
  const outcome = await exchange(address, material, method, '/v1' + path, data);
  assert.equal(outcome.status, expected, JSON.stringify(outcome.value));
  return outcome.value;
}

const call = (peer, method, path, data, expected) => callAs(certs[peer], method, path, data, expected);

async function receive(delivery, { material = certs.receiver, caPath = material.paths.ca,
  openingKey, journal, out }) {
  const cli = spawn(process.execPath, ['bin/relay.js', 'collect', '--address', address, '--delivery',
    String(delivery), '--opening-key', openingKey, '--journal', journal, '--out', out,
    '--cert', material.paths.cert, '--key', material.paths.key, '--ca', caPath],
  { stdio: ['ignore', 'pipe', 'inherit'] });
  let output = '';
  cli.stdout.on('data', (chunk) => { output += chunk; });
  const [code] = await once(cli, 'close');
  assert.equal(code, 0);
  return JSON.parse(output);
}

async function adminCli(args) {
  const cli = spawn(process.execPath, ['bin/relay.js', 'admin', ...args],
    { stdio: ['ignore', 'pipe', 'inherit'] });
  let output = '';
  cli.stdout.on('data', (chunk) => { output += chunk; });
  const [code] = await once(cli, 'close');
  assert.equal(code, 0);
  return JSON.parse(output);
}

// Part 1: the original single-root flow, now with the root on the schedule.
async function standardFlow() {
  const db = join(root, 'relay.sqlite');
  const admin = configure(db);
  const { keys, file: openingKey } = openingKeyFile('opening.key');
  const journal = join(root, 'local.sqlite');
  const outfile = join(root, 'received.bin');
  const route = admin((session) => {
    session.trust({ root: rootA, label: 'root-a', phase: 'active' });
    session.enrol({ operator: 'lab', institution: 'lab-center', role: 'sender',
      fingerprint: certificateFingerprint(certs.sender.cert) });
    session.enrol({ operator: 'board', institution: 'review-center', role: 'recipient',
      fingerprint: certificateFingerprint(certs.receiver.cert) });
    return session.create({ route: 'panel-transfer', sender: 'lab', recipient: 'board', purpose: 'review',
      sealingKey: keys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      maxLifetimeMs: 120_000, enabled: true });
  });
  await start(0, { database: db, ...certs.server.paths });
  await assert.rejects(exchange(address, certs.foreign, 'GET', '/v1/routes'));
  await call('unregistered', 'GET', '/routes', undefined, 403);
  const payload = seal(report, route, { request: operation(), expires: Date.now() + 70_000 });
  const offered = await call('sender', 'POST', '/deliveries', payload, 201);
  const replay = await call('sender', 'POST', '/deliveries', payload);
  assert.equal(replay.delivery, offered.delivery);
  const port = new URL(address).port;
  await stop();
  await start(port, { database: db, ...certs.server.paths });
  const result = await receive(offered.delivery, { openingKey, journal, out: outfile });
  assert.equal(result.receipt.result, 'accepted');
  assert.equal(result.verifiedBy, rootA);
  assert.deepEqual(readFileSync(outfile), report);
  assert.deepEqual((await receive(offered.delivery, { openingKey, journal, out: outfile })).receipt, result.receipt);

  const waiting = await call('sender', 'POST', '/deliveries',
    seal(report, route, { request: operation(), expires: Date.now() + 70_000 }), 201);
  const path = `/deliveries/${waiting.delivery}`;
  const pending = await call('receiver', 'POST', path + '/claim', { claim: operation() });
  admin((session) => session.revise({ route: route.route, expectedRevision: 1, purpose: route.purpose,
    sealingKey: route.sealingKey, maxLifetimeMs: 120_000, enabled: false }));
  const denied = await call('receiver', 'GET', path + '/content?lease=' + pending.lease, undefined, 409);
  assert.equal(denied.error, 'delivery_unavailable');
  assert.equal((await call('sender', 'GET', path)).status, 'superseded');
  assert.equal((await call('sender', 'GET', `/deliveries/${offered.delivery}`)).status, 'acknowledged');
  const history = admin((session) => [offered.delivery, waiting.delivery].map((id) => session.reconcile(id)));
  assert.ok(history.every((record) => record.consistent));
  await stop();
  console.log(JSON.stringify({
    receipt: result.receipt.result, confirmedAfterRestart: true,
    renewedCollectionDenied: denied.error, priorReceiptPreserved: true,
    checkedDeliveries: history.map((line) => line.delivery.delivery),
  }, null, 2));
}

// Part 2: a phased trust transition between two synthetic roots. One handover
// waits claimed-but-not-downloaded, another has its final receipt committed
// but unconfirmed; then the old qualification retires.
async function trustTransition() {
  const db = join(root, 'transition.sqlite');
  const admin = configure(db);
  const { keys, file: openingKey } = openingKeyFile('opening-transition.key');
  const journal = join(root, 'transition.sqlite.journal');
  const sender2 = { ...certs.sender2, ca: certs.bundle.ca };
  const receiver2 = { ...certs.receiver2, ca: certs.bundle.ca };
  const route = admin((session) => {
    session.trust({ root: rootA, label: 'root-a', phase: 'active' });
    session.enrol({ operator: 'lab', institution: 'lab-center', role: 'sender',
      fingerprint: certificateFingerprint(certs.sender.cert) });
    session.enrol({ operator: 'board', institution: 'review-center', role: 'recipient',
      fingerprint: certificateFingerprint(certs.receiver.cert) });
    return session.create({ route: 'panel-transition', sender: 'lab', recipient: 'board', purpose: 'review',
      sealingKey: keys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      maxLifetimeMs: 300_000, enabled: true });
  });
  const capsule = () => seal(report, route, { request: operation(), expires: Date.now() + 240_000 });
  await start(0, { database: db, ...certs.server.paths });
  const port = new URL(address).port;

  // A stays claimed; B reaches a committed but unconfirmed final receipt;
  // D is claimed and will complete while the old root is closing.
  const capsuleA = capsule();
  const a = (await call('sender', 'POST', '/deliveries', capsuleA, 201)).delivery;
  const leaseA = (await call('receiver', 'POST', `/deliveries/${a}/claim`, { claim: operation() })).lease;
  const b = (await call('sender', 'POST', '/deliveries', capsule(), 201)).delivery;
  const leaseB = (await call('receiver', 'POST', `/deliveries/${b}/claim`, { claim: operation() })).lease;
  const contentB = await call('receiver', 'GET', `/deliveries/${b}/content?lease=${leaseB}`);
  const receiptB = await call('receiver', 'POST', `/deliveries/${b}/receipt`,
    { lease: leaseB, outcome: 'accepted', envelopeDigest: contentB.envelopeDigest });
  assert.equal(receiptB.result, 'accepted');
  const d = (await call('sender', 'POST', '/deliveries', capsule(), 201)).delivery;
  const leaseD = (await call('receiver', 'POST', `/deliveries/${d}/claim`, { claim: operation() })).lease;

  // The transition opens: the successor root joins the schedule, the old root
  // stops new business, and the station reloads with both roots configured.
  admin((session) => {
    session.trust({ root: rootB, label: 'root-b', phase: 'active' });
    session.trust({ root: rootA, label: 'root-a', phase: 'closing' });
    session.enrol({ operator: 'lab', institution: 'lab-center', role: 'sender',
      fingerprint: certificateFingerprint(certs.sender2.cert) });
    session.enrol({ operator: 'board', institution: 'review-center', role: 'recipient',
      fingerprint: certificateFingerprint(certs.receiver2.cert) });
  });
  await stop();
  await start(port, { database: db, cert: certs.server.paths.cert, key: certs.server.paths.key,
    ca: certs.bundle.paths.ca });

  const closingDeposit = await call('sender', 'POST', '/deliveries', capsule(), 403);
  assert.equal(closingDeposit.error, 'trust_closing');
  const e = (await callAs(sender2, 'POST', '/deliveries', capsule(), 201)).delivery;
  const closingClaim = await call('receiver', 'POST', `/deliveries/${e}/claim`, { claim: operation() }, 403);
  assert.equal(closingClaim.error, 'trust_closing');
  const contentD = await call('receiver', 'GET', `/deliveries/${d}/content?lease=${leaseD}`);
  const receiptD = await call('receiver', 'POST', `/deliveries/${d}/receipt`,
    { lease: leaseD, outcome: 'accepted', envelopeDigest: contentD.envelopeDigest });
  assert.equal(receiptD.result, 'accepted');
  const duringClosing = await adminCli(['trust', '--database', db]);
  assert.equal(duringClosing.openLeases.find((lease) => lease.lease === leaseA).disposition, 'continuable');

  // The old qualification retires, recorded through the admin CLI.
  const retireInput = join(root, 'retire.json');
  writeFileSync(retireInput, JSON.stringify({ root: rootA, label: 'root-a', phase: 'retired' }));
  const retired = await adminCli(['trust', '--database', db, '--input', retireInput]);
  assert.equal(retired.phase, 'retired');
  const retiredDownload = await call('receiver', 'GET', `/deliveries/${a}/content?lease=${leaseA}`, undefined, 403);
  assert.equal(retiredDownload.error, 'trust_retired');
  const retiredClaim = await call('receiver', 'POST', `/deliveries/${a}/claim`, { claim: operation() }, 403);
  assert.equal(retiredClaim.error, 'trust_retired');
  const retiredDeposit = await call('sender', 'POST', '/deliveries', capsule(), 403);
  assert.equal(retiredDeposit.error, 'trust_retired');
  // Historical results stay available: the original deposit record and the
  // committed final receipt come back to the retired connection.
  const replayA = await call('sender', 'POST', '/deliveries', capsuleA);
  assert.equal(replayA.delivery, a);
  const replayB = await call('receiver', 'POST', `/deliveries/${b}/receipt`,
    { lease: leaseB, outcome: 'accepted', envelopeDigest: contentB.envelopeDigest });
  assert.equal(replayB.result, 'accepted');
  assert.equal((await call('receiver', 'GET', `/deliveries/${b}`)).status, 'acknowledged');
  const afterRetirement = await adminCli(['trust', '--database', db]);
  assert.equal(afterRetirement.openLeases.find((lease) => lease.lease === leaseA).disposition,
    'reauthenticate');

  // A must be re-authenticated: the same operator's successor credential
  // claims and collects it under root-b while the old lease is dead.
  const collectedA = await receive(a, { material: certs.receiver2, caPath: certs.bundle.paths.ca,
    openingKey, journal, out: join(root, 'received-a.bin') });
  assert.equal(collectedA.receipt.result, 'accepted');
  assert.equal(collectedA.verifiedBy, rootA);
  assert.deepEqual(readFileSync(join(root, 'received-a.bin')), report);
  // Other business on the successor root continues on its own qualification.
  const collectedE = await receive(e, { material: certs.receiver2, caPath: certs.bundle.paths.ca,
    openingKey, journal, out: join(root, 'received-e.bin') });
  assert.equal(collectedE.receipt.result, 'accepted');
  const f = (await callAs(sender2, 'POST', '/deliveries', capsule(), 201)).delivery;
  const collectedF = await receive(f, { material: certs.receiver2, caPath: certs.bundle.paths.ca,
    openingKey, journal, out: join(root, 'received-f.bin') });
  assert.equal(collectedF.receipt.result, 'accepted');

  // The station itself switches to the successor root. A client holding only
  // the old root fails closed; the retired root stays refused in the API.
  await stop();
  await start(port, { database: db, cert: certs.server2.paths.cert, key: certs.server2.paths.key,
    ca: certs.bundle.paths.ca });
  const rotated = await exchange(address, certs.receiver2, 'GET', '/v1/routes');
  assert.equal(rotated.status, 200);
  assert.equal(rotated.root, rootB);
  await assert.rejects(exchange(address, certs.receiver, 'GET', '/v1/routes'));
  const stillRetired = await exchange(address, { ...certs.receiver, ca: certs.bundle.ca },
    'POST', `/v1/deliveries/${f}/claim`, { claim: operation() });
  assert.equal(stillRetired.value.error, 'trust_retired');

  const deliveries = [a, b, d, e, f];
  const reports = admin((session) => deliveries.map((id) => session.reconcile(id)));
  assert.ok(reports.every((record) => record.consistent));
  const events = admin((session) => session.history({ after: 0, limit: 200 }).items);
  assert.deepEqual(events.filter((entry) => entry.action.startsWith('trust-')).map((entry) => entry.action),
    ['trust-registered', 'trust-registered', 'trust-phased', 'trust-phased']);
  assert.deepEqual(events.filter((entry) => entry.action === 'claimed' && entry.delivery === a)
    .map((entry) => entry.facts.root), [rootA, rootB]);
  await stop();
  console.log(JSON.stringify({
    phases: { closing: 'in-flight business only', retired: 'historical results only' },
    leaseAfterRetirement: 'reauthenticate',
    retiredRootErrors: {
      download: retiredDownload.error, claim: retiredClaim.error, deposit: retiredDeposit.error,
    },
    finalReceiptRecovered: replayB.result,
    reauthenticatedCollection: collectedA.receipt.result,
    independentChannelsContinued: [collectedE.receipt.result, collectedF.receipt.result],
    serviceRootAfterRotation: rotated.root === rootB ? 'root-b' : 'unexpected',
    oldClientFailsClosed: true,
    checkedDeliveries: deliveries,
  }, null, 2));
}

try {
  await standardFlow();
  await trustTransition();
} finally {
  await stop();
  rmSync(root, { recursive: true, force: true });
}
