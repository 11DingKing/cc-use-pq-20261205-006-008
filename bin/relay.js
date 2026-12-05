import { createPrivateKey, randomBytes } from 'node:crypto';
import { parseArgs } from 'node:util';
import { readFileSync } from 'node:fs';
import { anchors } from '../lib/channel/anchors.js';
import { connectSettings, exchange } from '../lib/channel/client.js';
import { close, listen, newServer } from '../lib/channel/server.js';
import { certificateFingerprint } from '../lib/control/trust.js';
import { decimal, digest, exact, expect, MAX_BLOB, MAX_PAGE, MAX_TIME, operationId } from '../lib/format.js';
import { createRelay } from '../lib/relay.js';
import { parseCapsule, seal, unseal } from '../lib/sealed/capsule.js';
import { collect } from '../lib/sealed/recipient.js';
import { jsonFile, readLocal, saveNewFile } from '../lib/sealed/files.js';

const string = { type: 'string' };

function options(args, schema, required = []) {
  const { values } = parseArgs({ args, options: schema });
  for (const name of required) {
    if (!values[name]) {
      throw new Error(`--${name} is required`);
    }
  }
  return values;
}

function tlsFiles(values) {
  return {
    cert: readFileSync(values.cert),
    key: readFileSync(values.key),
    ca: readFileSync(values.ca),
  };
}

function output(value) {
  process.stdout.write(JSON.stringify(value, null, 2) + '\n');
}

const tlsOptions = { cert: string, key: string, ca: string };

async function serve(args) {
  const settings = options(args, {
    database: string, port: { ...string, default: '8443' }, ...tlsOptions,
  }, ['database', 'cert', 'key', 'ca']);
  const port = decimal(settings.port, 'port', 0, 65535);
  const tls = tlsFiles(settings);
  const relay = createRelay({ database: settings.database });
  let server;
  try {
    server = newServer(relay, tls);
    output({ address: await listen(server, port) });
    const scheduled = new Map(relay.admin.trustSchedule().roots.map((root) => [root.root, root.phase]));
    output({
      trust: anchors(tls.ca).map((root) => ({
        root: root.fingerprint, phase: scheduled.get(root.fingerprint) ?? 'unregistered',
      })),
    });
  } catch (error) {
    relay.close();
    throw error;
  }
  async function stop() {
    process.removeListener('SIGINT', stop);
    process.removeListener('SIGTERM', stop);
    try {
      await close(server);
    } finally {
      relay.close();
    }
  }
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

function admin(args) {
  const [operation, ...flags] = args;
  const supported = ['enrol', 'disable', 'create', 'revise', 'history', 'reconcile', 'trust'];
  if (!supported.includes(operation)) {
    throw new Error('Use admin enrol, disable, create, revise, history, reconcile or trust');
  }
  if (operation === 'reconcile') {
    const { database, delivery } = options(flags, { database: string, delivery: string }, ['database', 'delivery']);
    const relay = createRelay({ database });
    try {
      const result = relay.admin.reconcile(decimal(delivery, 'delivery', 1, Number.MAX_SAFE_INTEGER));
      output(result);
      if (!result.consistent) {
        process.exitCode = 1;
      }
    } finally {
      relay.close();
    }
    return;
  }
  if (operation === 'trust') {
    const { database, input } = options(flags, { database: string, input: string }, ['database']);
    const relay = createRelay({ database });
    try {
      output(input ? relay.admin.trust(jsonFile(input)) : relay.admin.trustSchedule());
    } finally {
      relay.close();
    }
    return;
  }
  const history = operation === 'history';
  const { database, input, after = '0', limit = '25' } = options(flags, {
    database: string, ...(history ? { after: string, limit: string } : { input: string }),
  }, history ? ['database'] : ['database', 'input']);
  const relay = createRelay({ database });
  try {
    output(history
      ? relay.admin.history({ after: decimal(after, 'after', 0, Number.MAX_SAFE_INTEGER),
        limit: decimal(limit, 'limit', 1, MAX_PAGE) })
      : relay.admin[operation](jsonFile(input)));
  } finally {
    relay.close();
  }
}

async function call(args) {
  const values = options(args, {
    address: string, method: { ...string, default: 'GET' }, path: string, ...tlsOptions, input: string, out: string,
  }, ['address', 'path', 'cert', 'key', 'ca']);
  const tls = tlsFiles(values);
  connectSettings(values.address, tls);
  const result = await exchange(values.address, tls, values.method, values.path,
    values.input ? jsonFile(values.input) : undefined);
  if (result.status >= 400) {
    output(result);
    process.exitCode = 1;
  } else if (values.out) {
    saveNewFile(values.out, JSON.stringify(result.value) + '\n');
    output({ status: result.status, file: values.out });
  } else {
    output(result.value);
  }
}

function sealFile(args) {
  const values = options(args, {
    route: string, input: string, out: string, request: string, expires: string,
  }, ['route', 'input', 'out', 'expires']);
  const request = values.request ? operationId(values.request, 'request') : randomBytes(16).toString('hex');
  const expires = decimal(values.expires, 'expires', 1, MAX_TIME);
  const capsule = seal(readLocal(values.input, MAX_BLOB), jsonFile(values.route), { request, expires });
  saveNewFile(values.out, JSON.stringify(capsule) + '\n');
  output({ request, envelopeDigest: parseCapsule(capsule).digest, file: values.out });
}

function openFile(args) {
  const values = options(args, { input: string, key: string, out: string }, ['input', 'key', 'out']);
  const doc = exact(jsonFile(values.input), ['delivery', 'envelopeDigest', 'capsule'], 'download');
  const claimed = digest(doc.envelopeDigest, 'envelopeDigest');
  expect(parseCapsule(doc.capsule).digest === claimed, 'digest_mismatch', 'Download digest does not match');
  const result = unseal(doc.capsule, createPrivateKey(readLocal(values.key, 16384)));
  saveNewFile(values.out, result.bytes);
  output({ delivery: doc.delivery, envelopeDigest: claimed, file: values.out });
}

async function collectFile(args) {
  const settings = options(args, {
    address: string, ...tlsOptions, 'opening-key': string, journal: string, delivery: string, out: string,
  }, ['address', 'cert', 'key', 'ca', 'opening-key', 'journal', 'delivery', 'out']);
  const tls = tlsFiles(settings);
  connectSettings(settings.address, tls);
  const result = await collect({
    address: settings.address, tls, journal: settings.journal, out: settings.out,
    delivery: decimal(settings.delivery, 'delivery', 1, Number.MAX_SAFE_INTEGER),
    openKey: createPrivateKey(readLocal(settings['opening-key'], 16384)),
  });
  output(result);
}

const commands = {
  collect: collectFile,
  serve, admin, call, seal: sealFile, open: openFile,
  fingerprint(args) {
    const { cert } = options(args, { cert: string }, ['cert']);
    output({ fingerprint: certificateFingerprint(readFileSync(cert)) });
  },
};

try {
  const [command, ...args] = process.argv.slice(2);
  if (command === undefined || command === '--help') {
    process.stdout.write('clinic-relay serve | admin | call | seal | collect | open | fingerprint\n');
  } else if (Object.hasOwn(commands, command)) {
    await commands[command](args);
  } else {
    throw new Error('Unknown relay command');
  }
} catch (error) {
  process.stderr.write(`${error.message}\n`);
  process.exitCode = 1;
}
