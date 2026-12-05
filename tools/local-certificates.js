import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

function openssl(root, ...args) {
  const result = spawnSync('openssl', args, { cwd: root, encoding: 'utf8' });
  if (result.status !== 0) {
    throw result.error ?? new Error(result.stderr);
  }
}

function authority(root, name) {
  const key = `${name}.key`;
  const cert = `${name}.pem`;
  openssl(root, 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-pkeyopt', 'ec_param_enc:named_curve',
    '-nodes', '-x509', '-sha256', '-days', '2', '-subj', `/CN=${name}`,
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-keyout', key, '-out', cert);
  return { key, cert };
}

function issue(root, name, issuer, server = false) {
  const key = `${name}.key`;
  const cert = `${name}.pem`;
  const request = `${name}.csr`;
  const extensions = `${name}.ext`;
  writeFileSync(join(root, extensions), [
    'basicConstraints=critical,CA:FALSE',
    'keyUsage=critical,digitalSignature',
    `extendedKeyUsage=${server ? 'serverAuth' : 'clientAuth'}`,
    ...(server ? ['subjectAltName=IP:127.0.0.1'] : []),
  ].join('\n') + '\n');
  openssl(root, 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-pkeyopt', 'ec_param_enc:named_curve',
    '-nodes', '-sha256', '-subj', `/CN=${name}`, '-keyout', key, '-out', request);
  openssl(root, 'x509', '-req', '-in', request, '-CA', issuer.cert, '-CAkey', issuer.key,
    '-CAcreateserial', '-extfile', extensions, '-sha256', '-days', '2', '-out', cert);
  return { key, cert, ca: issuer.cert };
}

export function localCertificates(root, { extended = false, transition = false } = {}) {
  const primary = authority(root, 'synthetic-root');
  const cas = [primary];
  const certs = {
    server: issue(root, 'relay', primary, true),
    sender: issue(root, 'lab', primary),
    receiver: issue(root, 'board', primary),
  };
  if (extended) {
    certs.backup = issue(root, 'board-backup', primary);
    certs.other = issue(root, 'other-board', primary);
    certs.unregistered = issue(root, 'unenrolled', primary);
    certs.foreign = issue(root, 'different-root-client', authority(root, 'different-root'));
  }
  if (transition) {
    // A second root and the client class that will take over: same operator
    // names, different issuing root.
    const successor = authority(root, 'synthetic-root-2');
    cas.push(successor);
    certs.sender2 = issue(root, 'lab-successor', successor);
    certs.receiver2 = issue(root, 'board-successor', successor);
    certs.server2 = issue(root, 'relay-successor', successor, true);
  }
  const bundle = join(root, 'bundle.pem');
  writeFileSync(bundle, cas.map((ca) => readFileSync(join(root, ca.cert))).join(''));
  const material = Object.fromEntries(Object.entries(certs).map(([name, files]) => {
    const paths = { cert: join(root, files.cert), key: join(root, files.key), ca: join(root, files.ca) };
    return [name, {
      paths, cert: readFileSync(paths.cert), key: readFileSync(paths.key), ca: readFileSync(paths.ca),
    }];
  }));
  if (material.foreign) {
    // The foreign client still verifies the service against the primary root;
    // only its own certificate chains elsewhere.
    material.foreign.paths.ca = join(root, primary.cert);
    material.foreign.ca = readFileSync(material.foreign.paths.ca);
  }
  material.bundle = { paths: { ca: bundle }, ca: readFileSync(bundle) };
  return material;
}
