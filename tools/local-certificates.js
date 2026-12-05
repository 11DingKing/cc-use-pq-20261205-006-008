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
  return { key, cert };
}

export function localCertificates(root, { extended = false } = {}) {
  const ca = authority(root, 'synthetic-root');
  const certs = {
    server: issue(root, 'relay', ca, true),
    sender: issue(root, 'lab', ca),
    receiver: issue(root, 'board', ca),
  };
  if (extended) {
    certs.backup = issue(root, 'board-backup', ca);
    certs.other = issue(root, 'other-board', ca);
    certs.unregistered = issue(root, 'unenrolled', ca);
    certs.foreign = issue(root, 'different-root-client', authority(root, 'different-root'));
  }
  const material = Object.fromEntries(Object.entries(certs).map(([name, files]) => {
    const paths = { cert: join(root, files.cert), key: join(root, files.key), ca: join(root, ca.cert) };
    return [name, {
      paths, cert: readFileSync(paths.cert), key: readFileSync(paths.key), ca: readFileSync(paths.ca),
    }];
  }));
  return material;
}
