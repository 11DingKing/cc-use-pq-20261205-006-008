import { createServer } from 'node:https';
import { expect, Rejected } from '../format.js';
import { sha } from '../sealed/capsule.js';
import { anchors, issuingRoot } from './anchors.js';
import { readDocument, sendDocument } from './messages.js';
import { plan } from './router.js';

export const LOCAL_ADDR = '127.0.0.1';

function peerIdentity(socket, roots) {
  const certificate = socket.getPeerCertificate();
  expect(socket.authorized && certificate.raw, 'unauthenticated', 'A trusted client certificate is required', 403);
  // Which root this connection satisfies is proven by the certificate
  // signature itself; a familiar operator name or route is not evidence.
  const root = issuingRoot(roots, certificate.raw);
  expect(root, 'unauthenticated', 'Client certificate does not chain to a configured root', 403);
  return { credential: sha(certificate.raw), root: root.fingerprint };
}

function requestURL(target) {
  expect(typeof target === 'string' && target.startsWith('/') && !target.startsWith('//') &&
    !/[\\#]/.test(target), 'invalid_target', 'Use an origin-form request target');
  const url = new URL(target, `https://${LOCAL_ADDR}`);
  expect(url.pathname === target.split('?')[0], 'invalid_target', 'Use a canonical path');
  return url;
}

async function dispatch(relay, roots, req, res) {
  const peer = peerIdentity(req.socket, roots);
  const operation = plan(relay, req.method, requestURL(req.url), peer);
  const body = operation.body ? await readDocument(req) : undefined;
  if (res.destroyed || (operation.body && !req.complete)) {
    return;
  }
  const result = operation.run(body);
  if (operation.formatted) {
    sendDocument(res, result.status, result.value);
  } else {
    sendDocument(res, 200, result);
  }
}

export function newServer(relay, tls, reportError = console.error) {
  const roots = anchors(tls.ca);
  const server = createServer({
    cert: tls.cert,
    key: tls.key,
    ca: tls.ca,
    requestCert: true,
    rejectUnauthorized: true,
    minVersion: 'TLSv1.3',
    ALPNProtocols: ['http/1.1'],
    handshakeTimeout: 5000,
    headersTimeout: 5000,
    requestTimeout: 12000,
    maxHeaderSize: 8192,
    connectionsCheckingInterval: 1000,
    keepAliveTimeout: 2500,
  }, (req, res) => {
    dispatch(relay, roots, req, res).catch((error) => {
      if (res.destroyed) {
        return;
      }
      if (error instanceof Rejected) {
        sendDocument(res, error.status, { error: error.code, message: error.message }, { close: true });
      } else {
        reportError(error);
        sendDocument(res, 500, { error: 'relay_failure', message: 'Operation failed' }, { close: true });
      }
    });
  });
  server.maxConnections = 64;
  server.maxRequestsPerSocket = 100;
  return server;
}

export function listen(server, port) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, LOCAL_ADDR, () => {
      server.removeListener('error', reject);
      resolve(`https://${LOCAL_ADDR}:${server.address().port}`);
    });
  });
}

export function close(server) {
  return new Promise((resolve, reject) => server.close((err) => err ? reject(err) : resolve()));
}
