import { request } from 'node:https';
import { expect, MAX_BODY } from '../format.js';
import { anchors, issuingRoot } from './anchors.js';
import { LOCAL_ADDR } from './server.js';

export function connectSettings(address, tls) {
  const url = new URL(address);
  expect(url.protocol === 'https:' && url.hostname === LOCAL_ADDR &&
    !url.username && !url.password && !url.search && !url.hash && url.pathname === '/',
  'invalid_address', 'Use an HTTPS loopback origin');
  return {
    host: url.hostname,
    port: url.port || 443,
    cert: tls.cert,
    key: tls.key,
    ca: tls.ca,
    rejectUnauthorized: true,
    minVersion: 'TLSv1.3',
    agent: false,
  };
}

export function exchange(address, tls, method, path, body) {
  const options = connectSettings(address, tls);
  // The configured CA file is the only basis for believing the service; a
  // failed verification ends the request instead of falling back.
  const known = anchors(tls.ca);
  expect(['GET', 'POST'].includes(method) && typeof path === 'string' &&
    path.startsWith('/v1/') && !/[\r\n#\\]/.test(path),
  'invalid_request', 'Use a valid relay method and v1 path');
  const data = body === undefined ? null : Buffer.from(JSON.stringify(body));
  expect(!data || (method === 'POST' && data.length <= MAX_BODY), 'invalid_body', 'Invalid outbound body');
  return new Promise((resolve, reject) => {
    const req = request({
      ...options, method, path, timeout: 6000,
      headers: data ? { 'Content-Type': 'application/json', 'Content-Length': data.length } : undefined,
    }, (response) => {
      const presented = response.socket.getPeerCertificate();
      const root = presented?.raw ? issuingRoot(known, presented.raw)?.fingerprint : undefined;
      const chunks = [];
      let size = 0;
      response.on('data', (chunk) => {
        size += chunk.length;
        if (size > MAX_BODY) {
          response.destroy(new Error('Relay response exceeds expected size'));
        } else {
          chunks.push(chunk);
        }
      });
      response.on('error', reject);
      response.on('end', () => {
        try {
          resolve({ status: response.statusCode, value: JSON.parse(Buffer.concat(chunks).toString('utf8')), root });
        } catch (error) {
          reject(error);
        }
      });
    });
    req.once('timeout', () => req.destroy(new Error('Relay request timed out')));
    req.on('error', reject);
    req.end(data ?? undefined);
  });
}
