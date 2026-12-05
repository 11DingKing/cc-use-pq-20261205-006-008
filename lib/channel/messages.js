import { expect, MAX_BODY, Rejected } from '../format.js';

const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function validateHeaders(req) {
  expect(/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers['content-type'] ?? ''),
    'unsupported_media', 'Send UTF-8 application/json', 415);
  expect(req.headers['content-encoding'] === undefined, 'content_encoding',
    'Content encoding is not supported', 415);
  const length = req.headers['content-length'];
  expect(length === undefined || (/^[0-9]+$/.test(length) && Number(length) <= MAX_BODY),
    'body_limit', 'Request body is too large', 413);
}

export async function readDocument(req) {
  validateHeaders(req);
  return new Promise((resolve, reject) => {
    let size = 0;
    let exceeded = false;
    const chunks = [];
    req.on('data', (chunk) => {
      if (exceeded) {
        return;
      }
      size += chunk.length;
      if (size > MAX_BODY) {
        exceeded = true;
        chunks.length = 0;
        reject(new Rejected(413, 'body_limit', 'Request body is too large'));
        return;
      }
      chunks.push(chunk);
    });
    req.once('aborted', () => reject(new Rejected(400, 'request_aborted', 'Request ended early')));
    req.once('error', reject);
    req.once('end', () => {
      if (exceeded) {
        return;
      }
      try {
        resolve(JSON.parse(decoder.decode(Buffer.concat(chunks, size))));
      } catch {
        reject(new Rejected(400, 'invalid_json', 'Request is not a UTF-8 JSON document'));
      }
    });
  });
}

export function sendDocument(response, status, value, { close = false } = {}) {
  const payload = Buffer.from(JSON.stringify(value));
  response.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': payload.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...(close ? { Connection: 'close' } : {}),
  });
  response.end(payload);
}
