import { X509Certificate } from 'node:crypto';
import { expect } from '../format.js';

// A CA file may carry several root certificates while a trust transition is
// underway. Each block is parsed on its own so a connection can be attributed
// to exactly one configured root.
export function anchors(pem) {
  expect(pem !== undefined && pem !== null, 'invalid_ca', 'A CA certificate file is required');
  const text = Buffer.from(pem).toString('utf8');
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  expect(blocks.length > 0, 'invalid_ca', 'The CA file must contain at least one PEM certificate');
  return blocks.map((block) => {
    let cert;
    try {
      cert = new X509Certificate(block);
    } catch {
      expect(false, 'invalid_ca', 'The CA file contains an unreadable certificate');
    }
    return {
      cert,
      key: cert.publicKey,
      fingerprint: cert.fingerprint256.toLowerCase().replaceAll(':', ''),
    };
  });
}

// The issuing root is proven by the certificate signature, never by a claimed
// operator name or route. Returns the matching anchor or null.
export function issuingRoot(roots, der) {
  let peer;
  try {
    peer = new X509Certificate(der);
  } catch {
    return null;
  }
  return roots.find((root) => peer.verify(root.key)) ?? null;
}
