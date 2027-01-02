import { X509Certificate } from 'node:crypto';
import { rootCertificates } from 'node:tls';

/**
 * The CA certificates Node ships with. Using them means a chain can be anchored in
 * something other than a certificate the sender chose to include, without shipping
 * our own trust store or calling out to the network.
 */
let cache: { certs: X509Certificate[]; fingerprints: Set<string> } | null = null;

export function systemRoots(): { certs: X509Certificate[]; fingerprints: Set<string> } {
  if (!cache) {
    const certs: X509Certificate[] = [];
    const fingerprints = new Set<string>();
    for (const pem of rootCertificates) {
      try {
        const cert = new X509Certificate(pem);
        certs.push(cert);
        fingerprints.add(cert.fingerprint256);
      } catch {
        // A root we cannot parse is simply not available for anchoring.
      }
    }
    cache = { certs, fingerprints };
  }
  return cache;
}

export function isSystemRoot(cert: X509Certificate): boolean {
  return systemRoots().fingerprints.has(cert.fingerprint256);
}

/** Find a certificate in the system store that signed `cert`. */
export function findSystemIssuer(cert: X509Certificate): X509Certificate | undefined {
  const { certs } = systemRoots();
  return certs.find((candidate) => candidate.ca && candidate.subject === cert.issuer && safeCheckIssued(cert, candidate));
}

export function safeCheckIssued(cert: X509Certificate, issuer: X509Certificate): boolean {
  try {
    return cert.checkIssued(issuer);
  } catch {
    return false;
  }
}
