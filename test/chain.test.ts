import assert from 'node:assert/strict';
import test from 'node:test';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { X509Certificate } from 'node:crypto';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { buildChain } from '../src/smime/verify.js';

/**
 * A chain with a root and an intermediate, where the intermediate's basicConstraints decide
 * whether RFC 5280 section 6.1 lets it issue the leaf. OpenSSL builds the certificates locally,
 * so the test needs no network and no committed key material.
 */
async function makeChain(intermediateIsCa: boolean): Promise<{ leaf: X509Certificate; others: X509Certificate[] }> {
  const work = await mkdtemp(path.join(tmpdir(), 'esa-chain-'));
  const run = (...args: string[]): void => {
    execFileSync('openssl', args, { cwd: work, stdio: 'pipe' });
  };
  try {
    run('req', '-x509', '-newkey', 'rsa:2048', '-keyout', 'root.key', '-out', 'root.pem', '-days', '3650', '-nodes',
      '-subj', '/CN=Test Root CA', '-addext', 'basicConstraints=critical,CA:TRUE');
    run('req', '-newkey', 'rsa:2048', '-keyout', 'mid.key', '-out', 'mid.csr', '-nodes', '-subj', '/CN=Test Intermediate');
    await writeFile(
      path.join(work, 'mid.ext'),
      `basicConstraints=critical,CA:${intermediateIsCa ? 'TRUE' : 'FALSE'}\nkeyUsage=critical,keyCertSign,cRLSign\n`,
      'utf8',
    );
    run('x509', '-req', '-in', 'mid.csr', '-CA', 'root.pem', '-CAkey', 'root.key', '-CAcreateserial',
      '-out', 'mid.pem', '-days', '3650', '-extfile', 'mid.ext');
    run('req', '-newkey', 'rsa:2048', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-nodes',
      '-subj', '/CN=Alice Example/emailAddress=alice@example.org');
    await writeFile(
      path.join(work, 'leaf.ext'),
      'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection\n',
      'utf8',
    );
    run('x509', '-req', '-in', 'leaf.csr', '-CA', 'mid.pem', '-CAkey', 'mid.key', '-CAcreateserial',
      '-out', 'leaf.pem', '-days', '3650', '-extfile', 'leaf.ext');

    const leaf = new X509Certificate(await readFile(path.join(work, 'leaf.pem')));
    const intermediate = new X509Certificate(await readFile(path.join(work, 'mid.pem')));
    const root = new X509Certificate(await readFile(path.join(work, 'root.pem')));
    return { leaf, others: [intermediate, root] };
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

test('a certificate that is not a CA cannot issue another certificate', async () => {
  const { leaf, others } = await makeChain(false);
  const result = buildChain(leaf, others, new Date());
  assert.equal(result.complete, false);
  assert.equal(result.trusted, false);
  assert.match(result.errors.join(' '), /"CN=Test Intermediate" is not a CA certificate/);
});

test('the same chain with a CA intermediate is complete and clean', async () => {
  const { leaf, others } = await makeChain(true);
  const result = buildChain(leaf, others, new Date());
  assert.equal(result.complete, true);
  assert.deepEqual(result.errors, []);
  assert.equal(result.chain.length, 3);
  assert.equal(result.trusted, false, 'the test root is not in the system store');
});
