import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FIXTURES } from './helpers.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const cli = path.join(here, '..', 'src', 'cli.js');

test('the CLI prints a JSON report', () => {
  const run = spawnSync(
    process.execPath,
    [cli, path.join(FIXTURES, 'dkim-signed.eml'), '--fixtures', path.join(FIXTURES, 'dns.json'), '--json'],
    { encoding: 'utf8' },
  );
  assert.equal(run.status, 0, run.stderr);
  const report = JSON.parse(run.stdout) as { verdict: string; dkim: { status: string }[] };
  assert.equal(report.verdict, 'trusted');
  assert.equal(report.dkim[0].status, 'pass');
});

test('the CLI prints a readable report', () => {
  const run = spawnSync(
    process.execPath,
    [cli, path.join(FIXTURES, 'dkim-tampered.eml'), '--fixtures', path.join(FIXTURES, 'dns.json')],
    { encoding: 'utf8' },
  );
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /DKIM\s+fail/);
  assert.match(run.stdout, /Verdict:/);
});

test('the CLI explains a missing file', () => {
  const run = spawnSync(process.execPath, [cli, '/nonexistent/message.eml'], { encoding: 'utf8' });
  assert.equal(run.status, 2);
  assert.match(run.stderr, /Could not read/);
});
