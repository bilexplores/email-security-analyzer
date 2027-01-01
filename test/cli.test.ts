import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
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

test('--require passes a message that meets the bar', () => {
  const run = spawnSync(
    process.execPath,
    [cli, path.join(FIXTURES, 'dkim-signed.eml'), '--fixtures', path.join(FIXTURES, 'dns.json'), '--require', 'trusted'],
    { encoding: 'utf8' },
  );
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /Verdict: trusted/);
});

test('--require fails a message that does not meet the bar', () => {
  const run = spawnSync(
    process.execPath,
    [cli, path.join(FIXTURES, 'smime-signed.eml'), '--fixtures', path.join(FIXTURES, 'dns.json'), '--require', 'trusted'],
    { encoding: 'utf8' },
  );
  assert.equal(run.status, 3, run.stderr);
  assert.match(run.stderr, /Verdict suspicious does not meet --require trusted/);
});

test('--require still prints the report it rejects', () => {
  const run = spawnSync(
    process.execPath,
    [cli, path.join(FIXTURES, 'smime-signed.eml'), '--fixtures', path.join(FIXTURES, 'dns.json'), '--json', '--require', 'trusted'],
    { encoding: 'utf8' },
  );
  assert.equal(run.status, 3, run.stderr);
  const report = JSON.parse(run.stdout) as { verdict: string };
  assert.equal(report.verdict, 'suspicious');
});

test('--require accepts the lowest bar', () => {
  const run = spawnSync(
    process.execPath,
    [cli, path.join(FIXTURES, 'smime-signed.eml'), '--fixtures', path.join(FIXTURES, 'dns.json'), '--require', 'suspicious'],
    { encoding: 'utf8' },
  );
  assert.equal(run.status, 0, run.stderr);
});

test('--require rejects a verdict that is not a verdict', () => {
  const run = spawnSync(
    process.execPath,
    [cli, path.join(FIXTURES, 'dkim-signed.eml'), '--fixtures', path.join(FIXTURES, 'dns.json'), '--require', 'probably'],
    { encoding: 'utf8' },
  );
  assert.equal(run.status, 2);
  assert.match(run.stderr, /--require expects one of trusted, unverified, suspicious/);
});

test('--version reports the version in the package manifest', () => {
  const manifest = JSON.parse(readFileSync(path.join(here, '..', '..', 'package.json'), 'utf8')) as { version: string };
  const run = spawnSync(process.execPath, [cli, '--version'], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(run.stdout.trim(), manifest.version);
});
