import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FixtureResolver } from '../src/dns/resolver.js';
import { evaluateSpf } from '../src/spf/evaluate.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const cli = path.join(here, '..', 'src', 'cli.js');

const resolver = new FixtureResolver({
  txt: {
    'explain.example': ['v=spf1 -all exp=why._spf.%{d}'],
    'why._spf.explain.example': ['Mail from %{d} should only be sent by its own servers; %{i} is not one of them.'],
    'macros.example': ['v=spf1 -all exp=text.%{d}'],
    'text.macros.example': ['%{o} rejected %{i} at %{t}; client %{c}; receiver %{r}'],
    'missing.example': ['v=spf1 -all exp=nowhere.example'],
    'two.example': ['v=spf1 -all exp=two-records.example'],
    'two-records.example': [['first explanation'], ['second explanation']],
    'bad.example': ['v=spf1 -all exp=bad-text.example'],
    'bad-text.example': ['%{z} is not a macro'],
    'passing.example': ['v=spf1 +all exp=why._spf.explain.example'],
    'only-on-fail.example': ['v=spf1 ~all exp=why._spf.explain.example'],
  },
});

test('a fail carries the explanation the domain published', async () => {
  const result = await evaluateSpf({ ip: '203.0.113.10', sender: 'a@explain.example', helo: 'mail.explain.example', resolver });
  assert.equal(result.status, 'fail');
  assert.equal(
    result.explanationText,
    'Mail from explain.example should only be sent by its own servers; 203.0.113.10 is not one of them.',
  );
});

test('the explanation text can use the exp-only macros', async () => {
  const result = await evaluateSpf({
    ip: '203.0.113.10',
    sender: 'bob@macros.example',
    helo: 'mail.macros.example',
    resolver,
    now: new Date(1_800_000_000_000),
  });
  assert.equal(result.status, 'fail');
  assert.equal(
    result.explanationText,
    'macros.example rejected 203.0.113.10 at 1800000000; client 203.0.113.10; receiver unknown',
  );
});

test('a pass never looks up the explanation', async () => {
  const result = await evaluateSpf({ ip: '203.0.113.10', sender: 'a@passing.example', helo: 'mail.passing.example', resolver });
  assert.equal(result.status, 'pass');
  assert.equal(result.explanationText, undefined);
});

test('a softfail is not a fail, so there is no explanation', async () => {
  const result = await evaluateSpf({ ip: '203.0.113.10', sender: 'a@only-on-fail.example', helo: 'mail.only-on-fail.example', resolver });
  assert.equal(result.status, 'softfail');
  assert.equal(result.explanationText, undefined);
});

test('a missing, doubled or malformed explanation leaves the result alone', async () => {
  for (const domain of ['missing.example', 'two.example', 'bad.example']) {
    const result = await evaluateSpf({ ip: '203.0.113.10', sender: `a@${domain}`, helo: `mail.${domain}`, resolver });
    assert.equal(result.status, 'fail', domain);
    assert.equal(result.explanationText, undefined, domain);
  }
});

test('the CLI prints the published explanation and says who wrote it', async () => {
  const directory = await mkdtemp(path.join(tmpdir(), 'esa-explanation-'));
  try {
    const message = path.join(directory, 'message.eml');
    const fixtures = path.join(directory, 'dns.json');
    await writeFile(
      message,
      [
        'Return-Path: <a@explain.example>',
        'From: A <a@explain.example>',
        'To: b@example.net',
        'Subject: A rejected message',
        'Date: Thu, 31 Dec 2026 05:00:00 +0100',
        'Message-ID: <rejected@explain.example>',
        '',
        'Hello.',
        '',
      ].join('\r\n'),
      'latin1',
    );
    await writeFile(
      fixtures,
      JSON.stringify({ txt: { 'explain.example': ['v=spf1 -all exp=why._spf.%{d}'], 'why._spf.explain.example': ['Not our server.'] } }),
      'utf8',
    );
    const run = spawnSync(process.execPath, [cli, message, '--fixtures', fixtures, '--ip', '203.0.113.10'], { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, /explain\.example explains: Not our server\./);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
