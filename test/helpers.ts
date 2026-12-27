import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FixtureResolver, type FixtureData } from '../src/dns/resolver.js';

const here = path.dirname(fileURLToPath(import.meta.url));
/** dist/test -> project root -> test/fixtures */
export const FIXTURES = path.join(here, '..', '..', 'test', 'fixtures');

export function fixtureBuffer(name: string): Buffer {
  return readFileSync(path.join(FIXTURES, name));
}

export function fixtureText(name: string): string {
  return fixtureBuffer(name).toString('latin1');
}

export function fixtureDns(): FixtureResolver {
  const data = JSON.parse(readFileSync(path.join(FIXTURES, 'dns.json'), 'utf8')) as FixtureData;
  return new FixtureResolver(data);
}
