import test from 'node:test';
import assert from 'node:assert/strict';
import { matchesSuffix } from '../src/dns-wire.ts';
import { tokenMatches } from '../src/gateway-mode.ts';
import { maskUpstream } from '../src/resolver.ts';

test('matchesSuffix matches bare TLDs and reverse-DNS zones', () => {
  const zones = new Set(['lan', 'in-addr.arpa', 'localhost']);
  assert.equal(matchesSuffix(zones, 'localhost'), true);
  assert.equal(matchesSuffix(zones, 'router.lan'), true);
  assert.equal(matchesSuffix(zones, '1.1.168.192.in-addr.arpa'), true);
  assert.equal(matchesSuffix(zones, 'example.com'), false);
  assert.equal(matchesSuffix(zones, 'notlan'), false);
});

test('matchesSuffix matches an entry and everything beneath it', () => {
  const domains = new Set(['x.com']);
  assert.equal(matchesSuffix(domains, 'x.com'), true);
  assert.equal(matchesSuffix(domains, 'API.x.com'), true);
  assert.equal(matchesSuffix(domains, 'notx.com'), false);
  assert.equal(matchesSuffix(domains, ''), false);
});

test('maskUpstream hides the account slug of a Gateway endpoint', () => {
  const masked = maskUpstream('https://abcdef123.cloudflare-gateway.com/dns-query');
  assert.equal(masked, 'https://abc***.cloudflare-gateway.com/dns-query');
  assert.ok(!masked.includes('abcdef123'), 'the full slug never appears');
  assert.equal(maskUpstream('not a url'), '***');
});

test('tokenMatches accepts the exact token and nothing else', () => {
  assert.equal(tokenMatches('s3cret', 's3cret'), true);
  assert.equal(tokenMatches('s3crea', 's3cret'), false);
  assert.equal(tokenMatches('s3cret ', 's3cret'), false, 'no length slack');
  assert.equal(tokenMatches('', 's3cret'), false);
  assert.equal(tokenMatches(undefined, 's3cret'), false);
});
