import test from 'node:test';
import assert from 'node:assert/strict';
import { __internals as w } from '../src/index.ts';

function withLists({ priv = [] }, fn) {
  w.__resetState();
  w.__setState({ priv: new Set(priv) });
  try { fn(); } finally { w.__resetState(); }
}

test('isDomainPrivate matches bare TLDs and reverse-DNS zones', () => {
  withLists({ priv: ['lan', 'in-addr.arpa', 'localhost'] }, () => {
    assert.equal(w.isDomainPrivate('localhost'), true);
    assert.equal(w.isDomainPrivate('router.lan'), true);
    assert.equal(w.isDomainPrivate('1.1.168.192.in-addr.arpa'), true);
    assert.equal(w.isDomainPrivate('example.com'), false);
    assert.equal(w.isDomainPrivate('notlan'), false);
  });
});

test('isGeoBypassDomain matches an entry and everything beneath it', () => {
  w.__resetState();
  w.__setState({ geoBypass: new Set(['x.com']) });
  try {
    assert.equal(w.isGeoBypassDomain('x.com'), true);
    assert.equal(w.isGeoBypassDomain('api.x.com'), true);
    assert.equal(w.isGeoBypassDomain('notx.com'), false);
  } finally { w.__resetState(); }
});

test('maskUpstream hides the account slug of a Gateway endpoint', () => {
  const masked = w.maskUpstream('https://abcdef123.cloudflare-gateway.com/dns-query');
  assert.equal(masked, 'https://abc***.cloudflare-gateway.com/dns-query');
  assert.ok(!masked.includes('abcdef123'), 'the full slug never appears');
  assert.equal(w.maskUpstream('not a url'), '***');
});

test('tokenMatches accepts the exact token and nothing else', () => {
  assert.equal(w.tokenMatches('s3cret', 's3cret'), true);
  assert.equal(w.tokenMatches('s3crea', 's3cret'), false);
  assert.equal(w.tokenMatches('s3cret ', 's3cret'), false, 'no length slack');
  assert.equal(w.tokenMatches('', 's3cret'), false);
  assert.equal(w.tokenMatches(undefined, 's3cret'), false);
});
