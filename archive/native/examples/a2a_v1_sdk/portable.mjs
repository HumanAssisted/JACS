/** Offline stock SDK check for a portable direct or scoped ML-DSA-87 card. */
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { AgentCard, verifyAgentCardSignature } from '@a2a-js/sdk';
import { calculateJwkThumbprint, importJWK } from 'jose';

const [major, minor] = process.versions.node.split('.').map(Number);
assert(major > 24 || (major === 24 && minor >= 7), 'ML-DSA WebCrypto needs Node >=24.7');
const require = createRequire(import.meta.url);
const sdk = JSON.parse(await readFile(join(dirname(require.resolve('@a2a-js/sdk')), '../package.json'), 'utf8'));
assert.equal(sdk.version, '1.3.0');
assert.equal(process.argv.length, 6, 'Usage: node portable.mjs CARD.json TRUSTED.json CARD_URI direct_root|local_only');

function parse(bytes) {
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  let members = 0;
  const parsed = JSON.parse(text, (_, value) => {
    if (value && typeof value === 'object' && !Array.isArray(value)) members += Object.keys(value).length;
    return value;
  });
  // In valid JSON each colon outside strings introduces one object member.
  // JSON.parse drops duplicates, including keys spelled with Unicode escapes.
  const punctuation = text.replace(/"(?:\\.|[^"\\])*"/gu, '');
  assert.equal(punctuation.split(':').length - 1, members, 'duplicate JSON member');
  return parsed;
}

function decode(encoded) {
  const bytes = Buffer.from(encoded, 'base64url');
  assert.equal(bytes.toString('base64url'), encoded, 'expected canonical base64url');
  return bytes;
}

function origin(uri) {
  const url = new URL(uri);
  assert.equal(url.href, uri);
  assert.equal(url.protocol, 'https:');
  assert.equal(url.origin + url.pathname, uri);
  assert(url.port !== '0' && url.hostname.includes('.') && !url.hostname.endsWith('.localhost'));
  assert(url.hostname.length <= 253 && !/^\d+$/.test(url.hostname.split('.').at(-1)));
  assert(url.hostname.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)));
  assert(/^\/[A-Za-z0-9/._~-]*$/.test(url.pathname) && !url.pathname.includes('//'));
  return url.origin;
}

const wire = parse(await readFile(process.argv[2]));
const trust = parse(await readFile(process.argv[3]));
const uri = process.argv[4];
const scope = process.argv[5];
assert(scope === 'direct_root' || scope === 'local_only');
const wrapped = Object.hasOwn(trust, 'jwk');
const jwk = wrapped ? trust.jwk : trust;
const { kid } = jwk;
assert.deepEqual(Object.keys(jwk).sort(), ['alg', 'kid', 'kty', 'pub', 'use']);
assert.equal(jwk.alg, 'ML-DSA-87');
assert.equal(jwk.kty, 'AKP');
assert.equal(jwk.use, 'sig');
assert.equal(decode(jwk.pub).length, 2592);
assert.equal(kid, await calculateJwkThumbprint(jwk));
if (wrapped) {
  assert.equal(trust.valid, true);
  assert.equal(trust.kid, kid);
  assert.equal(trust.algorithm, 'pq2025');
  assert.equal(trust.cardUri, uri);
  assert.equal(trust.scope, scope);
}

function checkProfile(value, expectedScope = scope) {
  assert.deepEqual(Object.keys(value).sort(), [
    'capabilities', 'defaultInputModes', 'defaultOutputModes', 'description',
    'name', 'signatures', 'skills', 'supportedInterfaces', 'version',
  ]);
  for (const skill of value.skills) {
    assert.deepEqual(Object.keys(skill).sort(), ['description', 'id', 'name', 'tags']);
  }
  const card = AgentCard.fromJSON(value);
  assert.deepEqual(AgentCard.toJSON(card), value, 'SDK changed wire fields');
  const nonempty = s => typeof s === 'string' && s.trim().length > 0;
  const list = a => Array.isArray(a) && a.length && a.every(nonempty);
  assert([card.name, card.description, card.version].every(nonempty));
  assert(list(card.defaultInputModes) && list(card.defaultOutputModes));
  assert(card.skills.length && card.skills.every(s => [s.id, s.name, s.description].every(nonempty) && list(s.tags)));
  const url = card.supportedInterfaces[0].url;
  assert.deepEqual(value.supportedInterfaces, [{ url, protocolVersion: '1.0', protocolBinding: 'JSONRPC' }]);
  assert.equal(origin(url), origin(uri));
  const extensions = value.capabilities.extensions;
  const { jacsId } = extensions[0].params;
  assert(nonempty(jacsId));
  const identity = { jacsId, jacsVersion: card.version };
  const scoped = expectedScope === 'local_only';
  assert.deepEqual(value.capabilities, {
    streaming: false, pushNotifications: false, extendedAgentCard: false,
    extensions: scoped ? [
      { uri: 'urn:jacs:a2a-scoped-v1', params: { ...identity, jacsScopedKid: kid, agentCardUri: uri } },
    ] : [
      { uri: 'urn:jacs:provenance-v1', params: { ...identity, jacsRootKid: kid } },
      { uri: 'urn:jacs:a2a-card-v1', params: { agentCardUri: uri } },
    ],
  });
  assert.equal(value.signatures.length, 1);
  const [signature] = value.signatures;
  assert.deepEqual(Object.keys(signature).sort(), ['protected', 'signature']);
  assert.deepEqual(parse(decode(signature.protected)), { alg: 'ML-DSA-87', kid, typ: 'JOSE' });
  assert.equal(decode(signature.signature).length, 4627);
  return card;
}

// Always return the independently pinned key. No discovery, header or policy
// guard runs inside the SDK negatives, even when a changed header names a URL.
const key = await importJWK(jwk, 'ML-DSA-87');
const official = verifyAgentCardSignature(async () => key);
const card = checkProfile(wire);
await official(card);
const sdkRefused = [];
const pinRefused = [];
// Check the intact, correctly signed card against the opposite authority.
assert.throws(() => checkProfile(wire, scope === 'local_only' ? 'direct_root' : 'local_only'), assert.AssertionError);
pinRefused.push('wrongScope');
function localRejection(name, value) {
  assert.throws(() => checkProfile(value), assert.AssertionError);
  pinRefused.push(name);
}
async function sdkRejection(name, value, verifier = official) {
  const parsed = AgentCard.fromJSON(value);
  await assert.rejects(() => verifier(parsed), { message: 'No valid signatures found on agent card.' });
  sdkRefused.push(name);
}
const [entry] = wire.signatures;
const changed = patch => ({ ...wire, signatures: [{ ...entry, ...patch }] });
const encode = text => Buffer.from(text).toString('base64url');
const header = parse(decode(entry.protected));
const debug = console.debug;
try {
  // The SDK prints the full signature on an expected rejection.
  console.debug = () => {};
  await sdkRejection('tamper', { ...wire, description: wire.description + ' modified' });
  const bits = decode(entry.signature);
  bits[0] ^= 1;
  await sdkRejection('bitflip', changed({ signature: bits.toString('base64url') }));
  const wrong = decode(jwk.pub);
  wrong[0] ^= 1;
  const other = await importJWK({ ...jwk, pub: wrong.toString('base64url') }, jwk.alg);
  await sdkRejection('wrongKey', wire, verifyAgentCardSignature(async () => other));
  for (const [name, patch] of Object.entries({
    HS256: { alg: 'HS256' }, ES256: { alg: 'ES256' }, none: { alg: 'none' },
    jku: { jku: 'https://other.example/jwks' }, jwk: { jwk },
  })) {
    const altered = changed({ protected: encode(JSON.stringify({ ...header, ...patch })),
      ...(name === 'none' ? { signature: '' } : {}) });
    // Header policy is checked locally. A stale signature would fail for
    // any changed header regardless of which headers an SDK allows.
    localRejection(name, altered);
  }
} finally {
  console.debug = debug;
}
// A valid signature does not cover an unprotected header. The portable profile
// rejects it independently of the SDK's successful cryptographic verification.
const unprotected = changed({ header: { jku: 'https://other.example/jwks' } });
await official(AgentCard.fromJSON(unprotected));
localRejection('unprotected', unprotected);
localRejection('unknownField', { ...wire, unknown: true });
localRejection('optionalField', { ...wire, documentationUrl: 'https://agent.example/doc' });
const extraSkill = structuredClone(wire);
extraSkill.skills[0].examples = ['extra'];
localRejection('optionalSkillField', extraSkill);
localRejection('padding', changed({ protected: entry.protected + '=' }));
const duplicate = '{"alg":"none",' + JSON.stringify(header).slice(1);
localRejection('duplicate', changed({ protected: encode(duplicate) }));
const moved = structuredClone(wire);
moved.capabilities.extensions.at(-1).params.agentCardUri += '/other';
localRejection('cardUri', moved);
console.log(JSON.stringify({ sdk: sdk.name, version: sdk.version, algorithm: jwk.alg,
  stockSdkSignatureVerified: true, sdkRefused, pinRefused }));
