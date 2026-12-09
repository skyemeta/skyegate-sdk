// Post-quantum policy (State Attestation Spec, Check 6): by default a JWT whose post-quantum
// signature is missing, refuted or unverifiable is refused; pqRequiredFrom: null turns the
// requirement off but a refuted signature still fails.
// Run: npm test
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

const buildDir = process.env.SDK_BUILD || path.resolve(import.meta.dirname, '..', 'build');
const { validateContentToken, DEFAULT_PQ_REQUIRED_FROM } = await import(pathToFileURL(path.join(buildDir, 'index.js')).href);

const HOLDER = '0x1111111111111111111111111111111111111111';
const COND = { type: 'token_balance' };
const b64 = (u8) => Buffer.from(u8).toString('base64url');
let server, jwksUrl, es, pq, serveAkp = true;

before(async () => {
  es = await generateKeyPair('ES256');
  pq = ml_dsa65.keygen();
  const ecJwk = { ...(await exportJWK(es.publicKey)), kid: 'insumer-attest-v2', alg: 'ES256', use: 'sig' };
  const akp = { kty: 'AKP', alg: 'ML-DSA-65', kid: 'insumer-attest-pq1', pub: b64(pq.publicKey) };
  server = http.createServer((_q, r) => { r.setHeader('content-type', 'application/json'); r.end(JSON.stringify({ keys: serveAkp ? [ecJwk, akp] : [ecJwk] })); });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  jwksUrl = `http://127.0.0.1:${server.address().port}/jwks.json`;
});
after(() => server.close());

const claims = { pass: true, results: [{ met: true, evaluatedCondition: { type: 'token_balance', chainId: 8453, contractAddress: '0xabc', threshold: '1', operator: 'gte' } }] };
async function attestation() {
  const now = Math.floor(Date.now() / 1000);
  const payload = { ...claims, iss: 'https://api.insumermodel.com', sub: HOLDER, iat: now, exp: now + 1800, jti: 'att_pq' };
  const jwt = await new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid: 'insumer-attest-v2' })
    .setIssuer(payload.iss).setSubject(HOLDER).setIssuedAt(now).setExpirationTime(payload.exp).setJti(payload.jti).sign(es.privateKey);
  const [, body] = jwt.split('.');
  const head = b64(Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', kid: 'insumer-attest-pq1', typ: 'JWT' })));
  const sig = ml_dsa65.sign(Buffer.from(`${head}.${body}`, 'ascii'), pq.secretKey);
  return { jwt, pqJwt: `${head}.${body}.${b64(sig)}` };
}
const opts = (extra) => ({ jwksUrl, allowDirectAttestations: true, expectedWallet: { address: HOLDER }, expectedConditions: [COND], ...extra });

test('the default cutoff is the one the spec recommends', () => {
  assert.equal(DEFAULT_PQ_REQUIRED_FROM, '2026-09-01T00:00:00Z');
});

test('a verified post-quantum signature passes by default', async () => {
  const { jwt, pqJwt } = await attestation();
  const r = await validateContentToken(jwt, opts({ pqJwt }));
  assert.equal(r.pq.status, 'verified');
  assert.equal(r.pass, true, r.error);
});

test('by default a JWT without its pqJwt is refused, and the error names pqJwt', async () => {
  const { jwt } = await attestation();
  const r = await validateContentToken(jwt, opts({}));
  assert.equal(r.pq.status, 'absent');
  assert.equal(r.pass, false);
  assert.match(r.error, /pqJwt/);
  assert.doesNotMatch(r.error, /companion/);
});

test('a tampered post-quantum signature is refused, with or without the requirement', async () => {
  const { jwt, pqJwt } = await attestation();
  const p = pqJwt.split('.'); const s = Buffer.from(p[2], 'base64url'); s[10] ^= 1; p[2] = b64(s);
  for (const extra of [{}, { pqRequiredFrom: null }]) {
    const r = await validateContentToken(jwt, opts({ pqJwt: p.join('.'), ...extra }));
    assert.equal(r.pq.status, 'refuted');
    assert.equal(r.pass, false);
  }
});

test('an unresolvable post-quantum key is refused by default', async () => {
  serveAkp = false;
  try {
    const { jwt, pqJwt } = await attestation();
    // A fresh URL so the key cache from earlier tests is not used.
    const r = await validateContentToken(jwt, opts({ pqJwt, jwksUrl: `${jwksUrl}?nokey` }));
    assert.equal(r.pq.status, 'unverifiable');
    assert.equal(r.pass, false);
  } finally { serveAkp = true; }
});

test('pqRequiredFrom: null accepts a JWT without a post-quantum signature, and reports it', async () => {
  const { jwt } = await attestation();
  const r = await validateContentToken(jwt, opts({ pqRequiredFrom: null }));
  assert.equal(r.pq.status, 'absent');
  assert.equal(r.pass, true, r.error);
});

test('a cutoff in the future does not require it yet; an invalid cutoff is an error', async () => {
  const { jwt } = await attestation();
  assert.equal((await validateContentToken(jwt, opts({ pqRequiredFrom: '2999-01-01T00:00:00Z' }))).pass, true);
  const bad = await validateContentToken(jwt, opts({ pqRequiredFrom: 'not a date' }));
  assert.equal(bad.pass, false);
  assert.match(bad.error, /pqRequiredFrom is not a valid date/);
});
