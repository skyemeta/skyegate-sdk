/**
 * Post-quantum signature check for the InsumerAPI JWT (ML-DSA-65, RFC 9964).
 *
 * InsumerAPI returns a sibling `pqJwt` beside `jwt`: a compact JWS with
 * `alg: "ML-DSA-65"` over the same claims, signed under a post-quantum key
 * published in the same JWKS as an RFC 9964 `AKP` entry. It is ADDITIVE; the
 * ES256 `jwt` this package already verifies is unchanged.
 *
 * ML-DSA is not in Web Crypto or jose. Verification uses `@noble/post-quantum`, a
 * dependency of this package; if it cannot be loaded, the status is `unverifiable`
 * with a reason, never a silent pass or a silent failure.
 *
 * Policy (State Attestation Spec, Check 6, for a live access decision): the status
 * is always reported. `refuted` (present and failing) always fails. From
 * `pqRequiredFrom` (default DEFAULT_PQ_REQUIRED_FROM, judged by this process's
 * clock) an `absent` or `unverifiable` signature fails too. `pqRequiredFrom: null`
 * turns that requirement off.
 */

export type PqStatus = 'verified' | 'refuted' | 'absent' | 'unverifiable';

export interface PqResult {
  status: PqStatus;
  kid?: string;
  reason?: string;
}

// A content token is an attestation JWT, so its post-quantum signature must be made with the
// attestation key. The JWKS also publishes a trust-profile key; a signature under it is refused.
const EXPECTED_PQ_KID = 'insumer-attest-pq1';

type MlDsa = { verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array) => boolean };
let mlDsaPromise: Promise<MlDsa | null> | undefined;
async function loadMlDsa(): Promise<MlDsa | null> {
  if (!mlDsaPromise) {
    mlDsaPromise = (async () => {
      try {
        // The optional peer is loaded at run time. A bundler that sees `import(name)` with a
        // variable replaces it with an empty context that always throws (webpack, as used by
        // Next.js), so the post-quantum signature would never verify. These comments tell webpack,
        // Turbopack and Vite to leave the import to the runtime, which resolves it from
        // node_modules like any other package.
        const name = '@noble/post-quantum/ml-dsa.js';
        const mod = (await import(/* webpackIgnore: true */ /* turbopackIgnore: true */ /* @vite-ignore */ name)) as { ml_dsa65?: MlDsa };
        return mod.ml_dsa65 ?? null;
      } catch {
        return null;
      }
    })();
  }
  return mlDsaPromise;
}

function b64urlToBytes(s: string): Uint8Array {
  let b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4;
  if (pad === 2) b64 += '==';
  else if (pad === 3) b64 += '=';
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const pqKeyCache = new Map<string, { at: number; keys: Map<string, Uint8Array> }>();
const PQ_KEY_TTL_MS = 10 * 60 * 1000;

async function fetchPqKey(jwksUrl: string, kid: string): Promise<Uint8Array> {
  const cached = pqKeyCache.get(jwksUrl);
  if (cached && Date.now() - cached.at < PQ_KEY_TTL_MS && cached.keys.has(kid)) {
    return cached.keys.get(kid)!;
  }
  const res = await fetch(jwksUrl);
  if (!res.ok) throw new Error(`JWKS fetch failed: HTTP ${res.status}`);
  const jwks = (await res.json()) as { keys?: Array<Record<string, unknown>> };
  const keys = new Map<string, Uint8Array>();
  for (const k of jwks.keys ?? []) {
    if (k.kty === 'AKP' && k.alg === 'ML-DSA-65' && typeof k.kid === 'string' && typeof k.pub === 'string') {
      keys.set(k.kid, b64urlToBytes(k.pub));
    }
  }
  pqKeyCache.set(jwksUrl, { at: Date.now(), keys });
  const key = keys.get(kid);
  if (!key) throw new Error(`JWKS has no ML-DSA-65 key matching pqKid "${kid}"`);
  return key;
}

/**
 * Verify the post-quantum signature and bind it to the already-verified ES256 payload.
 * Never throws; every outcome is a status.
 */
export async function verifyPqCompanion(
  pqJwt: unknown,
  classicalPayload: Record<string, unknown>,
  jwksUrl: string,
): Promise<PqResult> {
  if (pqJwt === undefined || pqJwt === null || pqJwt === '') {
    return { status: 'absent', reason: 'No pqJwt was passed beside jwt: pass the pqJwt returned with it (or set pqRequiredFrom: null to accept results without one)' };
  }
  if (typeof pqJwt !== 'string') return { status: 'refuted', reason: 'pqJwt must be a string' };
  const parts = pqJwt.split('.');
  if (parts.length !== 3) return { status: 'refuted', reason: 'pqJwt is not a 3-segment compact JWS' };
  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[1])));
  } catch {
    return { status: 'refuted', reason: 'pqJwt header or payload is not valid JSON' };
  }
  const isObject = (v: unknown) => v !== null && typeof v === 'object' && !Array.isArray(v);
  if (!isObject(header) || !isObject(payload)) {
    return { status: 'refuted', reason: 'pqJwt header and payload must be JSON objects' };
  }
  const kid = typeof header.kid === 'string' ? header.kid : undefined;
  if (header.alg !== 'ML-DSA-65' || !kid) {
    return { status: 'refuted', kid, reason: `pqJwt header must carry alg ML-DSA-65 and a kid (got ${String(header.alg)})` };
  }
  if (kid !== EXPECTED_PQ_KID) {
    return { status: 'refuted', kid, reason: `pqJwt is signed by "${kid}"; a content token's post-quantum signature must be made with "${EXPECTED_PQ_KID}"` };
  }
  const mlDsa = await loadMlDsa();
  if (!mlDsa) {
    return { status: 'unverifiable', kid, reason: 'ML-DSA verifier unavailable (@noble/post-quantum could not be loaded)' };
  }
  let publicKey: Uint8Array;
  try {
    publicKey = await fetchPqKey(jwksUrl, kid);
  } catch (err) {
    return { status: 'unverifiable', kid, reason: err instanceof Error ? err.message : String(err) };
  }
  const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  let ok = false;
  try {
    ok = mlDsa.verify(b64urlToBytes(parts[2]), signingInput, publicKey);
  } catch (err) {
    return { status: 'refuted', kid, reason: `ML-DSA verification error: ${err instanceof Error ? err.message : String(err)}` };
  }
  if (!ok) return { status: 'refuted', kid, reason: 'pqJwt signature does not verify' };
  // The post-quantum signature binds the FULL claim set: same member names, deeply equal values, compared as
  // parsed JSON and never by bytes. Everything the caller reads from the ES256 JWT (`sub`,
  // `results`, `conditionHash`, the block anchor) is therefore vouched for by the post-quantum signature too.
  const claim = firstClaimDifference(payload, classicalPayload);
  if (claim !== null) {
    return { status: 'refuted', kid, reason: `pqJwt claim "${claim}" differs from the ES256 JWT` };
  }
  return { status: 'verified', kid };
}

const MAX_CLAIM_DEPTH = 128;

/**
 * First path at which two parsed JSON values differ, or null when deeply equal. Objects are
 * compared without regard to member order, arrays in order, primitives by value; a member on one
 * side only is a difference. Nesting past MAX_CLAIM_DEPTH is reported as a difference, never
 * walked, so this cannot throw or overflow the stack.
 */
function firstClaimDifference(a: unknown, b: unknown, path = '', depth = 0): string | null {
  if (depth > MAX_CLAIM_DEPTH) return path || '(nesting too deep to compare)';
  if (a === b) return null;
  const aObj = a !== null && typeof a === 'object';
  const bObj = b !== null && typeof b === 'object';
  if (!aObj || !bObj || Array.isArray(a) !== Array.isArray(b)) return path;
  if (Array.isArray(a)) {
    const bArr = b as unknown[];
    if (a.length !== bArr.length) return path;
    for (let i = 0; i < a.length; i++) {
      const d = firstClaimDifference(a[i], bArr[i], `${path}[${i}]`, depth + 1);
      if (d !== null) return d;
    }
    return null;
  }
  const ao = a as Record<string, unknown>;
  const bo = b as Record<string, unknown>;
  const has = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
  for (const k of Object.keys(ao)) if (!has(bo, k)) return path ? `${path}.${k}` : k;
  for (const k of Object.keys(bo)) if (!has(ao, k)) return path ? `${path}.${k}` : k;
  for (const k of Object.keys(ao)) {
    const d = firstClaimDifference(ao[k], bo[k], path ? `${path}.${k}` : k, depth + 1);
    if (d !== null) return d;
  }
  return null;
}

/**
 * The cutoff this package applies when the caller sets none: the date InsumerAPI began signing
 * every attestation with ML-DSA-65, the cutoff the State Attestation Spec recommends.
 */
export const DEFAULT_PQ_REQUIRED_FROM = '2026-09-01T00:00:00Z';

/**
 * Policy: does this post-quantum status fail the check? `undefined` uses
 * DEFAULT_PQ_REQUIRED_FROM; `null` turns the requirement off (refuted still fails).
 */
export function pqFails(result: PqResult, pqRequiredFrom?: string | Date | null): boolean {
  if (result.status === 'refuted') return true;
  if (result.status === 'verified') return false;
  const cutoff = pqRequiredFrom === undefined ? DEFAULT_PQ_REQUIRED_FROM : pqRequiredFrom;
  if (cutoff === null) return false;
  const from = new Date(cutoff).getTime();
  if (isNaN(from)) {
    throw new Error(`pqRequiredFrom is not a valid date: ${String(cutoff)}`);
  }
  return Date.now() >= from;
}
