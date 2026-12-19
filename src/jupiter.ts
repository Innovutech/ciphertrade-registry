import { createHash } from 'node:crypto';
import { canonicalMetadata, isSolanaScope, object, SOLANA_MAINNET_ASSETS_SCOPE, solanaTokenScope,
  validateMetadataPayload, type SignedRecord, type SolanaMainnetCatalog, type SolanaTokenPublication } from './protocol.ts';
import type { Candidate } from './publisher.ts';

const endpoint = 'https://api.jup.ag/tokens/v2/tag?query=verified';
const maxBytes = 16 * 1024 * 1024;
// This endpoint returns one unpaginated array (~3,850 rows at onboarding).
const minVerified = 3000;
type JupiterToken = Extract<SolanaTokenPublication, { source: 'jupiter' }>;
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex');

async function fetchVerified(request: typeof fetch): Promise<unknown[]> {
  const response = await request(endpoint, { redirect: 'error', credentials: 'omit',
    headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(20000) });
  const headers = response.headers;
  const length = headers.get('content-length');
  if (response.status !== 200 || !response.body || !/^application\/json(?:\s*;|$)/i.test(headers.get('content-type') ?? '')
    || headers.has('content-range') || headers.has('link')
    || (length !== null && (!/^\d+$/.test(length) || Number(length) > maxBytes))) {
    await response.body?.cancel();
    throw new Error('Invalid or incomplete Jupiter response (HTTP ' + response.status + ')');
  }
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  for await (const chunk of response.body) {
    bytes += chunk.byteLength;
    if (bytes > maxBytes) throw new Error('Jupiter response exceeds size limit');
    chunks.push(chunk);
  }
  if (length !== null && !headers.has('content-encoding') && bytes !== Number(length)) {
    throw new Error('Incomplete Jupiter response body');
  }
  let rows: unknown;
  try { rows = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, bytes))); }
  catch { throw new Error('Malformed Jupiter response'); }
  if (!Array.isArray(rows) || rows.length < minVerified
    || (headers.has('x-total-count') && Number(headers.get('x-total-count')) !== rows.length)) {
    throw new Error('Incomplete or oversized Jupiter token list');
  }
  return rows;
}

function token(scope: string, row: Record<string, unknown>, trustedLogo?: string): JupiterToken | null {
  const audit = row.audit === undefined ? {} : object(row.audit);
  if (typeof row.isVerified !== 'boolean' || !Array.isArray(row.tags) || !row.tags.every(tag => typeof tag === 'string')
    || (audit.isSus !== undefined && typeof audit.isSus !== 'boolean')) throw new Error('Invalid Jupiter verification fields');
  if (!row.isVerified || audit.isSus) return null;
  if (typeof row.id !== 'string' || typeof row.symbol !== 'string' || typeof row.decimals !== 'number'
    || typeof row.tokenProgram !== 'string') throw new Error('Invalid Jupiter identity');
  const name = typeof row.name === 'string' ? row.name.trim() : '';
  const metadata: Omit<JupiterToken, 'revision'> = {
    source: 'jupiter', network: 'mainnet', mint: row.id, program: row.tokenProgram,
    decimals: row.decimals, symbol: row.symbol,
    ...(name && name.length <= 128 && !/[\p{Cc}\p{Cf}\u2028\u2029]/u.test(name) ? { name } : {}),
    spam: false, isVerified: true, isDefault: true,
    verification: row.tags.includes('strict') && row.tags.includes('community') ? 'official' : 'community',
  };
  const validated = (value: typeof metadata) => {
    const payload = { ...value, revision: sha256(canonicalMetadata(value)) };
    validateMetadataPayload('token', scope, payload);
    return payload;
  };
  if (trustedLogo) return validated({ ...metadata, logoUrl: trustedLogo });
  if (typeof row.icon === 'string' && row.icon.length <= 2048) {
    try {
      const url = new URL(row.icon);
      if (!url.port && !/[\p{Cc}\p{Cf}#\\]/u.test(row.icon)) return validated({ ...metadata, logoUrl: row.icon });
    } catch { /* Retry without the optional icon. All identity checks still apply. */ }
  }
  return validated(metadata);
}

export function isJupiter(row: Pick<Candidate, 'kind' | 'scope'>, payload: unknown): payload is JupiterToken {
  return row.kind === 'token' && isSolanaScope(row.scope) && (payload as SolanaTokenPublication)?.source === 'jupiter';
}

export function checkJupiterCoverage(records: Candidate[], previous: SignedRecord[]): string | null {
  const current = new Map<string, string>();
  for (const row of records) {
    if (!isJupiter(row, row.payload)) continue;
    if (current.has(row.scope)) throw new Error('Duplicate Jupiter scope');
    const { revision, ...metadata } = row.payload;
    if (revision !== sha256(canonicalMetadata(metadata))) throw new Error('Jupiter revision does not match normalized metadata');
    current.set(row.scope, revision);
  }
  const prior = previous.filter(row => isJupiter(row.statement, row.payload));
  // Count lost identities, not net change. Replacements and TW fallbacks can mask a truncated feed.
  const removed = prior.filter(row => !current.has(row.statement.scope)).length;
  if (removed > 250 || removed * 10 > prior.length) throw new Error('Excessive Jupiter removals; check feed completeness before preparing again');
  if (!current.size) return null;
  return sha256(JSON.stringify([...current.values()].sort()));
}

// Start from the fresh pinned TW import, never the prior merged rows: a delisted
// mint naturally falls back to TW (or disappears if it has no other source).
export async function importJupiter(rows: Candidate[], previous: SignedRecord[], request: typeof fetch = fetch) {
  const catalog = rows.find(row => row.scope === SOLANA_MAINNET_ASSETS_SCOPE)?.payload as SolanaMainnetCatalog | undefined;
  if (!catalog) throw new Error('Jupiter requires the curated Solana mainnet catalog');
  const curated = new Set(catalog.tokens.map(token => token.mint));
  const merged = new Map(rows.map(row => [row.scope, row]));
  const seen = new Set<string>();
  let verified = 0;
  for (const value of await fetchVerified(request)) {
    const row = object(value);
    if (typeof row.id !== 'string') throw new Error('Invalid Jupiter mint');
    const scope = solanaTokenScope(row.id);
    if (seen.has(scope)) throw new Error('Duplicate Jupiter mint');
    seen.add(scope);
    const tw = merged.get(scope)?.payload as SolanaTokenPublication | undefined;
    // Trust Wallet can veto a spam mint, but its precision is not authoritative.
    // Keep a conflicting identity entirely separate, including its artwork.
    const payload = token(scope, row, tw && tw.decimals === row.decimals ? tw.logoUrl : undefined);
    if (!payload) continue;
    verified++;
    if (tw?.spam || curated.has(payload.mint)) continue;
    merged.set(scope, { kind: 'token', scope, payload });
  }
  if (verified < minVerified) throw new Error('Incomplete Jupiter verified coverage');
  const records = [...merged.values()].sort((a, b) => a.scope.localeCompare(b.scope, 'en'));
  const revision = checkJupiterCoverage(records, previous);
  if (!revision) throw new Error('Missing Jupiter token feed');
  return { records, source: { name: 'jupiter', revision } };
}
