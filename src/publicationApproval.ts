import { isDappScope, isSolanaScope, metadataDigest, type SignedTrust } from './protocol.ts';
import { isJupiter } from './jupiter.ts';
import type { VerifiedPublication } from './publicationLifecycle.ts';
import type { Candidate, PreparedPublication } from './publisher.ts';

export type PublicationPath = 'review' | 'upstream' | 'unchanged' | 'deferred';
const commit = /^[0-9a-f]{40}$/;

// Only the authenticated records carry authority. Release notes, Git tags and
// review-provenance.json are informational and can be missing or replaced.
function approvedRevision(previous: VerifiedPublication | null, revision: string): previous is VerifiedPublication {
  if (!previous || !commit.test(revision)) return false;
  let anchored = false;
  for (const { statement: { kind, scope }, payload } of previous.records) {
    if (kind !== 'token' && kind !== 'asset' && !(kind === 'domains' && isDappScope(scope))) continue;
    const row = payload as { source?: string; revision?: string };
    if (row.source !== 'ciphertrade') continue;
    if (row.revision !== revision) return false;
    anchored = true;
  }
  return anchored;
}

export function publicationPath(options: {
  previous: VerifiedPublication | null; revision: string; changed: boolean;
  scheduled: boolean; enabled: boolean; requestFeed: boolean;
}): PublicationPath {
  const { previous, revision, changed, scheduled, enabled, requestFeed } = options;
  // A local edit can leave all displayed fields unchanged (e.g. importer code).
  // Still require a review to establish its signed revision. Never let a timer
  // replace the pending review or silently treat the merged edit as approved.
  if (!approvedRevision(previous, revision)) return scheduled ? 'deferred' : 'review';
  if (!changed) return 'unchanged';
  if (!enabled || requestFeed) return scheduled ? 'deferred' : 'review';
  return 'upstream';
}

// Compare the local authority in both directions, including withdrawals.
// Upstream display descriptors cannot add or replace position-action policy.
function protectedValue({ kind, scope, payload }: Candidate): unknown {
  const row = payload as Record<string, unknown>;
  if (kind === 'descriptor' && /^[1-9]\d*:0x[0-9a-f]{40}:0x[0-9a-f]{8}$/.test(scope)) return undefined;
  if (kind === 'domains' && isDappScope(scope)) {
    if (row.source === 'trustwallet' && row.verified === false) return undefined;
    // Curated dApps may inherit the discovered artwork, never the identity.
    const { logoUrl: _logo, ...identity } = row;
    return identity;
  }
  if (kind === 'token' || kind === 'asset') {
    if (row.source === 'trustwallet' || isJupiter({ kind, scope }, payload)) return undefined;
    // A curated address with no decimals can produce an artwork-only row
    // solely because a Trust Wallet logo exists. Its catalog stays protected.
    if (kind === 'asset' && row.source === 'ciphertrade') return undefined;
    // The local token lists and classifications are separately signed. Merged
    // display records can also inherit names, artwork and spam from Trust Wallet.
    if (row.source === 'ciphertrade') {
      const { logoUrl: _logo, name: _name, spam: _spam, ...identity } = row;
      return identity;
    }
  }
  return payload;
}

// Keep the latest authorization checks in finalizePublication. Falling back to
// an older trust file here could ignore a key or record revocation.
export function assertApprovedTrust(previous: VerifiedPublication | null, trust: SignedTrust) {
  if (!previous || metadataDigest(trust) !== metadataDigest(previous.trust)) {
    throw new Error('Trust policy changes require manual publication before automatic signing');
  }
}

export function assertUpstreamSnapshot(
  prepared: PreparedPublication, previous: VerifiedPublication | null, revision: string, trust: SignedTrust,
) {
  if (!approvedRevision(previous, revision) || prepared.baseDigest !== previous.contentDigest) {
    throw new Error('Unapproved upstream publication base');
  }
  assertApprovedTrust(previous, trust);
  const sources = new Map(prepared.sources.map(row => [row.name, row.revision]));
  const jupiter = previous.records.some(row => isJupiter(row.statement, row.payload));
  if (sources.size !== prepared.sources.length || sources.size !== (jupiter ? 4 : 3)
    || sources.get('curated') !== revision || !commit.test(sources.get('trustWallet') ?? '')
    || !commit.test(sources.get('registry') ?? '') || sources.has('jupiter') !== jupiter) {
    throw new Error('Unexpected upstream publication sources');
  }
  const protectedRows = new Map<string, string>();
  const solana = previous.records.some(row => row.statement.kind === 'token' && isSolanaScope(row.statement.scope));
  for (const { statement, payload } of previous.records) {
    const value = protectedValue({ ...statement, payload });
    if (value !== undefined) protectedRows.set(`${statement.kind}:${statement.scope}`, metadataDigest(value));
  }
  for (const row of prepared.records) {
    const { kind, scope, payload } = row;
    const id = `${kind}:${scope}`;
    if (kind === 'token' && isSolanaScope(scope) && !solana) throw new Error('New Solana feed requires review');
    if (kind === 'token' || kind === 'asset' || (kind === 'domains' && isDappScope(scope))) {
      const asset = payload as { source?: string; revision?: string };
      if (asset.source === 'ciphertrade' && asset.revision !== revision) {
        throw new Error('Unapproved local record revision');
      }
      if (asset.source === 'trustwallet' && asset.revision !== sources.get('trustWallet')) {
        throw new Error('Trust Wallet source revision mismatch');
      }
    }
    const value = protectedValue(row);
    if (value === undefined) continue;
    if (protectedRows.get(id) !== metadataDigest(value)) throw new Error(`Local record requires review: ${id}`);
    protectedRows.delete(id);
  }
  if (protectedRows.size) throw new Error('Missing locally approved records');
}
