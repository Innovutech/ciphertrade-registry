import { ethers } from 'ethers';
import { MetadataVerifier, metadataDigest, isSolanaScope, SOLANA_MAINNET_SCOPE, assertSolanaMainnetSection,
  ARTWORK_POLICY_SCOPE, assertArtworkSection, type RootKey, type SignedTrust, type SignedRecord, type Evidence } from './protocol.ts';
import { assertSolanaPublication, importSolanaSources, preparedDigest, validatePublicationCandidates, type Candidate, type ImportOptions, type PreparedPublication } from './publisher.ts';
import { assertFlatArtifact, MAX_PUBLICATION_RECORDS } from './publicationArtifacts.ts';
import { isConfigurationHistory, verifyConfigurationHistory } from './configurationHistory.ts';
import { positionPolicyWithdrawals, validatePositionPolicyDescriptor } from './positionPolicyDescriptors.ts';
import { PUBLICATION_LIFETIME } from './publicationValidity.ts';
import { checkJupiterCoverage, importJupiter, isJupiter } from './jupiter.ts';

export type Publication = {
  schema: 1; trust: SignedTrust; documents?: Record<string, unknown>;
  records: (Evidence & { payload?: unknown; payloadRef?: string })[];
  solanaV1?: SignedRecord[];
  solanaMainnetV1?: SignedRecord[];
  artworkV1?: SignedRecord[];
};
export type VerifiedPublication = { trust: SignedTrust; records: SignedRecord[]; sequence: number; contentDigest: string };

export function catalogDigest(records: Candidate[]): string {
  const rows = records.map(row => [row.kind, row.scope, metadataDigest(row.payload)]).sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b), 'en'));
  return ethers.sha256(ethers.toUtf8Bytes(JSON.stringify(rows)));
}

export function verifyPrevious(input: Publication, roots: RootKey[], now = Date.now()): VerifiedPublication {
  if (input?.schema !== 1 || !Array.isArray(input.records) || !input.records.length
    || (Object.hasOwn(input, 'solanaV1') && !Array.isArray(input.solanaV1))
    || (Object.hasOwn(input, 'solanaMainnetV1') && !Array.isArray(input.solanaMainnetV1))
    || (Object.hasOwn(input, 'artworkV1') && !Array.isArray(input.artworkV1))
    || input.records.length + (input.solanaV1?.length ?? 0) + (input.solanaMainnetV1?.length ?? 0)
      + (input.artworkV1?.length ?? 0) > MAX_PUBLICATION_RECORDS) throw new Error('Invalid previous publication');
  if (input.records.some(row => isSolanaScope(row.statement.scope))) throw new Error('Misplaced Solana record');
  if (input.records.some(row => row.statement.scope === ARTWORK_POLICY_SCOPE)) throw new Error('Misplaced artwork policy');
  if (input.artworkV1) assertArtworkSection(input.records, input.artworkV1);
  assertSolanaPublication(input.records, input.solanaV1 ?? []);
  if (input.solanaMainnetV1) assertSolanaMainnetSection(input.records, input.solanaMainnetV1);
  const verifier = new MetadataVerifier(roots);
  verifier.acceptTrust(input.trust, Math.min(now, input.trust.payload.issuedAt));
  const scopes = new Set<string>();
  const sequences = new Set<number>();
  const records = input.records.concat(input.solanaV1 ?? [], input.solanaMainnetV1 ?? [], input.artworkV1 ?? []).map(row => {
    if (row.statement.issuedAt > now + 60000) throw new Error('Future publication');
    if (row.payloadRef && (row.payloadRef !== row.statement.digest || !input.documents || !Object.hasOwn(input.documents, row.payloadRef))) throw new Error('Invalid previous document reference');
    const payload = row.payloadRef ? input.documents![row.payloadRef] : row.payload;
    validatePositionPolicyDescriptor({ ...row.statement, payload });
    const id = `${row.statement.kind}:${row.statement.scope}`;
    if (scopes.has(id)) throw new Error('Duplicate previous scope');
    scopes.add(id);
    sequences.add(row.statement.sequence);
    const evidence = { statement: row.statement, signature: row.signature };
    return isConfigurationHistory(row.statement.kind, row.statement.scope, payload)
      ? verifyConfigurationHistory(payload, evidence, verifier)
      : verifier.verify(payload, evidence, row.statement.kind, row.statement.scope, row.statement.issuedAt);
  });
  if (sequences.size !== 1) throw new Error('Mixed previous publication versions');
  return { trust: input.trust, records, sequence: [...sequences][0]!, contentDigest: catalogDigest(records.map(row => ({ ...row.statement, payload: row.payload }))) };
}

// Mints may come and go individually. Each network scope is a separate feed.
function solanaFeed({ kind, scope }: Pick<Candidate, 'kind' | 'scope'>) {
  return kind === 'networks' ? scope : kind;
}

export async function prepareSolanaChanges(
  prepared: PreparedPublication, previous: VerifiedPublication | null,
  config: Pick<ImportOptions, 'curatedDirectory' | 'trustWalletDirectory' | 'revisions'>,
  includeV1: boolean, includeJupiter = false, request: typeof fetch = fetch,
) {
  const active = new Set(previous?.records.filter(row => isSolanaScope(row.statement.scope))
    .map(row => solanaFeed(row.statement)));
  const jupiter = includeJupiter || previous?.records.some(row => isJupiter(row.statement, row.payload));
  if (jupiter && !includeV1 && (!active.has(SOLANA_MAINNET_SCOPE) || !active.has('token'))) {
    throw new Error('Jupiter requires existing Solana mainnet and SPL feeds or explicit include_solana_v1');
  }
  if (!includeV1 && !active.size) return;

  for (const name of ['curated', 'trustWallet'] as const) {
    if (prepared.sources.find(source => source.name === name)?.revision !== config.revisions[name]) {
      throw new Error('Solana source revision differs from the prepared catalog');
    }
  }
  let rows = await importSolanaSources(config, includeV1 || active.has(SOLANA_MAINNET_SCOPE));
  if ((includeV1 || active.has('token')) && !rows.some(row => row.kind === 'token')) {
    throw new Error('Missing Solana token feed in the pinned Trust Wallet source');
  }
  const sources = prepared.sources.filter(source => source.name !== 'jupiter');
  if (jupiter) {
    const imported = await importJupiter(rows, previous?.records ?? [], request);
    rows = imported.records;
    sources.push(imported.source);
  }
  // Replace only after a successful import. A routine refresh must not opt
  // an older partial publication into new feeds.
  const records = prepared.records.filter(row => !isSolanaScope(row.scope));
  for (const row of rows) {
    if (includeV1 || active.has(solanaFeed(row))) records.push(row);
  }
  prepared.records = records.sort((a, b) => `${a.kind}:${a.scope}`.localeCompare(`${b.kind}:${b.scope}`, 'en'));
  prepared.sources = sources;
}

export function finalizePublication(options: {
  mode: 'changes' | 'renewal'; previous: VerifiedPublication | null;
  reviewed?: PreparedPublication; approvedDigest?: string;
  trust: SignedTrust; roots: RootKey[]; now?: number;
}): PreparedPublication {
  const { mode, previous, trust, roots } = options;
  const now = options.now ?? Date.now();
  const verifier = new MetadataVerifier(roots);
  if (previous) {
    assertFlatArtifact(previous);
    verifier.acceptTrust(previous.trust, previous.trust.payload.issuedAt);
  }
  verifier.acceptTrust(trust, now);
  let records: Candidate[];
  let sources: PreparedPublication['sources'];
  if (mode === 'renewal') {
    if (!previous || options.reviewed || options.approvedDigest) throw new Error('Renewal requires only an authenticated previous publication');
    for (const row of previous.records) {
      const key = trust.payload.keys.find(key => key.id === row.statement.keyId && key.kinds.includes(row.statement.kind));
      const oldKey = previous.trust.payload.keys.find(key => key.id === row.statement.keyId);
      if (!key || !oldKey || ethers.SigningKey.computePublicKey(key.publicKey, true) !== ethers.SigningKey.computePublicKey(oldKey.publicKey, true)
        || key.notBefore > row.statement.issuedAt || (key.expiresAt !== null && key.expiresAt <= now)
        || trust.payload.revokedDigests.includes(row.statement.digest)
        || row.statement.sequence < trust.payload.minimumSequences[row.statement.kind]) throw new Error('Previously approved data is no longer authorized for renewal');
    }
    records = previous.records.map(row => ({ kind: row.statement.kind, scope: row.statement.scope, payload: row.payload }));
    sources = [{ name: 'approved-catalog', revision: previous.contentDigest }];
  } else if (mode === 'changes') {
    const reviewed = options.reviewed;
    if (!reviewed || !options.approvedDigest || preparedDigest(reviewed) !== options.approvedDigest) throw new Error('Reviewed snapshot changed');
    if (reviewed.baseDigest === undefined || reviewed.baseDigest !== (previous?.contentDigest ?? null)) throw new Error('Reviewed catalog base was superseded; review again');
    records = reviewed.records;
    // Historical renewals preserve the exact approved catalog. Every new
    // review, including the first one, must make the artwork decision explicit.
    if (!records.some(row => row.kind === 'networks' && row.scope === ARTWORK_POLICY_SCOPE)) {
      throw new Error('Missing artwork policy; publish empty rules to disable');
    }
    const feeds = new Set(records.filter(row => isSolanaScope(row.scope)).map(solanaFeed));
    if (previous?.records.some(({ statement }) => isSolanaScope(statement.scope) && !feeds.has(solanaFeed(statement)))) {
      throw new Error('Missing previously published Solana coverage; preserve all previously prepared Solana sections');
    }
    if (positionPolicyWithdrawals(records, previous).length) throw new Error('Missing reviewed empty position policy descriptor');
    sources = reviewed.sources;
    const revision = checkJupiterCoverage(records, previous?.records ?? []);
    const jupiter = sources.filter(source => source.name === 'jupiter');
    if (jupiter.length !== (revision ? 1 : 0) || (revision && jupiter[0]?.revision !== revision)) {
      throw new Error('Reviewed Jupiter source differs from the prepared catalog');
    }
  } else throw new Error('Unsupported publication mode');
  validatePublicationCandidates(records);
  const sequence = Math.max(now, (previous?.sequence ?? 0) + 1);
  if (!Number.isSafeInteger(sequence) || sequence <= 0) throw new Error('Invalid publication sequence');
  const expiresAt = Math.min(now + PUBLICATION_LIFETIME, trust.payload.expiresAt ?? Infinity);
  for (const kind of new Set(records.map(row => row.kind))) {
    const keys = trust.payload.keys.filter(key => key.kinds.includes(kind) && key.notBefore <= now && (key.expiresAt === null || key.expiresAt > now));
    if (!keys.length) throw new Error('No current publishing key for catalog');
  }
  if (expiresAt <= now) throw new Error('Publication authorization expired');
  return { schema: 1, sequence, issuedAt: now, expiresAt, sources, records, baseDigest: previous?.contentDigest ?? null };
}
