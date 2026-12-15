import { ethers } from 'ethers';
import { MetadataVerifier, metadataDigest, isSolanaScope, assertSolanaMainnetSection, type RootKey, type SignedTrust, type SignedRecord, type Evidence } from './protocol.ts';
import { assertSolanaPublication, preparedDigest, validatePublicationCandidates, type Candidate, type PreparedPublication } from './publisher.ts';
import { assertFlatArtifact, MAX_PUBLICATION_RECORDS } from './publicationArtifacts.ts';
import { isConfigurationHistory, verifyConfigurationHistory } from './configurationHistory.ts';
import { positionPolicyWithdrawals, validatePositionPolicyDescriptor } from './positionPolicyDescriptors.ts';
import { PUBLICATION_LIFETIME } from './publicationValidity.ts';

export type Publication = {
  schema: 1; trust: SignedTrust; documents?: Record<string, unknown>;
  records: (Evidence & { payload?: unknown; payloadRef?: string })[];
  solanaV1?: SignedRecord[];
  solanaMainnetV1?: SignedRecord[];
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
    || input.records.length + (input.solanaV1?.length ?? 0) + (input.solanaMainnetV1?.length ?? 0) > MAX_PUBLICATION_RECORDS) throw new Error('Invalid previous publication');
  if (input.records.some(row => isSolanaScope(row.statement.scope))) throw new Error('Misplaced Solana record');
  assertSolanaPublication(input.records, input.solanaV1 ?? []);
  if (input.solanaMainnetV1) assertSolanaMainnetSection(input.records, input.solanaMainnetV1);
  const verifier = new MetadataVerifier(roots);
  verifier.acceptTrust(input.trust, Math.min(now, input.trust.payload.issuedAt));
  const scopes = new Set<string>();
  const sequences = new Set<number>();
  const records = input.records.concat(input.solanaV1 ?? [], input.solanaMainnetV1 ?? []).map(row => {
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
    // Mainnet mints can change individually; each network scope is a separate feed.
    const feed = ({ kind, scope }: Pick<Candidate, 'kind' | 'scope'>) => kind === 'networks' ? scope : kind;
    const feeds = new Set(records.filter(row => isSolanaScope(row.scope)).map(feed));
    if (previous?.records.some(({ statement }) => isSolanaScope(statement.scope) && !feeds.has(feed(statement)))) {
      throw new Error('Missing previously published Solana coverage; preserve all previously prepared Solana sections');
    }
    if (positionPolicyWithdrawals(records, previous).length) throw new Error('Missing reviewed empty position policy descriptor');
    sources = reviewed.sources;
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
