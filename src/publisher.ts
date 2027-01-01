import fs from 'node:fs/promises';
import path from 'node:path';
import { ethers } from 'ethers';
import { resolveDescriptorIncludes } from './descriptorIncludes.ts';
import { isPositionPolicyScope, positionPolicyScope, validatePositionPolicyDescriptor } from './positionPolicyDescriptors.ts';
import { readCuratedTokenCatalog, readClassificationRemovals } from './configuration.ts';
import { recordExpiry } from './publicationValidity.ts';
import { assertFlatArtifact, MAX_PUBLICATION_RECORDS } from './publicationArtifacts.ts';
import {
  canonicalMetadata, metadataDigest, signatureDigest, tokenIdentity, tokenScope, descriptorScope,
  SOLANA_DEVNET, SOLANA_DEVNET_SCOPE, SOLANA_DEVNET_ASSETS, SOLANA_DEVNET_ASSETS_SCOPE,
  SOLANA_MAINNET_SCOPE, SOLANA_MAINNET_ASSETS_SCOPE, object,
  ARTWORK_POLICY_SCOPE, assertArtworkSection, assertSolanaMainnetSection, isSolanaMainnetConfig,
  isSolanaScope, solanaTokenScope, validateMetadataPayload, type SolanaTokenPublication, type Evidence,
  validateConfigurationPublication, MetadataVerifier, encodeMetadataHeader, MAX_HEADER_BYTES, type MetadataKind, type SignedRecord, type SignedTrust, type RootKey, type TokenPublication,
} from './protocol.ts';

export type Candidate = { kind: MetadataKind; scope: string; payload: unknown };
export type PreparedPublication = {
  // expiresAt is the approved upper bound; each signed record also applies its kind and authority caps.
  schema: 1; sequence: number; issuedAt: number; expiresAt: number;
  sources: { name: string; revision: string }[]; records: Candidate[];
  baseDigest?: string | null;
};
export type ImportOptions = {
  curatedDirectory: string; trustWalletDirectory?: string; registryDirectory?: string;
  chains: Record<string, { twChainId?: string | null }>;
  networks?: unknown; domains?: unknown;
  revisions: { curated: string; trustWallet?: string; registry?: string };
};

function safeText(value: unknown, limit: number): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= limit && !/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(value);
}
async function readJson(filename: string): Promise<unknown> {
  const stat = await fs.lstat(filename);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 512 * 1024) throw new Error(`Unsupported source file: ${path.basename(filename)}`);
  return JSON.parse(await fs.readFile(filename, 'utf8'));
}

function validatedLogoUrl(value: unknown): string | undefined {
  if (value == null) return undefined;
  if (!safeText(value, 2048)) throw new Error('Invalid token logo URL');
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Invalid token logo URL');
  return value;
}
async function logo(directory: string, relative: string, baseUrl: string, checkDimensions = false): Promise<{ logoUrl?: string }> {
  try {
    const filename = path.join(directory, relative);
    const stat = await fs.lstat(filename);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 256 * 1024) return {};
    const bytes = await fs.readFile(filename);
    if (bytes.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a') return {};
    if (checkDimensions && (bytes.length < 24 || bytes.subarray(12, 16).toString() !== 'IHDR'
      || bytes.readUInt32BE(16) < 1 || bytes.readUInt32BE(16) > 1024 || bytes.readUInt32BE(20) < 1 || bytes.readUInt32BE(20) > 1024)) return {};
    return { logoUrl: `${baseUrl}/${relative.split(path.sep).map(encodeURIComponent).join('/')}` };
  } catch { return {}; }
}

export async function importSolanaSources(
  options: Pick<ImportOptions, 'trustWalletDirectory' | 'revisions'> & { curatedDirectory?: string },
  includeMainnet = false,
): Promise<Candidate[]> {
  const root = options.trustWalletDirectory;
  const revision = options.revisions.trustWallet;
  if (!root || typeof revision !== 'string' || !/^[0-9a-f]{40}$/.test(revision)) throw new Error('Solana requires a pinned Trust Wallet source');
  let directory = root;
  for (const segment of ['blockchains', 'solana', 'assets']) {
    directory = path.join(directory, segment);
    if (!(await fs.lstat(directory)).isDirectory()) throw new Error('Invalid Solana asset directory');
  }
  const records: Candidate[] = [
    { kind: 'networks', scope: SOLANA_DEVNET_SCOPE, payload: SOLANA_DEVNET },
    { kind: 'networks', scope: SOLANA_DEVNET_ASSETS_SCOPE, payload: SOLANA_DEVNET_ASSETS },
  ];
  if (includeMainnet) {
    if (!options.curatedDirectory || typeof options.revisions.curated !== 'string' || !/^[0-9a-f]{40}$/.test(options.revisions.curated)) {
      throw new Error('Solana mainnet requires a pinned curated source');
    }
    const source = object(await readJson(path.join(options.curatedDirectory, 'solana.mainnet.json')));
    if (Object.keys(source).length !== 2 || !Object.hasOwn(source, 'network') || !Object.hasOwn(source, 'assets')) {
      throw new Error('Expected Solana mainnet network and assets');
    }
    validateMetadataPayload('networks', SOLANA_MAINNET_SCOPE, source.network);
    validateMetadataPayload('networks', SOLANA_MAINNET_ASSETS_SCOPE, source.assets);
    records.push(
      { kind: 'networks', scope: SOLANA_MAINNET_SCOPE, payload: source.network },
      { kind: 'networks', scope: SOLANA_MAINNET_ASSETS_SCOPE, payload: source.assets },
    );
  }
  const assets = await fs.readdir(directory, { withFileTypes: true });
  if (assets.length > MAX_PUBLICATION_RECORDS) throw new Error('Solana asset discovery limit exceeded');
  for (const asset of assets) {
    if (!asset.isDirectory() || asset.isSymbolicLink()) continue;
    const mint = asset.name;
    try {
      const scope = solanaTokenScope(mint);
      const info = await readJson(path.join(directory, mint, 'info.json')) as Record<string, unknown>;
      if (info.type !== 'SPL' || info.id !== mint || typeof info.status !== 'string' || !['active', 'spam', 'abandoned'].includes(info.status)) continue;
      if (typeof info.symbol !== 'string' || typeof info.decimals !== 'number' || (info.name !== undefined && typeof info.name !== 'string')) continue;
      const image = await logo(root, path.join('blockchains', 'solana', 'assets', mint, 'logo.png'),
        `https://raw.githubusercontent.com/trustwallet/assets/${revision}`, true);
      const payload: SolanaTokenPublication = {
        network: 'mainnet', mint, symbol: info.symbol, decimals: info.decimals,
        ...(typeof info.name === 'string' ? { name: info.name } : {}), ...image,
        spam: info.status === 'spam', source: 'trustwallet', revision,
      };
      validateMetadataPayload('token', scope, payload);
      records.push({ kind: 'token', scope, payload });
    } catch (error) {
      // Skip malformed or absent external metadata, but never hide a failed checkout read.
      if (error instanceof Error && 'syscall' in error && (error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
  }
  return records;
}

export async function importTokenSources(options: ImportOptions): Promise<Candidate[]> {
  const tokens = new Map<string, TokenPublication>();
  const assetsOnly = new Map<string, Candidate>();
  // Discover all assets for supported chains, not just our curated defaults.
  if (options.trustWalletDirectory && options.revisions.trustWallet) {
    if (!/^[0-9a-f]{40}$/.test(options.revisions.trustWallet)) throw new Error('Trust Wallet source must be an exact revision');
    for (const [id, chain] of Object.entries(options.chains)) {
      if (!chain.twChainId || !/^[a-z0-9_-]+$/.test(chain.twChainId)) continue;
      const directory = path.join(options.trustWalletDirectory, 'blockchains', chain.twChainId, 'assets');
      try {
        const native = await readJson(path.join(options.trustWalletDirectory, 'blockchains', chain.twChainId, 'info/info.json')) as Record<string, unknown>;
        const identity = tokenIdentity({ chainId: Number(id), address: '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', symbol: native.symbol, decimals: native.decimals });
        tokens.set(tokenScope(identity.chainId, identity.address), { ...identity,
          ...(safeText(native.name, 128) ? { name: native.name } : {}),
          ...await logo(options.trustWalletDirectory, path.join('blockchains', chain.twChainId, 'info/logo.png'), `https://raw.githubusercontent.com/trustwallet/assets/${options.revisions.trustWallet}`),
          source: 'trustwallet', revision: options.revisions.trustWallet,
        });
      } catch { /* A missing chain icon does not prevent individual token coverage. */ }
      const assets = await fs.readdir(directory, { withFileTypes: true }).catch(() => []);
      for (const asset of assets) {
        if (!asset.isDirectory() || asset.isSymbolicLink() || !ethers.isAddress(asset.name)) continue;
        const scope = tokenScope(Number(id), asset.name);
        const relative = path.join('blockchains', chain.twChainId, 'assets', asset.name, 'logo.png');
        const image = await logo(options.trustWalletDirectory, relative, `https://raw.githubusercontent.com/trustwallet/assets/${options.revisions.trustWallet}`);
        if (image.logoUrl) assetsOnly.set(scope, { kind: 'asset', scope, payload: {
          chainId: Number(id), address: asset.name.toLowerCase(), ...image, source: 'trustwallet', revision: options.revisions.trustWallet,
        } });
        try {
          const info = await readJson(path.join(directory, asset.name, 'info.json')) as Record<string, unknown>;
          if (typeof info.id !== 'string' || info.id.toLowerCase() !== asset.name.toLowerCase()
            || typeof info.status !== 'string' || !['active', 'spam', 'abandoned'].includes(info.status)) {
            assetsOnly.delete(scope);
            continue;
          }
          if (!safeText(info.symbol, 64) || !Number.isInteger(info.decimals) || Number(info.decimals) < 0 || Number(info.decimals) > 255) continue;
          const identity = tokenIdentity({ chainId: Number(id), address: asset.name.toLowerCase(), symbol: info.symbol, decimals: info.decimals });
          tokens.set(tokenScope(identity.chainId, identity.address), {
            ...identity, ...(safeText(info.name, 128) ? { name: info.name } : {}),
            ...image,
            spam: info.status === 'spam',
            source: 'trustwallet', revision: options.revisions.trustWallet,
          });
          assetsOnly.delete(scope);
        } catch { /* Unsupported/malformed external rows are not promoted into signed identity. */ }
      }
    }
  }
  const classifications = new Map<string, Candidate>();
  for (const id of Object.keys(options.chains)) {
    const catalog = await readCuratedTokenCatalog(options.curatedDirectory, Number(id));
    for (const [prefix, rows] of [['tokens', catalog.tokens], ['verified_tokens', catalog.verified], ['default_tokens', catalog.defaults]] as const) {
      for (const row of rows) {
        const address = typeof row.tokenAddress === 'string' ? row.tokenAddress.toLowerCase() : '';
        const scope = tokenScope(Number(id), address);
        const external = tokens.get(scope);
        const symbol = row.tokenSymbol ?? external?.symbol;
        const decimals = row.decimals;
        const selectedLogoUrl = validatedLogoUrl(row.logoUrl) ?? external?.logoUrl;
        // Unknown curated decimals are preserved in configuration, not inferred into identity.
        if (symbol != null && decimals != null) {
          const identity = tokenIdentity({ chainId: Number(id), address, symbol, decimals });
          tokens.set(scope, {
            ...identity,
            ...(safeText(row.name ?? row.tokenName, 128) ? { name: String(row.name ?? row.tokenName) } : external?.name ? { name: external.name } : {}),
            ...(selectedLogoUrl ? { logoUrl: selectedLogoUrl } : {}),
            ...(external?.spam !== undefined ? { spam: external.spam } : {}),
            source: 'ciphertrade', revision: options.revisions.curated,
          });
          assetsOnly.delete(scope);
        } else if (selectedLogoUrl) {
          assetsOnly.set(scope, { kind: 'asset', scope, payload: { chainId: Number(id), address,
            logoUrl: selectedLogoUrl, source: 'ciphertrade', revision: options.revisions.curated } });
        }
        if (prefix !== 'tokens') {
          const verification = row.verification ?? (prefix === 'default_tokens' ? 'official' : 'community');
          if (!['official', 'community', 'verified'].includes(String(verification))) throw new Error('Invalid curated classification');
          classifications.set(scope, { kind: 'classification', scope, payload: {
            chainId: Number(id), address, default: prefix === 'default_tokens', verified: true, verification,
          } });
        }
      }
    }
  }
  const overrides = await readClassificationRemovals(options.curatedDirectory, Object.keys(options.chains).map(Number));
  for (const row of overrides) {
    const scope = tokenScope(row.chainId, row.address);
    classifications.set(scope, { kind: 'classification', scope, payload: { chainId: row.chainId, address: row.address.toLowerCase(), default: false, verified: false, verification: 'unverified' } });
  }
  return [...tokens].map(([scope, payload]): Candidate => ({ kind: 'token', scope, payload })).concat([...assetsOnly.values()], [...classifications.values()]);
}

export async function importPositionPolicyDescriptors(directory: string, chains: Record<string, unknown>): Promise<Candidate[]> {
  const records: Candidate[] = [];
  for (const file of await fs.readdir(directory, { withFileTypes: true })) {
    if (!file.name.startsWith('position-actions.')) continue;
    const chainId = Number(file.name.split('.')[1]);
    const scope = positionPolicyScope(chainId);
    if (file.name !== `position-actions.${chainId}.json` || !Object.hasOwn(chains, String(chainId))) {
      throw new Error(`Unknown position policy chain or noncanonical filename: ${file.name}`);
    }
    const row: Candidate = { kind: 'descriptor', scope, payload: await readJson(path.join(directory, file.name)) };
    validatePositionPolicyDescriptor(row);
    records.push(row);
  }
  return records;
}

export async function importDescriptors(directory: string): Promise<Candidate[]> {
  const records: Candidate[] = [];
  const scopes = new Map<string, string>();
  for (const owner of await fs.readdir(path.join(directory, 'registry'), { withFileTypes: true })) {
    if (!owner.isDirectory() || owner.isSymbolicLink()) continue;
    for (const file of await fs.readdir(path.join(directory, 'registry', owner.name), { withFileTypes: true })) {
      if (!file.isFile() || file.isSymbolicLink() || !/^calldata-.*\.json$/.test(file.name)) continue;
      const payload = await resolveDescriptorIncludes(directory, path.join(directory, 'registry', owner.name, file.name)) as {
        context?: { contract?: { deployments?: { chainId: number; address: string }[] } };
        display?: { formats?: Record<string, unknown> };
      };
      const deployments = payload.context?.contract?.deployments;
      const formats = payload.display?.formats;
      // Shared definitions are already resolved from this exact source snapshot.
      if (!Array.isArray(deployments) || !formats) continue;
      const digest = metadataDigest(payload);
      for (const deployment of deployments) {
        for (const signature of Object.keys(formats)) {
          let selector: string;
          try { selector = ethers.FunctionFragment.from(signature).selector; } catch { continue; }
          const scope = descriptorScope(deployment.chainId, deployment.address, selector);
          if (isPositionPolicyScope(scope)) throw new Error('Display registry cannot supply position policies');
          const prior = scopes.get(scope);
          if (prior && prior !== digest) throw new Error(`Conflicting descriptor coverage: ${scope}`);
          if (!prior) records.push({ kind: 'descriptor', scope, payload });
          scopes.set(scope, digest);
        }
      }
    }
  }
  return records;
}

export function preparedDigest(prepared: PreparedPublication): string {
  assertFlatArtifact(prepared);
  // Catalogs can be large; bind a deterministic list of individually bounded records.
  const cache = new WeakMap<object, string>();
  const digest = (payload: unknown) => {
    if (!payload || typeof payload !== 'object') return metadataDigest(payload);
    let value = cache.get(payload);
    if (!value) { value = metadataDigest(payload); cache.set(payload, value); }
    return value;
  };
  return ethers.sha256(ethers.toUtf8Bytes(JSON.stringify({
    schema: prepared.schema, sequence: prepared.sequence, issuedAt: prepared.issuedAt, expiresAt: prepared.expiresAt,
    sources: prepared.sources, records: prepared.records.map(row => ({ kind: row.kind, scope: row.scope, digest: digest(row.payload) })),
    ...(prepared.baseDigest !== undefined ? { baseDigest: prepared.baseDigest } : {}),
  })));
}

export function validatePublicationCandidates(records: readonly Candidate[]): void {
  validateConfigurationPublication(records);
  for (const row of records) {
    validatePositionPolicyDescriptor(row);
    if (isSolanaScope(row.scope)) validateMetadataPayload(row.kind, row.scope, row.payload);
  }
}

export function signPublication(prepared: PreparedPublication, approvedDigest: string, trust: SignedTrust, roots: RootKey[], signingKeys: Record<string, string>, kinds?: readonly MetadataKind[]): { schema: 1; trust: SignedTrust; records: SignedRecord[] } {
  if (prepared.schema !== 1 || preparedDigest(prepared) !== approvedDigest) throw new Error('Prepared snapshot differs from approved digest');
  validatePublicationCandidates(prepared.records);
  const verifier = new MetadataVerifier(roots);
  verifier.acceptTrust(trust);
  const trustHeaderBytes = encodeMetadataHeader(trust).length;
  if (trustHeaderBytes > MAX_HEADER_BYTES - 1024) throw new Error('Trust policy exceeds response-header budget; rotate keys or compact obsolete revocations');
  const seen = new Set<string>();
  const records = prepared.records.filter(row => !kinds || kinds.includes(row.kind)).map(row => {
    const id = `${row.kind}:${row.scope}`;
    if (seen.has(id)) throw new Error('Duplicate prepared scope');
    seen.add(id);
    const key = trust.payload.keys.find(candidate => candidate.kinds.includes(row.kind) && signingKeys[candidate.id]
      && candidate.notBefore <= prepared.issuedAt && (candidate.expiresAt === null || candidate.expiresAt > Math.max(prepared.issuedAt, Date.now())));
    if (!key) throw new Error(`Missing scoped publication key for ${row.kind}`);
    let signer: ethers.SigningKey;
    try { signer = new ethers.SigningKey(signingKeys[key.id]!); }
    catch { throw new Error('Invalid configured publication key'); }
    if (signer.compressedPublicKey !== ethers.SigningKey.computePublicKey(key.publicKey, true)) throw new Error('Wrong publication key');
    const statement = { schema: 1 as const, kind: row.kind, scope: row.scope, keyId: key.id,
      sequence: prepared.sequence, issuedAt: prepared.issuedAt,
      expiresAt: recordExpiry(prepared, row.kind, key.id, trust.payload), digest: metadataDigest(row.payload) };
    const signature = signer.sign(signatureDigest('record', statement)).compactSerialized;
    if (trustHeaderBytes + encodeMetadataHeader([{ statement, signature }]).length > MAX_HEADER_BYTES) throw new Error('Metadata evidence exceeds response-header budget');
    return verifier.verify(row.payload, { statement, signature }, row.kind, row.scope);
  });
  assertConfigurationHeaderBudget(records, trust);
  return { schema: 1, trust, records };
}

export function assertConfigurationHeaderBudget(records: readonly SignedRecord[], trust: SignedTrust): void {
  const networks = new Map(records.filter(row => row.statement.kind === 'networks').map(row => [row.statement.scope, row]));
  const trustBytes = encodeMetadataHeader(trust).length;
  for (const [scope, row] of networks) {
    if (!scope.startsWith('token-families:')) continue;
    const catalog = networks.get(`tokens:${scope.split(':')[1]}`);
    const evidence = [row, catalog].map(record => {
      if (!record) throw new Error('Missing matching token catalog');
      return { statement: record.statement, signature: record.signature };
    });
    if (trustBytes + encodeMetadataHeader(evidence).length > MAX_HEADER_BYTES) throw new Error('Token catalogs exceed response-header budget');
    if (scope.endsWith(':v2')) {
      const legacy = networks.get(scope.slice(0, -3))?.statement;
      if (!legacy || legacy.keyId !== row.statement.keyId || legacy.sequence !== row.statement.sequence ||
        legacy.issuedAt !== row.statement.issuedAt || legacy.expiresAt !== row.statement.expiresAt) throw new Error('Mismatched token family publication');
    }
  }
  const chains = networks.get('chains');
  const domains = records.find(row => row.statement.kind === 'domains' && row.statement.scope === 'domains');
  const artwork = networks.get(ARTWORK_POLICY_SCOPE);
  if (artwork) assertArtworkSection(records, [artwork]);
  if (chains && domains && trustBytes + encodeMetadataHeader([
    { statement: chains.statement, signature: chains.signature }, domains, ...(artwork ? [artwork] : []),
  ]).length > MAX_HEADER_BYTES) throw new Error('Chains and attached configuration exceed response-header budget');
}

export function signTrust(payload: SignedTrust['payload'], rootId: string, privateKey: string): SignedTrust {
  canonicalMetadata(payload);
  return { rootId, payload, signature: new ethers.SigningKey(privateKey).sign(signatureDigest('trust', payload)).compactSerialized };
}

export function assertSolanaPublication(records: readonly Evidence[], solanaV1: readonly SignedRecord[]): void {
  if (!solanaV1.length) return;
  const scopes = new Set<string>();
  const signer = ({ kind, keyId, sequence }: Evidence['statement']) => `${kind}:${sequence}:${keyId}`;
  const anchors = new Set<string>();
  for (const { statement } of records) {
    if ((statement.kind === 'networks' && statement.scope === 'chains') || statement.kind === 'token') anchors.add(signer(statement));
  }
  for (const row of solanaV1) {
    const { kind, scope } = row.statement;
    if (!isSolanaScope(scope) || isSolanaMainnetConfig(scope) || !Object.hasOwn(row, 'signature') || !Object.hasOwn(row, 'payload') || Object.keys(row).length !== 3) {
      throw new Error('Expected inline Solana record');
    }
    if (scopes.has(scope)) throw new Error('Duplicate Solana scope');
    scopes.add(scope);
    if (!anchors.has(signer(row.statement))) throw new Error('Unmatched Solana signer or sequence');
    validateMetadataPayload(kind, scope, row.payload);
  }
  // Historical verification checks individual proofs without requiring a complete modern configuration.
  if (scopes.has(SOLANA_DEVNET_ASSETS_SCOPE) && !scopes.has(SOLANA_DEVNET_SCOPE)) throw new Error('Missing Solana Devnet network');
}

export function compactPublication(publication: { schema: 1; trust: SignedTrust; records: SignedRecord[] }) {
  assertFlatArtifact(publication);
  publication.records.forEach(({ statement, payload }) => validatePositionPolicyDescriptor({ ...statement, payload }));
  validateConfigurationPublication(publication.records.map(row => ({ kind: row.statement.kind, scope: row.statement.scope, payload: row.payload })));
  assertConfigurationHeaderBudget(publication.records, publication.trust);
  const documents: Record<string, unknown> = Object.create(null);
  const solanaV1 = publication.records.filter(record => isSolanaScope(record.statement.scope) && !isSolanaMainnetConfig(record.statement.scope));
  const solanaMainnetV1 = publication.records.filter(record => isSolanaMainnetConfig(record.statement.scope));
  // Deployed readers reject unfamiliar network scopes in the base records.
  const artworkV1 = publication.records.filter(record => record.statement.scope === ARTWORK_POLICY_SCOPE);
  const records = publication.records.filter(record => !isSolanaScope(record.statement.scope)
    && record.statement.scope !== ARTWORK_POLICY_SCOPE).map(record => {
    if (record.statement.kind !== 'descriptor') return record;
    documents[record.statement.digest] = record.payload;
    return { statement: record.statement, signature: record.signature, payloadRef: record.statement.digest };
  });
  assertSolanaPublication(records, solanaV1);
  if (solanaMainnetV1.length) assertSolanaMainnetSection(records, solanaMainnetV1);
  return { schema: 1 as const, trust: publication.trust, documents, records, ...(solanaV1.length ? { solanaV1 } : {}),
    ...(solanaMainnetV1.length ? { solanaMainnetV1 } : {}), ...(artworkV1.length ? { artworkV1 } : {}) };
}
