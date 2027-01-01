// Shared protocol source. scripts/sync-metadata-protocol.mjs checks the app copy.
import { ethers } from 'ethers';

export const METADATA_HEADER = 'Cipher-Metadata';
export const TRUST_HEADER = 'Cipher-Metadata-Trust';
export const MAX_HEADER_BYTES = 6144;
export const MAX_RECORD_BYTES = 192 * 1024;
export const KINDS = ['token', 'asset', 'descriptor', 'networks', 'domains', 'classification'] as const;
export type MetadataKind = typeof KINDS[number];
export type RootKey = { id: string; publicKey: string };
export type DelegatedKey = RootKey & { kinds: MetadataKind[]; notBefore: number; expiresAt: number | null };
export type TrustPayload = {
  schema: 1 | 2; sequence: number; issuedAt: number; expiresAt: number | null;
  keys: DelegatedKey[]; revokedDigests: string[];
  minimumSequences: Record<MetadataKind, number>;
};
export type SignedTrust = { rootId: string; payload: TrustPayload; signature: string };
export type Statement = {
  schema: 1; kind: MetadataKind; scope: string; keyId: string;
  sequence: number; issuedAt: number; expiresAt: number; digest: string;
};
export type Evidence = { statement: Statement; signature: string };
export type SignedRecord<T = unknown> = Evidence & { payload: T };
// Receipts for verifier-owned app-private storage, never for network/import input.
export type AcceptedTrust = { trust: SignedTrust; digest: string; envelopeDigest: string; rootPublicKey: string };
export type AcceptedRecord<T = unknown> = { record: SignedRecord<T>; statementDigest: string; publicKey: string };
export type Checkpoint = { sequence: number; digest: string };
export type TokenIdentity = { chainId: number; address: string; symbol: string; decimals: number };
export type TokenPublication = TokenIdentity & {
  name?: string; logoUrl?: string; spam?: boolean;
  source: string; revision: string;
};
export const NETWORK_CHAIN_SCOPES = ['tokens', 'privacy-bridges', 'token-families', 'trusted-nfts'] as const;
export type NetworkChainScope = typeof NETWORK_CHAIN_SCOPES[number];
export type AppContracts = { chatGCAddress: string | null; cipherDataGcAddress: string | null; memoGcAddress: string | null };
export type PublicNetwork = {
  name: string; nativeSymbol: string; rpcUrl: string; appContracts: AppContracts; isTestnet?: boolean;
  // Accepted for older signed publications only; routing is runtime API data.
  swapRoutes?: string[];
  rpcWsUrl?: string | null; explorerTxUrl?: string | null; blockscoutUrl?: string | null;
  chainLogoUrl?: string | null; logoUrl?: string | null; priceOracle?: string | null;
  cgCoinId?: string | null; cgChainId?: string | null; cgTerminalChainId?: string | null; twChainId?: string | null;
  feeModel?: 'eip1559' | 'op-stack' | 'coti'; supportsPrivacy?: boolean; supportsSwap?: boolean; displayOrder?: number;
  privacy?: { supportsPrivacy: boolean; privacyRealm?: 'coti-mainnet' | 'coti-testnet' | 'pod-mainnet' | 'pod-testnet' | null;
    podInboxAddress?: string | null; podMotherAddress?: string | null } | null;
};
export type PublicNetworkPayload = Record<string, PublicNetwork>;
export type CuratedToken = {
  tokenAddress: string; chainId?: number; private?: boolean | null; tokenSymbol?: string | null;
  name?: string | null; tokenName?: string | null; logoUrl?: string | null; priceOracle?: string | null;
  cgCoinId?: string | null; decimals?: number | null; verification?: 'official' | 'community' | 'verified' | 'unverified';
  marketDataReference?: { chainId?: number; tokenAddress: string | 'native'; priceMultiplier?: string } | null;
};
export type TokenCatalogPayload = { chainId: number; defaults: CuratedToken[]; verified: CuratedToken[]; tokens: CuratedToken[] };
export type PrivacyBridge = {
  bridgeAddress: string; bridgeType: 'native' | 'erc20' | 'pod-native' | 'pod-erc20';
  publicTokenAddress: string | null; privateTokenAddress: string; factoryAddress?: string;
  default: boolean; verified: boolean; sortOrder: number;
};
export type PrivacyBridgesPayload = { chainId: number; bridges: PrivacyBridge[] };
export type TokenFamilyAction = 'allowed' | 'blocked' | 'confirm';
export type TokenFamily = {
  familyId: string; protocol: 'cipherdex'; assetKind: 'liquidity-position'; privacyMode: 'public' | 'private';
  detector: 'cipherdex-lp-v1' | 'cipherdex-protocol-lp-v1'; parentFactoryAddress: string; issuedTokenFactoryAddress: string;
  issuerMode: 'parent' | 'factory'; protocolVersion: number; privacyModeCode: number;
  presentation: { groupLabel: string; badgeLabel: string };
  actions: { swap: TokenFamilyAction; crossChain: TokenFamilyAction; privacyPortal: TokenFamilyAction; chatTip: TokenFamilyAction; transfer: TokenFamilyAction };
};
export type TokenFamiliesPayload = { version: number; chainId: number; families: TokenFamily[] };
export type TrustedNft = { contractAddress: string; tokenId: string };
export type TrustedNftsPayload = { chainId: number; nfts: TrustedNft[] };
export type CotiBridgeRoute = {
  sourceChainId: number; destinationChainId: number; sourceTokenSymbol: string; destinationTokenSymbol: string;
  sourceTokenAddress: string; destinationTokenAddress: string; bridgeRecipientAddress: string; enabled?: boolean;
  requiresQuotaCheck: boolean; quotaTokenAddress: string | null; quotaApiBaseUrl: string | null; statusApiBaseUrl: string; decimals: number;
};
export type CotiBridgeRoutesPayload = { version: number; routes: CotiBridgeRoute[] };
export type DomainPayload = { patterns: string[] };
export type DappPublication = {
  host: string; name: string; description: string | null; canonicalUrl: string;
  domainAliases: string[]; searchAliases: string[]; logoUrl: string | null;
  enabled: boolean; verified: boolean; source: 'ciphertrade' | 'trustwallet'; revision: string;
};
export const ARTWORK_POLICY_SCOPE = 'artwork:v1';
// These are closed path identifiers, not publisher-supplied patterns or URL templates.
// The v1 identifier covers only the canonical Solana and EVM content-addressed PNG keys.
export const RESOLVER_ARTWORK_RULE = Object.freeze({ host: 'logos.ciphertrade.org', path: '/logos/v1/...' } as const);
const ARTWORK_RULES = [
  { host: 'assets.geckoterminal.com', path: '/{opaque}' },
  { host: 'coin-images.coingecko.com', path: '/coins/images/{id}/{size}/{file}' },
  { host: 'static.datapi.jup.ag', path: '/token-icons/{file}' },
  RESOLVER_ARTWORK_RULE,
] as const;
export type ArtworkPolicyPayload = { version: 1; rules: readonly (typeof ARTWORK_RULES)[number][] };
export type NetworkConfigurationPayload = PublicNetworkPayload | TokenCatalogPayload | PrivacyBridgesPayload | TokenFamiliesPayload | TrustedNftsPayload | CotiBridgeRoutesPayload | SolanaNetwork | SolanaAssetCatalog | ArtworkPolicyPayload;

const DOMAIN = 'CipherTrade public metadata v1\n';
const DAY = 86400000;
const MAX_LIFETIME: Record<MetadataKind, number> = {
  token: 90 * DAY, asset: 90 * DAY, descriptor: 30 * DAY, networks: 30 * DAY, domains: 7 * DAY, classification: 30 * DAY,
};
const HASH = /^0x[0-9a-f]{64}$/;
const TEXT = /^[^\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]+$/u;
const frozenValues = new WeakSet<object>();
const frozenDigests = new WeakMap<object, string>();
const addressValidity = new Map<string, boolean>();
export type MetadataCrypto = {
  keccak256(data: Uint8Array): Promise<string>;
  recoverPublicKey(digest: string, signature: string): Promise<string>;
};
type SignatureProof = { type: 'trust' | 'record'; signature: string; publicKey: string };

async function prepareDigest(value: object, crypto: MetadataCrypto): Promise<void> {
  if (frozenDigests.has(value)) return;
  const digest = await crypto.keccak256(ethers.toUtf8Bytes(canonicalMetadata(value)));
  if (!HASH.test(digest)) throw new Error('Invalid native metadata digest');
  frozenDigests.set(value, digest);
}

export function canonicalMetadata(value: unknown): string {
  let nodes = 0;
  const ancestors = new Set<object>();
  function visit(entry: unknown, depth: number): unknown {
    if (++nodes > 20000 || depth > 24) throw new Error('Metadata structure limit');
    if (entry === null || typeof entry === 'boolean') return entry;
    if (typeof entry === 'string') {
      if (entry.length > MAX_RECORD_BYTES) throw new Error('Metadata string limit');
      return entry;
    }
    if (typeof entry === 'number' && Number.isSafeInteger(entry)) return entry;
    if (!entry || typeof entry !== 'object' || ancestors.has(entry)) throw new Error('Invalid metadata JSON');
    if (!Array.isArray(entry) && ![Object.prototype, null].includes(Object.getPrototypeOf(entry))) throw new Error('Invalid metadata object');
    ancestors.add(entry);
    try {
      if (Array.isArray(entry)) return entry.map(child => visit(child, depth + 1));
      const result: Record<string, unknown> = Object.create(null);
      for (const key of Object.keys(entry).sort()) {
        if (['__proto__', 'prototype', 'constructor'].includes(key)) throw new Error('Unsafe metadata key');
        result[key] = visit((entry as Record<string, unknown>)[key], depth + 1);
      }
      return result;
    } finally { ancestors.delete(entry); }
  }
  const serialized = JSON.stringify(visit(value, 0));
  if (ethers.toUtf8Bytes(serialized).length > MAX_RECORD_BYTES) throw new Error('Metadata byte limit');
  return serialized;
}

export function metadataDigest(value: unknown): string {
  const frozen = value !== null && typeof value === 'object' && frozenValues.has(value);
  if (frozen) {
    const cached = frozenDigests.get(value as object);
    if (cached) return cached;
  }
  const digest = ethers.id(canonicalMetadata(value));
  if (frozen) frozenDigests.set(value as object, digest);
  return digest;
}
export function signatureDigest(type: 'trust' | 'record', value: unknown): string {
  return ethers.id(`${DOMAIN}${type}\n${canonicalMetadata(value)}`);
}
export function freezeMetadata<T>(value: T): T {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) freezeMetadata(child);
    Object.freeze(value);
    frozenValues.add(value);
  }
  return value;
}
export function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw new Error('Expected metadata object');
  return value as Record<string, unknown>;
}
function exact(value: Record<string, unknown>, names: string[]): void {
  if (Object.keys(value).length !== names.length || names.some(name => !Object.hasOwn(value, name))) throw new Error('Unsupported metadata format');
}
function fields(value: Record<string, unknown>, required: string[], optional: string[] = []): void {
  const allowed = new Set([...required, ...optional]);
  if (required.some(name => !Object.hasOwn(value, name)) || Object.keys(value).some(name => !allowed.has(name))) throw new Error('Unsupported metadata format');
}
function text(value: unknown, max: number): asserts value is string {
  if (typeof value !== 'string' || !value.length || value.length > max || !TEXT.test(value)) throw new Error('Invalid metadata text');
}
function positive(value: unknown): asserts value is number {
  if (!Number.isSafeInteger(value) || Number(value) <= 0) throw new Error('Invalid metadata integer');
}
function integer(value: unknown, maximum: number): asserts value is number {
  if (!Number.isSafeInteger(value) || Number(value) < 0 || Number(value) > maximum) throw new Error('Invalid metadata integer');
}
function address(value: unknown, allowZero = false): asserts value is string {
  if (typeof value !== 'string' || !ethers.isAddress(value) || (!allowZero && value.toLowerCase() === ethers.ZeroAddress)) throw new Error('Invalid configuration address');
}
function list(value: unknown, maximum: number): asserts value is unknown[] {
  if (!Array.isArray(value) || value.length > maximum) throw new Error('Configuration collection limit');
}
function unique(seen: Set<string>, key: string): void {
  if (seen.has(key)) throw new Error('Duplicate configuration identity');
  seen.add(key);
}
function oneOf<T extends string>(value: unknown, values: readonly T[]): value is T {
  return typeof value === 'string' && values.includes(value as T);
}
function chainIdentity(row: Record<string, unknown>, chainId?: number): asserts row is Record<string, unknown> & { chainId: number } {
  positive(row.chainId);
  if (chainId !== undefined && row.chainId !== chainId) throw new Error('Configuration chain identity mismatch');
}
function publicUrl(value: unknown, protocol = 'https:'): void {
  text(value, 2048);
  const url = new URL(value);
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  const parts = host.split('.').map(Number);
  const localV4 = /^\d+\.\d+\.\d+\.\d+$/.test(host) && (parts[0] === 0 || parts[0] === 10 || parts[0] === 127
    || (parts[0] === 100 && parts[1]! >= 64 && parts[1]! <= 127) || (parts[0] === 169 && parts[1] === 254)
    || (parts[0] === 172 && parts[1]! >= 16 && parts[1]! <= 31) || (parts[0] === 192 && (parts[1] === 168 || parts[1] === 0))
    || (parts[0] === 198 && (parts[1] === 18 || parts[1] === 19)) || parts[0]! >= 224);
  if (!value.startsWith(`${protocol}//`) || url.protocol !== protocol || url.username || url.password || url.hash || value.trim() !== value || /\s|\\/.test(value)
    || localV4 || !host.includes('.') && !host.includes(':') || /(^|\.)(localhost|local|internal|lan|home)$/.test(host)
    || !host.includes(':') && host.split('.').some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    || (host.includes(':') && (!/^[23][0-9a-f]{3}:/.test(host) || /^2001:db8:/.test(host)))
    || [...url.searchParams.keys()].some(key => /^(?:api[-_]?key|key|token|access[-_]?token|auth|secret|password|authorization|signature)$/i.test(key))) throw new Error('Private or invalid endpoint cannot be published');
}
function checkTime(issuedAt: unknown, expiresAt: unknown, maxLifetime: number, now: number): void {
  positive(issuedAt); positive(expiresAt);
  if (expiresAt <= issuedAt || expiresAt - issuedAt > maxLifetime || issuedAt > now + 60000 || expiresAt <= now) throw new Error('Metadata outside validity period');
}
function checkTrustTime(payload: { schema: unknown; issuedAt: unknown; expiresAt: unknown }, now: number): void {
  if (payload.schema !== 1 && payload.schema !== 2) throw new Error('Unsupported trust schema');
  if (payload.schema === 2 && payload.expiresAt === null) {
    positive(payload.issuedAt);
    if (payload.issuedAt > now + 60000) throw new Error('Metadata outside validity period');
  } else checkTime(payload.issuedAt, payload.expiresAt, 90 * DAY, now);
}
function verifySignature(type: 'trust' | 'record', payload: unknown, signature: string, publicKey: string, proofs?: WeakMap<object, SignatureProof>): void {
  if (!/^0x[0-9a-fA-F]{128}$/.test(signature)) throw new Error('Invalid metadata signature');
  const proof = payload && typeof payload === 'object' ? proofs?.get(payload) : null;
  if (proof?.type === type && proof.signature === signature && proof.publicKey === publicKey) return;
  const expected = ethers.SigningKey.computePublicKey(publicKey, true);
  const recovered = ethers.SigningKey.computePublicKey(ethers.SigningKey.recoverPublicKey(signatureDigest(type, payload), signature), true);
  if (recovered !== expected) throw new Error('Metadata signature mismatch');
}

// A family/version namespace keeps these identities out of legacy EVM catalogs.
// Full getGenesisHash responses, not the truncated CAIP-2 references.
export const SOLANA_GENESIS = Object.freeze({
  devnet: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
  mainnet: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d',
} as const);
export type SolanaCluster = keyof typeof SOLANA_GENESIS;
export const SOLANA_DEVNET_SCOPE = 'solana:v1:devnet';
export const SOLANA_DEVNET = Object.freeze({
  network: 'devnet', name: 'Solana Devnet', nativeSymbol: 'SOL', decimals: 9,
  rpcUrl: 'https://api.devnet.solana.com',
  explorerTxUrl: 'https://explorer.solana.com/tx/{hash}?cluster=devnet',
} as const);
export const SOLANA_DEVNET_ASSETS_SCOPE = 'solana:v1:devnet:assets';
export const SOLANA_MAINNET_SCOPE = 'solana:v1:mainnet';
export const SOLANA_MAINNET_ASSETS_SCOPE = 'solana:v1:mainnet:assets';
export type SolanaMainnetNetwork = Readonly<{
  network: 'mainnet'; name: string; nativeSymbol: 'SOL'; decimals: 9;
  genesisHash: typeof SOLANA_GENESIS.mainnet; rpcUrl: string; explorerTxUrl: string;
}>;
// Legacy display reference, not a fallback for signed mainnet configuration.
export const SOLANA_MAINNET: SolanaMainnetNetwork = Object.freeze({
  network: 'mainnet', name: 'Solana', nativeSymbol: 'SOL', decimals: 9,
  genesisHash: SOLANA_GENESIS.mainnet,
  rpcUrl: 'https://solana-rpc.publicnode.com',
  explorerTxUrl: 'https://explorer.solana.com/tx/{hash}',
} as const);
export type SolanaNetwork = typeof SOLANA_DEVNET | SolanaMainnetNetwork;
export type SolanaDevnetCatalog = ClusterAssets<'devnet'>;
export type SolanaMainnetCatalog = ClusterAssets<'mainnet'>;
export type SolanaAssetCatalog = SolanaDevnetCatalog | SolanaMainnetCatalog;
type ClusterAssets<N extends SolanaCluster> = {
  network: N;
  native: { symbol: 'SOL'; name: 'Solana'; logoUrl: string; isVerified: true; cgCoinId?: string; verification?: 'official' };
  tokens: readonly {
    mint: string; program: string; symbol: string; name: string; decimals: number;
    logoUrl: string; isDefault: boolean; isVerified: boolean; cgCoinId?: string;
    verification?: 'official' | 'community' | 'verified' | 'unverified';
  }[];
};
// Only artwork is shared. Each cluster pins its own Circle USDC mint.
const solanaArt = 'https://raw.githubusercontent.com/trustwallet/assets/04e1900b79acf8cfd753b89d8f8122f6e8051500/blockchains/solana/';
const mainnetUsdc = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const solanaNative = { symbol: 'SOL', name: 'Solana', isVerified: true, cgCoinId: 'solana', logoUrl: solanaArt + 'info/logo.png' } as const;
const usdc = {
  program: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
  symbol: 'USDC', name: 'USD Coin', decimals: 6, isDefault: true, isVerified: true, cgCoinId: 'usd-coin',
  logoUrl: solanaArt + 'assets/' + mainnetUsdc + '/logo.png',
};
export const SOLANA_DEVNET_ASSETS = freezeMetadata<SolanaDevnetCatalog>({
  network: 'devnet', native: solanaNative,
  tokens: [{ mint: '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU', ...usdc }],
});
// Historical v1 example only. No mint here is required or trusted by the reader.
export const SOLANA_MAINNET_ASSETS = freezeMetadata<SolanaMainnetCatalog>({
  network: 'mainnet', native: solanaNative, tokens: [{ mint: mainnetUsdc, ...usdc }],
});

export function isSolanaMainnetConfig(scope: string): boolean {
  return scope === SOLANA_MAINNET_SCOPE || scope === SOLANA_MAINNET_ASSETS_SCOPE;
}

export function sameNetworkPublication(a: Statement, b: Statement): boolean {
  return a.keyId === b.keyId && a.sequence === b.sequence && a.issuedAt === b.issuedAt && a.expiresAt === b.expiresAt;
}
export const sameSolanaPublication = sameNetworkPublication;

export function assertArtworkSection(records: readonly Evidence[], section: readonly SignedRecord[]): void {
  const chains = records.find(({ statement }) => statement.kind === 'networks' && statement.scope === 'chains');
  const row = section[0];
  if (!chains || section.length !== 1 || !row || row.statement?.kind !== 'networks'
    || row.statement.scope !== ARTWORK_POLICY_SCOPE || !sameNetworkPublication(chains.statement, row.statement)) {
    throw new Error('Invalid artwork policy publication');
  }
  exact(object(row), ['statement', 'signature', 'payload']);
  validateArtworkPolicy(row.payload);
}

// Keep the new pair out of solanaV1: its deployed readers reject unknown scopes.
// The ordinary publication verifier still authenticates every inline record.
export function assertSolanaMainnetSection(records: readonly Evidence[], pair: readonly SignedRecord[]): void {
  const chains = records.find(({ statement }) => statement.kind === 'networks' && statement.scope === 'chains');
  if (!chains || pair.length !== 2 || pair[0]!.statement.scope === pair[1]!.statement.scope) {
    throw new Error('Incomplete Solana mainnet configuration');
  }
  for (const row of pair) {
    const { statement } = row;
    if (statement.kind !== 'networks' || !isSolanaMainnetConfig(statement.scope) || !sameSolanaPublication(chains.statement, statement)
      || !Object.hasOwn(row, 'statement') || !Object.hasOwn(row, 'signature') || !Object.hasOwn(row, 'payload') || Object.keys(row).length !== 3) {
      throw new Error('Invalid Solana mainnet publication');
    }
    // The v1 client bounds the entire response, not just its signed payload.
    canonicalMetadata({ record: row });
    validateNetworkConfigurationPayload(statement.scope, row.payload);
  }
}

export type SolanaTokenPublication = {
  network: 'mainnet'; mint: string; symbol: string; decimals: number;
  name?: string; logoUrl?: string; revision: string;
} & ({
  source: 'trustwallet'; spam: boolean;
  program?: never; isVerified?: never; isDefault?: never; verification?: never;
} | {
  source: 'jupiter'; spam: false; program: string;
  isVerified: boolean; isDefault: boolean; verification: 'official' | 'community' | 'verified' | 'unverified';
});
export function isSolanaScope(scope: string): boolean { return scope.startsWith('solana:'); }

function assertSolanaMint(mint: unknown): asserts mint is string {
  if (typeof mint !== 'string' || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(mint)) throw new Error('Invalid Solana mint');
  const value = ethers.decodeBase58(mint);
  if (value === 0n || value > ethers.MaxUint256 || ethers.encodeBase58(ethers.toBeHex(value, 32)) !== mint) {
    throw new Error('Invalid Solana mint');
  }
}

export function solanaTokenScope(mint: string): string {
  assertSolanaMint(mint);
  return 'solana:v1:mainnet:' + mint;
}

function solanaLabel(label: unknown, limit: number): asserts label is string {
  text(label, limit);
  if (label.trim() !== label || /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/u.test(label)) {
    throw new Error('Invalid Solana token label');
  }
}

function validateMainnetEndpoint(value: unknown, explorer: boolean): void {
  text(value, 2048);
  const resolved = explorer ? value.replace('{hash}', 'txid') : value;
  if (!/^https:\/\/[^/?#@{}]+(?:[/?]|$)/.test(value) || /[{}#]/.test(resolved)) {
    throw new Error('Invalid Solana mainnet endpoint');
  }
  publicUrl(value);
  const url = new URL(value);
  if (explorer) {
    // Exactly one substitution must survive URL normalization without changing the origin.
    const target = new URL(resolved);
    if (target.origin !== url.origin || target.href === url.href) throw new Error('Invalid Solana explorer template');
  }
  if (/^api\.(devnet|testnet)\.solana\.com\.?$/i.test(url.hostname)
    || [...url.searchParams].some(([key, target]) =>
      (/^cluster$/i.test(key) && !/^mainnet(?:-beta)?$/.test(target))
      || (/^network$/i.test(key) && /^(devnet|testnet)$/i.test(target)))) {
    throw new Error('Conflicting Solana cluster');
  }
}

function validateMainnetNetwork(input: unknown): void {
  const row = object(input);
  exact(row, ['network', 'name', 'nativeSymbol', 'decimals', 'genesisHash', 'rpcUrl', 'explorerTxUrl']);
  solanaLabel(row.name, 128);
  if (row.network !== 'mainnet' || row.genesisHash !== SOLANA_GENESIS.mainnet || row.nativeSymbol !== 'SOL'
    || row.decimals !== 9 || /\b(?:devnet|testnet)\b/i.test(row.name)) throw new Error('Invalid Solana mainnet configuration');
  validateMainnetEndpoint(row.rpcUrl, false);
  validateMainnetEndpoint(row.explorerTxUrl, true);
}

function validateSolanaMarket(row: Record<string, unknown>): void {
  if (Object.hasOwn(row, 'cgCoinId') && (row.isVerified !== true || typeof row.cgCoinId !== 'string'
    || !/^[a-z0-9][a-z0-9_-]{0,127}$/.test(row.cgCoinId))) throw new Error('Invalid Solana market reference');
}

function validateSolanaClassification(row: Record<string, unknown>) {
  if (typeof row.isVerified !== 'boolean' || typeof row.isDefault !== 'boolean' || (row.isDefault && !row.isVerified)
    || (Object.hasOwn(row, 'verification') && (!oneOf(row.verification, ['official', 'community', 'verified', 'unverified'])
      || row.isVerified !== (row.verification !== 'unverified')))) throw new Error('Invalid Solana classification');
}

function validateSolanaCatalog(input: unknown, cluster: SolanaCluster): void {
  const catalog = object(input);
  exact(catalog, ['network', 'native', 'tokens']);
  const native = object(catalog.native);
  if (cluster === 'devnet') {
    // Older Devnet catalogs omit the price reference. Never fill it in.
    const expected = SOLANA_DEVNET_ASSETS.native;
    if (catalog.network !== 'devnet' || canonicalMetadata({ cgCoinId: expected.cgCoinId, ...native }) !== canonicalMetadata(expected)) {
      throw new Error('Invalid Solana Devnet native asset');
    }
    list(catalog.tokens, 256);
  } else {
    // Keep curated assets bounded independently of per-mint records.
    canonicalMetadata(catalog);
    fields(native, ['symbol', 'name', 'logoUrl', 'isVerified'], ['cgCoinId', 'verification']);
    if (Object.hasOwn(native, 'verification') && native.verification !== 'official') throw new Error('Invalid native classification');
    validateSolanaMarket(native);
    if (catalog.network !== 'mainnet' || !Array.isArray(catalog.tokens) || native.symbol !== 'SOL'
      || native.name !== 'Solana' || native.isVerified !== true || typeof native.logoUrl !== 'string'
      || !/^https:\/\/raw\.githubusercontent\.com\/trustwallet\/assets\/[a-f0-9]{40}\/blockchains\/solana\/info\/logo\.png$/.test(native.logoUrl)) {
      throw new Error('Invalid Solana mainnet assets');
    }
  }
  const mints = new Set<string>();
  for (const token of catalog.tokens) {
    const row = object(token);
    fields(row, ['mint', 'program', 'symbol', 'name', 'decimals', 'logoUrl', 'isDefault', 'isVerified'], ['cgCoinId', 'verification']);
    validateSolanaClassification(row);
    validateSolanaMarket(row);
    assertSolanaMint(row.mint);
    if (cluster === 'devnet' && row.mint === mainnetUsdc) throw new Error('Invalid Solana Devnet token');
    if (cluster === 'mainnet' && SOLANA_DEVNET_ASSETS.tokens.some(asset => asset.mint === row.mint)) {
      throw new Error('Invalid Solana mainnet token');
    }
    unique(mints, row.mint);
    integer(row.decimals, 255);
    text(row.symbol, 32);
    text(row.name, 96);
    if (!oneOf(row.program, ['TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb'])
      || !/^[a-zA-Z0-9._-]+$/.test(row.symbol) || row.name !== row.name.trim() || /[^ -~]/.test(row.name)
      || typeof row.logoUrl !== 'string'
      || !/^https:\/\/raw\.githubusercontent\.com\/trustwallet\/assets\/[a-f0-9]{40}\/blockchains\/solana\/assets\/[1-9A-HJ-NP-Za-km-z]{32,44}\/logo\.png$/.test(row.logoUrl)
      || (cluster === 'mainnet' && !row.logoUrl.endsWith('/' + row.mint + '/logo.png'))) {
      throw new Error(cluster === 'mainnet' ? 'Invalid Solana mainnet token' : 'Invalid Solana Devnet token');
    }
  }
}

function validateSolanaToken(scope: string, row: Record<string, unknown>): void {
  const required = ['network', 'mint', 'symbol', 'decimals', 'spam', 'source', 'revision'];
  if (row.source === 'jupiter') {
    required.push('program', 'isDefault', 'isVerified', 'verification');
    validateSolanaClassification(row);
    if (row.spam !== false || !oneOf(row.program, ['TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb'])
      || typeof row.revision !== 'string' || !/^[0-9a-f]{64}$/.test(row.revision)) throw new Error('Invalid Solana token identity');
    if (row.logoUrl !== undefined) publicUrl(row.logoUrl);
  } else if (row.source !== 'trustwallet' || typeof row.revision !== 'string' || !/^[0-9a-f]{40}$/.test(row.revision)) {
    throw new Error('Invalid Solana token identity');
  }
  fields(row, required, ['name', 'logoUrl']);
  if (row.network !== 'mainnet' || typeof row.mint !== 'string' || solanaTokenScope(row.mint) !== scope
    || typeof row.spam !== 'boolean') throw new Error('Invalid Solana token identity');
  integer(row.decimals, 255);
  for (const key of ['symbol', 'name']) {
    if (key === 'name' && !Object.hasOwn(row, key)) continue;
    solanaLabel(row[key], key === 'symbol' ? 64 : 128);
  }
  if (row.source === 'trustwallet' && row.logoUrl !== undefined && row.logoUrl !==
    `https://raw.githubusercontent.com/trustwallet/assets/${row.revision}/blockchains/solana/assets/${row.mint}/logo.png`) {
    throw new Error('Invalid Solana token logo');
  }
}

export function tokenScope(chainId: number, address: string): string {
  positive(chainId);
  if (typeof address !== 'string' || address.length > 128) throw new Error('Invalid token address');
  let valid = addressValidity.get(address);
  if (valid === undefined) {
    valid = ethers.isAddress(address);
    addressValidity.set(address, valid);
    if (addressValidity.size > 2048) addressValidity.delete(addressValidity.keys().next().value!);
  }
  if (!valid) throw new Error('Invalid token address');
  return `${chainId}:${address.toLowerCase()}`;
}
export function descriptorScope(chainId: number, address: string, selector: string): string {
  if (!/^0x[0-9a-f]{8}$/.test(selector)) throw new Error('Invalid selector');
  return `${tokenScope(chainId, address)}:${selector}`;
}
export function normalizeDappHost(value: string): string {
  text(value, 253);
  if (value.trim() !== value || /[\s/\\:@?#%]/u.test(value)) throw new Error('Invalid dApp host');
  const host = new URL(`https://${value}`).hostname.toLowerCase().replace(/\.$/, '');
  if (host.length > 253 || !host.includes('.') || !/[a-z]/.test(host.split('.').at(-1)!)
    || /(^|\.)(localhost|local|internal|lan|home|invalid|test|onion)$/.test(host)
    || host.split('.').some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) throw new Error('Invalid dApp host');
  return host;
}
export function dappScope(host: string): string { return `dapp:${normalizeDappHost(host)}`; }
export function isDappScope(scope: string): boolean { return scope.startsWith('dapp:'); }

export function validateDappPayload(scope: string, input: unknown): asserts input is DappPublication {
  const row = object(input);
  exact(row, ['host', 'name', 'description', 'canonicalUrl', 'domainAliases', 'searchAliases', 'logoUrl', 'enabled', 'verified', 'source', 'revision']);
  text(row.host, 253);
  if (normalizeDappHost(row.host) !== row.host || dappScope(row.host) !== scope) throw new Error('dApp identity mismatch');
  text(row.name, 128);
  if (row.description !== null) text(row.description, 512);
  if (typeof row.enabled !== 'boolean' || typeof row.verified !== 'boolean'
    || !oneOf(row.source, ['ciphertrade', 'trustwallet']) || (row.verified && (row.source !== 'ciphertrade' || !row.enabled))) throw new Error('Invalid dApp verification');
  text(row.revision, 40);
  if (!/^[a-f0-9]{40}$/.test(row.revision)) throw new Error('Invalid dApp source revision');
  list(row.domainAliases, 32);
  const hosts = new Set([row.host]);
  for (const alias of row.domainAliases) {
    text(alias, 253);
    if (normalizeDappHost(alias) !== alias) throw new Error('Invalid dApp domain alias');
    unique(hosts, alias);
  }
  list(row.searchAliases, 32);
  const terms = new Set<string>();
  for (const alias of row.searchAliases) { text(alias, 128); unique(terms, alias.toLowerCase()); }
  publicUrl(row.canonicalUrl);
  const url = new URL(row.canonicalUrl as string);
  if (url.port || url.hostname !== row.host || url.href !== row.canonicalUrl) throw new Error('dApp destination mismatch');
  if (row.logoUrl !== null) {
    publicUrl(row.logoUrl);
    const logo = new URL(row.logoUrl as string);
    if (logo.port || !/\.(png|svg|webp|jpe?g)$/i.test(logo.pathname)) throw new Error('Invalid dApp logo');
    if (row.source === 'trustwallet' && (logo.hostname !== 'raw.githubusercontent.com'
      || !logo.pathname.startsWith(`/trustwallet/assets/${row.revision}/dapps/`) || !logo.pathname.endsWith('.png') || logo.search)) throw new Error('Unpinned discovered dApp logo');
  }
  if (row.source === 'trustwallet' && (row.name !== row.host || row.description !== null || row.searchAliases.length || row.domainAliases.length
    || row.canonicalUrl !== `https://${row.host}/`)) throw new Error('Discovery cannot assert curated dApp metadata');
}
export function tokenIdentity(value: unknown): TokenIdentity {
  const row = object(value);
  positive(row.chainId);
  if (typeof row.address !== 'string' || row.address !== row.address.toLowerCase() || !ethers.isAddress(row.address)) throw new Error('Invalid token identity');
  text(row.symbol, 64);
  if (!Number.isInteger(row.decimals) || Number(row.decimals) < 0 || Number(row.decimals) > 255) throw new Error('Invalid token decimals');
  return { chainId: row.chainId, address: row.address, symbol: row.symbol, decimals: Number(row.decimals) };
}

export function validateMetadataPayload(kind: MetadataKind, scope: string, payload: unknown): void {
  const row = object(payload);
  if (!KINDS.includes(kind)) throw new Error('Unsupported publication kind');
  if (scope === ARTWORK_POLICY_SCOPE && kind !== 'networks') throw new Error('Invalid artwork policy kind');
  if (isSolanaScope(scope)) {
    if (kind === 'token') return validateSolanaToken(scope, row);
    if (kind !== 'networks' || (scope !== SOLANA_DEVNET_SCOPE && scope !== SOLANA_DEVNET_ASSETS_SCOPE
      && !isSolanaMainnetConfig(scope))) throw new Error('Unsupported Solana scope');
  }
  if (kind === 'networks') validateNetworkConfigurationPayload(scope, payload);
  if (kind === 'token' || kind === 'asset' || kind === 'classification') {
    positive(row.chainId);
    if (typeof row.address !== 'string' || tokenScope(row.chainId, row.address) !== scope) throw new Error('Payload identity mismatch');
    if (kind === 'token') {
      tokenIdentity(payload);
      if (Object.hasOwn(row, 'spam') && typeof row.spam !== 'boolean') throw new Error('Invalid token spam flag');
    }
    if (kind === 'classification') {
      if (typeof row.default !== 'boolean' || typeof row.verified !== 'boolean'
        || !['official', 'community', 'verified', 'unverified'].includes(String(row.verification))
        || row.verified !== (row.verification !== 'unverified') || (row.default && !row.verified)) throw new Error('Invalid classification');
    }
    if (row.logoUrl !== undefined) {
      text(row.logoUrl, 2048);
      const url = new URL(row.logoUrl);
      if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Invalid logo URL');
    }
    if (kind === 'asset' && !row.logoUrl) throw new Error('Asset requires a logo URL');
  }
  if (kind === 'domains') {
    if (isDappScope(scope)) return validateDappPayload(scope, payload);
    if (scope !== 'domains') throw new Error('Invalid domains scope');
    validateDomainPayload(payload);
  }
}

export function validatePublicNetworkPayload(input: unknown): asserts input is PublicNetworkPayload {
  const chains = object(input);
  const optional = ['explorerTxUrl', 'blockscoutUrl', 'rpcWsUrl', 'chainLogoUrl', 'logoUrl', 'priceOracle', 'cgCoinId', 'cgChainId', 'cgTerminalChainId', 'twChainId', 'feeModel', 'privacy', 'supportsPrivacy', 'supportsSwap', 'swapRoutes', 'displayOrder', 'isTestnet'];
  if (Object.keys(chains).length > 256) throw new Error('Public chain catalog limit');
  for (const [id, value] of Object.entries(chains)) {
    if (!/^[1-9][0-9]*$/.test(id) || !Number.isSafeInteger(Number(id))) throw new Error('Invalid public chain id');
    const row = object(value);
    fields(row, ['name', 'nativeSymbol', 'rpcUrl', 'appContracts'], optional);
    text(row.name, 128); text(row.nativeSymbol, 32); publicUrl(row.rpcUrl);
    if (row.rpcWsUrl != null) publicUrl(row.rpcWsUrl, 'wss:');
    for (const field of ['explorerTxUrl', 'blockscoutUrl', 'chainLogoUrl', 'logoUrl']) if (row[field] != null) publicUrl(row[field]);
    if (row.explorerTxUrl != null && (typeof row.explorerTxUrl !== 'string' || !row.explorerTxUrl.includes('{hash}') || /\{(?!hash\})/.test(row.explorerTxUrl))) throw new Error('Invalid explorer template');
    for (const field of ['priceOracle', 'cgCoinId', 'cgChainId', 'cgTerminalChainId', 'twChainId']) if (row[field] != null) text(row[field], 128);
    if (row.swapRoutes !== undefined) {
      list(row.swapRoutes, 256);
      const routes = new Set<string>();
      for (const route of row.swapRoutes) {
        if (typeof route !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(route)) throw new Error('Invalid legacy route identifier');
        unique(routes, route);
      }
    }
    const contracts = object(row.appContracts);
    exact(contracts, ['chatGCAddress', 'cipherDataGcAddress', 'memoGcAddress']);
    for (const value of Object.values(contracts)) if (value !== null) address(value);
    for (const field of ['supportsPrivacy', 'supportsSwap', 'isTestnet']) if (row[field] !== undefined && typeof row[field] !== 'boolean') throw new Error('Invalid chain flag');
    if (row.displayOrder !== undefined && !Number.isSafeInteger(row.displayOrder)) throw new Error('Invalid chain order');
    if (row.feeModel !== undefined && !oneOf(row.feeModel, ['eip1559', 'op-stack', 'coti'])) throw new Error('Invalid fee model');
    if (row.privacy != null) {
      const privacy = object(row.privacy);
      fields(privacy, ['supportsPrivacy'], ['privacyRealm', 'podInboxAddress', 'podMotherAddress']);
      if (typeof privacy.supportsPrivacy !== 'boolean') throw new Error('Nonpublic privacy configuration');
      if (privacy.privacyRealm != null && !oneOf(privacy.privacyRealm, ['coti-mainnet', 'coti-testnet', 'pod-mainnet', 'pod-testnet'])) throw new Error('Invalid privacy realm');
      for (const field of ['podInboxAddress', 'podMotherAddress']) if (privacy[field] != null) address(privacy[field]);
    }
  }
}

export function networkConfigScope(prefix: NetworkChainScope, chainId: number): string {
  if (!NETWORK_CHAIN_SCOPES.includes(prefix)) throw new Error('Invalid network scope');
  positive(chainId);
  return `${prefix}:${chainId}`;
}
export function tokenFamilyScope(chainId: number, version: 1 | 2 = 1): string {
  return networkConfigScope('token-families', chainId) + (version === 2 ? ':v2' : '');
}
export function validateTokenCatalogPayload(input: unknown, chainId?: number): asserts input is TokenCatalogPayload {
  const row = object(input);
  exact(row, ['chainId', 'defaults', 'verified', 'tokens']);
  chainIdentity(row, chainId);
  const classifications = new Map<string, string>();
  for (const name of ['defaults', 'verified', 'tokens']) {
    const entries = row[name];
    list(entries, 2048);
    const seen = new Set<string>();
    for (const entry of entries) {
      const token = object(entry);
      fields(token, ['tokenAddress'], ['chainId', 'private', 'tokenSymbol', 'name', 'tokenName', 'logoUrl', 'priceOracle', 'cgCoinId', 'decimals', 'verification', 'marketDataReference']);
      address(token.tokenAddress, true);
      unique(seen, token.tokenAddress.toLowerCase());
      if (Object.hasOwn(token, 'chainId') && token.chainId !== row.chainId) throw new Error('Configuration chain identity mismatch');
      if (token.private !== undefined && token.private !== null && typeof token.private !== 'boolean') throw new Error('Invalid token privacy flag');
      for (const key of ['tokenSymbol', 'name', 'tokenName', 'priceOracle', 'cgCoinId']) if (token[key] != null) text(token[key], key === 'tokenSymbol' ? 64 : 128);
      if (token.name != null && token.tokenName != null && token.name !== token.tokenName) throw new Error('Conflicting token names');
      if (token.logoUrl != null) publicUrl(token.logoUrl);
      if (token.decimals != null) integer(token.decimals, 255);
      if (token.verification !== undefined && !oneOf(token.verification, ['official', 'community', 'verified', 'unverified'])) throw new Error('Invalid curated classification');
      if (name !== 'tokens') {
        const verification = token.verification ?? (name === 'defaults' ? 'official' : 'community');
        if (verification === 'unverified') throw new Error('Invalid curated classification');
        const prior = classifications.get(token.tokenAddress.toLowerCase());
        if (prior && prior !== verification) throw new Error('Conflicting curated classifications');
        classifications.set(token.tokenAddress.toLowerCase(), String(verification));
      }
      if (token.marketDataReference != null) {
        const reference = object(token.marketDataReference);
        fields(reference, ['tokenAddress'], ['chainId', 'priceMultiplier']);
        if (reference.chainId !== undefined) positive(reference.chainId);
        if (reference.tokenAddress !== 'native') address(reference.tokenAddress, true);
        if (reference.priceMultiplier !== undefined) {
          text(reference.priceMultiplier, 128);
          if (!/^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/.test(reference.priceMultiplier) || !Number.isFinite(Number(reference.priceMultiplier)) || Number(reference.priceMultiplier) <= 0) throw new Error('Invalid market multiplier');
        }
      }
    }
  }
}
export function validatePrivacyBridgesPayload(input: unknown, chainId?: number): asserts input is PrivacyBridgesPayload {
  const row = object(input);
  exact(row, ['chainId', 'bridges']); chainIdentity(row, chainId); list(row.bridges, 512);
  const bridges = new Set<string>(), tokens = new Set<string>();
  for (const entry of row.bridges) {
    const bridge = object(entry);
    fields(bridge, ['bridgeAddress', 'bridgeType', 'publicTokenAddress', 'privateTokenAddress', 'default', 'verified', 'sortOrder'], ['factoryAddress']);
    address(bridge.bridgeAddress); address(bridge.privateTokenAddress);
    unique(bridges, bridge.bridgeAddress.toLowerCase()); unique(tokens, bridge.privateTokenAddress.toLowerCase());
    if (!oneOf(bridge.bridgeType, ['native', 'erc20', 'pod-native', 'pod-erc20'])) throw new Error('Invalid privacy bridge type');
    if (bridge.bridgeType === 'native') {
      if (bridge.publicTokenAddress !== null) throw new Error('Invalid native privacy bridge');
    } else address(bridge.publicTokenAddress);
    if (String(bridge.bridgeType).startsWith('pod-')) address(bridge.factoryAddress);
    else if (bridge.factoryAddress !== undefined) throw new Error('Unsupported privacy bridge factory');
    if (typeof bridge.publicTokenAddress === 'string' && bridge.publicTokenAddress.toLowerCase() === bridge.privateTokenAddress.toLowerCase()
      || bridge.bridgeAddress.toLowerCase() === bridge.privateTokenAddress.toLowerCase()) throw new Error('Invalid privacy bridge identity');
    if (typeof bridge.default !== 'boolean' || typeof bridge.verified !== 'boolean' || bridge.default && !bridge.verified) throw new Error('Invalid privacy bridge classification');
    integer(bridge.sortOrder, Number.MAX_SAFE_INTEGER);
  }
}
export function validateTokenFamiliesPayload(input: unknown, chainId?: number, legacy = false): asserts input is TokenFamiliesPayload {
  const row = object(input);
  exact(row, ['version', 'chainId', 'families']); positive(row.version); chainIdentity(row, chainId); list(row.families, 256);
  const ids = new Set<string>(), registries = new Set<string>();
  for (const entry of row.families) {
    const family = object(entry);
    exact(family, ['familyId', 'protocol', 'assetKind', 'privacyMode', 'detector', 'parentFactoryAddress', 'issuedTokenFactoryAddress', 'issuerMode', 'protocolVersion', 'privacyModeCode', 'presentation', 'actions']);
    text(family.familyId, 128);
    if (!/^[a-z0-9][a-z0-9-]*$/.test(family.familyId)) throw new Error('Invalid token family id');
    unique(ids, family.familyId);
    if (family.protocol !== 'cipherdex' || family.assetKind !== 'liquidity-position'
      || !oneOf(family.privacyMode, ['public', 'private']) || !oneOf(family.detector, ['cipherdex-lp-v1', 'cipherdex-protocol-lp-v1'])
      || !oneOf(family.issuerMode, ['parent', 'factory'])) throw new Error('Invalid token family policy');
    address(family.parentFactoryAddress); address(family.issuedTokenFactoryAddress);
    positive(family.protocolVersion); integer(family.privacyModeCode, legacy ? 2 : 3);
    const transparent = family.privacyModeCode === 3;
    if (!legacy && transparent !== (family.familyId === 'cipherdex-protocol-transparent-lp')
      || transparent && (row.chainId !== 2632500 || family.detector !== 'cipherdex-protocol-lp-v1'
        || family.issuerMode !== 'parent' || family.protocolVersion !== 1)
      || (family.privacyMode === 'public') !== (family.privacyModeCode === 0 || transparent)) throw new Error('Invalid token family privacy mode');
    unique(registries, `${family.issuedTokenFactoryAddress.toLowerCase()}:${family.privacyModeCode}`);
    const presentation = object(family.presentation);
    exact(presentation, ['groupLabel', 'badgeLabel']); text(presentation.groupLabel, 128); text(presentation.badgeLabel, 128);
    const actions = object(family.actions);
    exact(actions, ['swap', 'crossChain', 'privacyPortal', 'chatTip', 'transfer']);
    if (Object.values(actions).some(value => !oneOf(value, ['allowed', 'blocked', 'confirm']))) throw new Error('Invalid token family action');
  }
}
export function validateTrustedNftsPayload(input: unknown, chainId?: number): asserts input is TrustedNftsPayload {
  const row = object(input);
  exact(row, ['chainId', 'nfts']); chainIdentity(row, chainId); list(row.nfts, 2048);
  const seen = new Set<string>();
  for (const entry of row.nfts) {
    const nft = object(entry);
    exact(nft, ['contractAddress', 'tokenId']); address(nft.contractAddress); text(nft.tokenId, 78);
    if (!/^(?:0|[1-9][0-9]*)$/.test(nft.tokenId) || BigInt(nft.tokenId) > ethers.MaxUint256) throw new Error('Invalid NFT token id');
    unique(seen, `${nft.contractAddress.toLowerCase()}:${nft.tokenId}`);
  }
}
export function validateCotiBridgeRoutesPayload(input: unknown): asserts input is CotiBridgeRoutesPayload {
  const row = object(input);
  exact(row, ['version', 'routes']); positive(row.version); list(row.routes, 512);
  const seen = new Set<string>();
  for (const entry of row.routes) {
    const route = object(entry);
    fields(route, ['sourceChainId', 'destinationChainId', 'sourceTokenSymbol', 'destinationTokenSymbol', 'sourceTokenAddress', 'destinationTokenAddress', 'bridgeRecipientAddress', 'requiresQuotaCheck', 'quotaTokenAddress', 'quotaApiBaseUrl', 'statusApiBaseUrl', 'decimals'], ['enabled']);
    positive(route.sourceChainId); positive(route.destinationChainId);
    if (route.sourceChainId === route.destinationChainId || ![2632500, 7082400].includes(route.sourceChainId) && ![2632500, 7082400].includes(route.destinationChainId)) throw new Error('Invalid COTI chain pair');
    text(route.sourceTokenSymbol, 64); text(route.destinationTokenSymbol, 64);
    address(route.sourceTokenAddress, true); address(route.destinationTokenAddress, true); address(route.bridgeRecipientAddress);
    unique(seen, `${route.sourceChainId}:${route.destinationChainId}:${route.sourceTokenAddress.toLowerCase()}`);
    if (route.enabled !== undefined && typeof route.enabled !== 'boolean' || typeof route.requiresQuotaCheck !== 'boolean') throw new Error('Invalid COTI bridge flag');
    if (route.requiresQuotaCheck) {
      address(route.quotaTokenAddress, true); publicUrl(route.quotaApiBaseUrl);
      if (route.quotaTokenAddress.toLowerCase() !== route.sourceTokenAddress.toLowerCase()) throw new Error('Invalid quota token identity');
    } else if (route.quotaTokenAddress !== null || route.quotaApiBaseUrl !== null) throw new Error('Unsupported COTI quota configuration');
    publicUrl(route.statusApiBaseUrl); integer(route.decimals, 255);
  }
}
export function validateDomainPayload(input: unknown): asserts input is DomainPayload {
  const row = object(input);
  exact(row, ['patterns']); list(row.patterns, 256);
  const seen = new Set<string>();
  for (const pattern of row.patterns) {
    text(pattern, 256);
    const host = pattern.startsWith('*.') ? pattern.slice(2) : pattern;
    if (pattern !== pattern.toLowerCase() || host.length > 253 || !host.includes('.') || /^\d+(?:\.\d+){3}$/.test(host)
      || host.split('.').some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
      || /(^|\.)(localhost|local|internal|lan|home)$/.test(host)) throw new Error('Invalid trusted domain pattern');
    unique(seen, pattern);
  }
}
function validateArtworkPolicy(input: unknown): asserts input is ArtworkPolicyPayload {
  const row = object(input);
  exact(row, ['version', 'rules']);
  if (row.version !== 1) throw new Error('Unsupported artwork policy version');
  list(row.rules, ARTWORK_RULES.length);
  const seen = new Set<string>();
  for (const entry of row.rules) {
    const rule = object(entry);
    exact(rule, ['host', 'path']);
    const approved = ARTWORK_RULES.find(item => item.host === rule.host && item.path === rule.path);
    if (!approved) throw new Error('Invalid artwork policy rule');
    unique(seen, approved.host);
  }
}
export function validateNetworkConfigurationPayload(scope: string, input: unknown): asserts input is NetworkConfigurationPayload {
  if (scope === ARTWORK_POLICY_SCOPE) return validateArtworkPolicy(input);
  if (scope === SOLANA_MAINNET_SCOPE) return validateMainnetNetwork(input);
  if (scope === SOLANA_MAINNET_ASSETS_SCOPE) return validateSolanaCatalog(input, 'mainnet');
  if (scope === SOLANA_DEVNET_ASSETS_SCOPE) return validateSolanaCatalog(input, 'devnet');
  if (scope === SOLANA_DEVNET_SCOPE) {
    if (canonicalMetadata(input) !== canonicalMetadata(SOLANA_DEVNET)) throw new Error('Invalid Solana devnet configuration');
    return;
  }
  if (scope === 'chains') return validatePublicNetworkPayload(input);
  if (scope === 'coti-bridge-routes') return validateCotiBridgeRoutesPayload(input);
  const familyV2 = /^token-families:([1-9][0-9]*):v2$/.exec(scope);
  if (familyV2) return validateTokenFamiliesPayload(input, Number(familyV2[1]));
  const match = /^(tokens|privacy-bridges|token-families|trusted-nfts):([1-9][0-9]*)$/.exec(scope);
  if (!match) throw new Error('Invalid network scope');
  const chainId = Number(match[2]); positive(chainId);
  switch (match[1]) {
    case 'tokens': return validateTokenCatalogPayload(input, chainId);
    case 'privacy-bridges': return validatePrivacyBridgesPayload(input, chainId);
    case 'token-families':
      return validateTokenFamiliesPayload(input, chainId, true);
    case 'trusted-nfts': return validateTrustedNftsPayload(input, chainId);
  }
}
export function validateConfigurationPublication(records: readonly { kind: MetadataKind; scope: string; payload: unknown }[]): void {
  const configuration = new Map<string, unknown>();
  const dappHosts = new Set<string>();
  for (const record of records) {
    if (record.kind !== 'networks' && record.kind !== 'domains') continue;
    validateMetadataPayload(record.kind, record.scope, record.payload);
    if (record.kind === 'domains' && isDappScope(record.scope)) {
      const dapp = record.payload as DappPublication;
      for (const host of [dapp.host, ...dapp.domainAliases]) unique(dappHosts, host);
      continue;
    }
    const id = `${record.kind}:${record.scope}`;
    if (configuration.has(id)) throw new Error('Duplicate configuration scope');
    configuration.set(id, record.payload);
  }
  const chains = configuration.get('networks:chains');
  if (!chains || !configuration.has('domains:domains') || !configuration.has('networks:coti-bridge-routes')) throw new Error('Incomplete configuration publication');
  validatePublicNetworkPayload(chains);
  const required = new Set(['networks:chains', 'domains:domains', 'networks:coti-bridge-routes']);
  const artwork = 'networks:' + ARTWORK_POLICY_SCOPE;
  if (configuration.has(artwork)) required.add(artwork);
  const devnet = 'networks:' + SOLANA_DEVNET_SCOPE;
  if (configuration.has(devnet)) required.add(devnet);
  const devnetAssets = 'networks:' + SOLANA_DEVNET_ASSETS_SCOPE;
  if (configuration.has(devnetAssets)) {
    if (!configuration.has(devnet)) throw new Error('Missing Solana Devnet network');
    required.add(devnetAssets);
  }
  const mainnet = 'networks:' + SOLANA_MAINNET_SCOPE;
  const mainnetAssets = 'networks:' + SOLANA_MAINNET_ASSETS_SCOPE;
  if (configuration.has(mainnet) || configuration.has(mainnetAssets)) {
    if (!configuration.has(mainnet) || !configuration.has(mainnetAssets)) throw new Error('Incomplete Solana mainnet configuration');
    required.add(mainnet);
    required.add(mainnetAssets);
  }
  for (const chainId of Object.keys(chains).map(Number)) for (const prefix of NETWORK_CHAIN_SCOPES) required.add(`networks:${networkConfigScope(prefix, chainId)}`);
  // Legacy-only snapshots remain installable. A dual-scope snapshot must cover every chain.
  if ([...configuration.keys()].some(id => id.endsWith(':v2'))) {
    for (const id of Object.keys(chains)) {
      const legacy = configuration.get(`networks:${tokenFamilyScope(Number(id))}`) as TokenFamiliesPayload | undefined;
      const v2Key = `networks:${tokenFamilyScope(Number(id), 2)}`;
      required.add(v2Key);
      const v2 = configuration.get(v2Key) as TokenFamiliesPayload | undefined;
      if (legacy && v2 && canonicalMetadata(legacy.families) !== canonicalMetadata(v2.families.filter(row => row.privacyModeCode !== 3))) {
        throw new Error('Inconsistent token family scopes');
      }
    }
  }
  if (required.size !== configuration.size || [...required].some(id => !configuration.has(id))) throw new Error('Incomplete or unsupported configuration publication');
  const coti = configuration.get('networks:coti-bridge-routes') as CotiBridgeRoutesPayload;
  if (coti.routes.some(route => !Object.hasOwn(chains, route.sourceChainId) || !Object.hasOwn(chains, route.destinationChainId))) throw new Error('COTI route uses an unsupported chain');
  for (const chainId of Object.keys(chains)) {
    const tokens = configuration.get(`networks:tokens:${chainId}`) as TokenCatalogPayload;
    for (const token of [...tokens.defaults, ...tokens.verified, ...tokens.tokens]) {
      const target = token.marketDataReference?.chainId;
      if (target !== undefined && !Object.hasOwn(chains, target)) throw new Error('Market reference uses an unsupported chain');
    }
  }
}
export function encodeMetadataHeader(value: unknown): string {
  const raw = canonicalMetadata(value);
  return ethers.encodeBase64(ethers.toUtf8Bytes(raw)).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}
export function decodeMetadataHeader(value: string, max = MAX_HEADER_BYTES): unknown {
  if (!value || value.length > max || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid metadata header');
  const json = ethers.toUtf8String(ethers.decodeBase64(value.replace(/-/g, '+').replace(/_/g, '/')));
  const parsed: unknown = JSON.parse(json);
  canonicalMetadata(parsed);
  return parsed;
}

export class MetadataVerifier {
  private readonly roots: readonly RootKey[];
  private trust: SignedTrust | null = null;
  private checkpoint: Checkpoint | null;
  private readonly memo = new Map<string, SignedRecord>();
  private readonly payloads = new Map<string, unknown>();
  private readonly heads = new Map<string, Checkpoint>();
  private readonly authenticatedRecords = new WeakMap<SignedRecord, SignedTrust>();
  private readonly signatureProofs = new WeakMap<object, SignatureProof>();
  private readonly restoredTrustPayloads = new WeakSet<object>();
  private readonly crypto?: MetadataCrypto;
  private readonly allowOpaqueFamilyEntriesV2: boolean;

  constructor(roots: readonly RootKey[], checkpoint: Checkpoint | null = null, crypto?: MetadataCrypto,
    allowOpaqueFamilyEntriesV2 = false) {
    this.allowOpaqueFamilyEntriesV2 = allowOpaqueFamilyEntriesV2;
    this.crypto = crypto;
    this.roots = freezeMetadata(JSON.parse(canonicalMetadata(roots)) as RootKey[]);
    this.checkpoint = checkpoint;
  }
  get configured(): boolean { return this.roots.length > 0; }
  get trustHash(): string { return this.trust ? metadataDigest(this.trust) : metadataDigest(this.roots); }
  get currentTrust(): SignedTrust | null { return this.trust; }
  get trustCheckpoint(): Checkpoint | null { return this.checkpoint; }

  private validateRecordPayload(kind: MetadataKind, scope: string, input: unknown): void {
    const match = this.allowOpaqueFamilyEntriesV2 && kind === 'networks' && /^token-families:([1-9][0-9]*):v2$/.exec(scope);
    if (!match) return validateMetadataPayload(kind, scope, input);
    // Authenticate the original, bounded JSON including opaque entries. Policy projection happens after verification.
    const row = object(input);
    exact(row, ['version', 'chainId', 'families']); positive(row.version); chainIdentity(row, Number(match[1])); list(row.families, 256);
    const ids = new Set<string>(), registries = new Set<string>();
    for (const entry of row.families) {
      const family = object(entry);
      text(family.familyId, 128);
      if (!/^[a-z0-9][a-z0-9-]*$/.test(family.familyId)) throw new Error('Invalid token family id');
      unique(ids, family.familyId);
      if (typeof family.issuedTokenFactoryAddress === 'string' && Number.isSafeInteger(family.privacyModeCode)) {
        unique(registries, `${family.issuedTokenFactoryAddress.toLowerCase()}:${family.privacyModeCode}`);
      }
    }
  }

  isPrepared(record: SignedRecord): boolean {
    return this.trust !== null && this.authenticatedRecords.get(record) === this.trust;
  }

  exportAcceptedTrust(): AcceptedTrust {
    if (!this.trust || !this.checkpoint) throw new Error('No authenticated trust policy');
    return { trust: this.trust, digest: this.checkpoint.digest, envelopeDigest: metadataDigest(this.trust),
      rootPublicKey: this.roots.find(key => key.id === this.trust!.rootId)!.publicKey };
  }

  exportAcceptedRecord<T>(record: SignedRecord<T>): AcceptedRecord<T> {
    if (!this.isPrepared(record)) throw new Error('Record is not authenticated');
    const key = this.assertRecordAuthority(record.statement, record.statement.kind, record.statement.scope, Date.now());
    return { record, statementDigest: metadataDigest(record.statement), publicKey: key.publicKey };
  }

  /** Only restore receipts written after verification into trusted app-private storage. */
  restoreAcceptedTrust(receipt: AcceptedTrust, now = Date.now()): SignedTrust {
    if (!HASH.test(receipt.digest) || !HASH.test(receipt.envelopeDigest)) throw new Error('Invalid trust receipt');
    const snapshot = freezeMetadata(JSON.parse(canonicalMetadata(receipt.trust)) as SignedTrust);
    const root = this.roots.find(key => key.id === snapshot.rootId);
    if (!root || root.publicKey !== receipt.rootPublicKey) throw new Error('Trust root changed');
    frozenDigests.set(snapshot, receipt.envelopeDigest);
    frozenDigests.set(snapshot.payload, receipt.digest);
    this.signatureProofs.set(snapshot.payload, { type: 'trust', signature: snapshot.signature, publicKey: root.publicKey });
    this.restoredTrustPayloads.add(snapshot.payload);
    return this.acceptTrust(snapshot, now);
  }

  /** Authentication is persisted; current authority and immutable ownership are not skipped. */
  restoreAcceptedRecord<T>(receipt: AcceptedRecord<T>, kind: MetadataKind, scope: string, now = Date.now()): SignedRecord<T> {
    const record = freezeMetadata(JSON.parse(canonicalMetadata(receipt.record)) as SignedRecord<T>);
    exact(object(record), ['payload', 'statement', 'signature']);
    const key = this.validateStatement(record.statement, kind, scope, now);
    this.validateRecordPayload(kind, scope, record.payload);
    if (key.publicKey !== receipt.publicKey || !HASH.test(receipt.statementDigest)
      || !HASH.test(record.statement.digest) || !/^0x[0-9a-fA-F]{128}$/.test(record.signature)) throw new Error('Invalid record receipt');
    frozenDigests.set(record.statement, receipt.statementDigest);
    if (record.payload && typeof record.payload === 'object') frozenDigests.set(record.payload, record.statement.digest);
    this.rememberRecord(record, `${receipt.statementDigest}:${record.signature}`);
    return record;
  }

  private async prepareSignature(type: 'trust' | 'record', payload: object, signature: string, publicKey: string): Promise<void> {
    if (!this.crypto) return;
    if (!/^0x[0-9a-fA-F]{128}$/.test(signature)) throw new Error('Invalid metadata signature');
    const digest = await this.crypto.keccak256(ethers.toUtf8Bytes(`${DOMAIN}${type}\n${canonicalMetadata(payload)}`));
    if (!HASH.test(digest)) throw new Error('Invalid native metadata digest');
    const recovered = await this.crypto.recoverPublicKey(digest, signature);
    const expected = ethers.SigningKey.computePublicKey(publicKey, true);
    if (recovered.toLowerCase() !== expected.toLowerCase()) throw new Error('Metadata signature mismatch');
    this.signatureProofs.set(payload, { type, signature, publicKey });
  }

  async acceptTrustAsync(input: unknown, now?: number): Promise<SignedTrust> {
    if (!this.crypto) return this.acceptTrust(input, now);
    const snapshot = freezeMetadata(JSON.parse(canonicalMetadata(input)) as SignedTrust);
    const wrapper = object(snapshot);
    const payload = object(wrapper.payload);
    const root = this.roots.find(key => key.id === wrapper.rootId);
    if (!root || typeof wrapper.signature !== 'string') throw new Error('Unknown trust root');
    await prepareDigest(snapshot, this.crypto);
    if (this.trust && metadataDigest(snapshot) === metadataDigest(this.trust)) return this.acceptTrust(snapshot, now);
    await prepareDigest(payload, this.crypto);
    await this.prepareSignature('trust', payload, wrapper.signature, root.publicKey);
    // All time, schema and rollback checks still run after asynchronous work.
    return this.acceptTrust(snapshot, now);
  }

  async verifyRecordAsync<T>(input: SignedRecord<T>, kind: MetadataKind, scope: string): Promise<SignedRecord<T>> {
    if (!this.crypto || this.isPrepared(input)) return this.verifyRecord(input, kind, scope);
    const payload = freezeMetadata(JSON.parse(canonicalMetadata(input.payload)) as T);
    const evidence = freezeMetadata(JSON.parse(canonicalMetadata({ statement: input.statement, signature: input.signature })) as Evidence);
    const trust = this.trust;
    const key = this.assertRecordAuthority(evidence.statement, kind, scope, Date.now());
    this.validateRecordPayload(kind, scope, payload);
    if (payload && typeof payload === 'object') await prepareDigest(payload, this.crypto);
    await prepareDigest(evidence.statement, this.crypto);
    if (!this.memo.has(`${metadataDigest(evidence.statement)}:${evidence.signature}`)) {
      await this.prepareSignature('record', evidence.statement, evidence.signature, key.publicKey);
    }
    if (this.trust !== trust) throw new Error('Metadata authority changed during verification');
    return this.verify(payload, evidence, kind, scope);
  }

  acceptTrust(input: unknown, now = Date.now()): SignedTrust {
    const inputDigest = metadataDigest(input);
    if (this.trust && inputDigest === metadataDigest(this.trust)) {
      checkTrustTime(this.trust.payload, now);
      return this.trust;
    }
    const wrapper = object(input);
    exact(wrapper, ['rootId', 'payload', 'signature']);
    const payload = object(wrapper.payload);
    exact(payload, ['schema', 'sequence', 'issuedAt', 'expiresAt', 'keys', 'revokedDigests', 'minimumSequences']);
    positive(payload.sequence);
    checkTrustTime({ schema: payload.schema, issuedAt: payload.issuedAt, expiresAt: payload.expiresAt }, now);
    if (!Array.isArray(payload.keys) || payload.keys.length > 16 || !Array.isArray(payload.revokedDigests) || payload.revokedDigests.length > 256) throw new Error('Trust limits exceeded');
    if (payload.revokedDigests.some(hash => typeof hash !== 'string' || !HASH.test(hash))) throw new Error('Invalid revocation');
    const minimum = object(payload.minimumSequences);
    exact(minimum, [...KINDS]);
    for (const kind of KINDS) positive(minimum[kind]);
    const ids = new Set<string>();
    for (const entry of payload.keys) {
      const key = object(entry);
      exact(key, ['id', 'publicKey', 'kinds', 'notBefore', 'expiresAt']);
      text(key.id, 64);
      if (ids.has(key.id)) throw new Error('Duplicate publishing key');
      ids.add(key.id);
      if (typeof key.publicKey !== 'string' || !/^0x(?:[0-9a-fA-F]{66}|[0-9a-fA-F]{130})$/.test(key.publicKey)) throw new Error('Invalid publishing public key');
      if (!this.restoredTrustPayloads.has(payload)) ethers.SigningKey.computePublicKey(key.publicKey, true);
      if (!Array.isArray(key.kinds) || !key.kinds.length || key.kinds.some(kind => !KINDS.includes(kind))) throw new Error('Invalid publishing role');
      positive(key.notBefore);
      if (payload.schema !== 2 || key.expiresAt !== null) {
        positive(key.expiresAt);
        if (key.expiresAt <= key.notBefore) throw new Error('Invalid publishing key lifetime');
      }
    }
    const root = this.roots.find(key => key.id === wrapper.rootId);
    if (!root || typeof wrapper.signature !== 'string') throw new Error('Unknown trust root');
    verifySignature('trust', payload, wrapper.signature, root.publicKey, this.signatureProofs);
    const digest = metadataDigest(payload);
    if (this.checkpoint && (payload.sequence < this.checkpoint.sequence || (payload.sequence === this.checkpoint.sequence && digest !== this.checkpoint.digest))) throw new Error('Trust rollback or equivocation');
    const clone = freezeMetadata(JSON.parse(canonicalMetadata(input)) as SignedTrust);
    frozenDigests.set(clone, inputDigest);
    frozenDigests.set(clone.payload, digest);
    if (!this.trust || metadataDigest(this.trust) !== inputDigest) this.memo.clear();
    this.trust = clone;
    this.checkpoint = { sequence: payload.sequence, digest };
    return clone;
  }

  verify<T = unknown>(payload: T, evidence: Evidence, kind: MetadataKind, scope: string, now = Date.now()): SignedRecord<T> {
    if (!KINDS.includes(kind)) throw new Error('Unsupported publication kind');
    const trust = this.trust?.payload;
    if (!trust) throw new Error('No authenticated trust policy');
    checkTrustTime(trust, now);
    const envelope = object(evidence);
    exact(envelope, ['statement', 'signature']);
    const statement = envelope.statement as Statement;
    const key = this.validateStatement(statement, kind, scope, now);
    this.validateRecordPayload(kind, scope, payload);
    const digest = metadataDigest(payload);
    if (statement.digest !== digest) throw new Error('Metadata digest revoked, old or mismatched');
    const memoKey = `${metadataDigest(evidence.statement)}:${evidence.signature}`;
    const cached = this.memo.get(memoKey);
    if (cached) return cached as SignedRecord<T>;
    if (typeof envelope.signature !== 'string') throw new Error('Invalid signature');
    verifySignature('record', statement, envelope.signature, key.publicKey, this.signatureProofs);
    let frozenPayload = this.payloads.get(digest);
    if (frozenPayload === undefined) {
      frozenPayload = freezeMetadata(JSON.parse(canonicalMetadata(payload)) as unknown);
      if (frozenPayload && typeof frozenPayload === 'object') frozenDigests.set(frozenPayload, digest);
      this.payloads.set(digest, frozenPayload);
      while (this.payloads.size > 128) this.payloads.delete(this.payloads.keys().next().value!);
    }
    const accepted = Object.freeze({ payload: frozenPayload as T,
      statement: freezeMetadata(JSON.parse(canonicalMetadata(statement)) as Statement), signature: envelope.signature });
    this.rememberRecord(accepted, memoKey);
    return accepted;
  }

  private rememberRecord(record: SignedRecord, memoKey: string): void {
    this.authenticatedRecords.set(record, this.trust!);
    this.memo.set(memoKey, record);
    const { kind, scope, sequence, digest } = record.statement;
    const scopeKey = `${kind}:${scope}`;
    this.heads.delete(scopeKey);
    this.heads.set(scopeKey, { sequence, digest });
    while (this.memo.size > 128) this.memo.delete(this.memo.keys().next().value!);
    while (this.heads.size > 4096) this.heads.delete(this.heads.keys().next().value!);
  }

  private validateStatement(input: Statement, kind: MetadataKind, scope: string, now: number): DelegatedKey {
    const statement = object(input);
    exact(statement, ['schema', 'kind', 'scope', 'keyId', 'sequence', 'issuedAt', 'expiresAt', 'digest']);
    text(statement.scope, 256); text(statement.keyId, 64); positive(statement.sequence);
    return this.assertRecordAuthority(input, kind, scope, now);
  }

  verifyRecord<T>(record: SignedRecord<T>, kind: MetadataKind, scope: string, now = Date.now()): SignedRecord<T> {
    // Only this verifier's immutable, authenticated objects can skip JSON/schema/signature work.
    if (this.authenticatedRecords.get(record) === this.trust && this.trust !== null) {
      this.assertRecordAuthority(record.statement, kind, scope, now);
      return record;
    }
    return this.verify(record.payload, { statement: record.statement, signature: record.signature }, kind, scope, now);
  }

  private assertRecordAuthority(statement: Statement, kind: MetadataKind, scope: string, now: number): DelegatedKey {
    if (!KINDS.includes(kind)) throw new Error('Unsupported publication kind');
    const trust = this.trust?.payload;
    if (!trust) throw new Error('No authenticated trust policy');
    checkTrustTime(trust, now);
    if (statement.schema !== 1 || statement.kind !== kind || statement.scope !== scope) throw new Error('Metadata scope mismatch');
    checkTime(statement.issuedAt, statement.expiresAt, MAX_LIFETIME[kind], now);
    if (trust.revokedDigests.includes(statement.digest) || statement.sequence < trust.minimumSequences[kind]) throw new Error('Metadata digest revoked, old or mismatched');
    const key = trust.keys.find(candidate => candidate.id === statement.keyId && candidate.kinds.includes(kind));
    if (!key || key.notBefore > statement.issuedAt
      || (key.expiresAt !== null && (key.expiresAt < statement.expiresAt || key.expiresAt <= now))) throw new Error('Publishing key not authorized');
    const head = this.heads.get(`${kind}:${scope}`);
    if (head && (statement.sequence < head.sequence || (statement.sequence === head.sequence && head.digest !== statement.digest))) throw new Error('Record rollback or equivocation');
    return key;
  }
}
