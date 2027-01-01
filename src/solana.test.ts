import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';
import { SOLANA_DEVNET, SOLANA_DEVNET_SCOPE, SOLANA_DEVNET_ASSETS, SOLANA_DEVNET_ASSETS_SCOPE,
  SOLANA_MAINNET, SOLANA_MAINNET_SCOPE, SOLANA_MAINNET_ASSETS, SOLANA_MAINNET_ASSETS_SCOPE, isSolanaMainnetConfig,
  ARTWORK_POLICY_SCOPE, solanaTokenScope, isSolanaScope, validateMetadataPayload } from './protocol.ts';
import { importSolanaSources, preparedDigest, validatePublicationCandidates } from './publisher.ts';
import { publicationReport } from './publicationReport.ts';
import { decodePrepared } from './publicationArtifacts.ts';

const revision = 'a'.repeat(40);
const mint = ethers.encodeBase58('0x' + 'ab'.repeat(32));
const info = { id: mint, type: 'SPL', status: 'active', symbol: 'TEST', decimals: 6, name: 'Test',
  verified: true, badge: 'official', default: true, logoUrl: 'https://example.org/not-trusted.png' };
const png = Buffer.from('89504e470d0a1a0a0000000d494844520000004000000040', 'hex');
const network = { ...SOLANA_MAINNET, name: 'Mainnet fixture', rpcUrl: 'https://node.example.org/',
  explorerTxUrl: 'https://explorer.example.org/transactions/{hash}' };
const asset = { ...SOLANA_MAINNET_ASSETS.tokens[0]!, mint, symbol: 'TEST', name: 'Test', cgCoinId: 'fixture-id',
  logoUrl: `https://raw.githubusercontent.com/trustwallet/assets/${revision}/blockchains/solana/assets/${mint}/logo.png` };
const assets = { ...SOLANA_MAINNET_ASSETS, tokens: [asset] };

async function fixture(t: TestContext) {
  const tmp = await fs.realpath(os.tmpdir());
  const root = await fs.mkdtemp(path.join(tmp, 'cipher-solana-'));
  t.after(async () => {
    assert.equal(await fs.realpath(root), root);
    assert.equal(path.dirname(root), tmp);
    await fs.rm(root, { recursive: true, force: true });
  });
  const asset = path.join(root, 'blockchains/solana/assets', mint);
  await fs.mkdir(asset, { recursive: true });
  const write = (value: unknown) => fs.writeFile(path.join(asset, 'info.json'), JSON.stringify(value));
  await write(info);
  const options = { trustWalletDirectory: root, revisions: { curated: 'b'.repeat(40), trustWallet: revision } };
  return { root, asset, write, options };
}

test('only exact SPL identities are imported; badges and unpinned logos never propagate', async t => {
  const { asset, options, write } = await fixture(t);
  const load = () => importSolanaSources(options);
  const devnet = [
    { kind: 'networks', scope: SOLANA_DEVNET_SCOPE, payload: SOLANA_DEVNET },
    { kind: 'networks', scope: SOLANA_DEVNET_ASSETS_SCOPE, payload: SOLANA_DEVNET_ASSETS },
  ];
  const token = { kind: 'token', scope: `solana:v1:mainnet:${mint}`, payload: {
    network: 'mainnet', mint, symbol: 'TEST', name: 'Test', decimals: 6, spam: false, source: 'trustwallet', revision,
  } };
  assert.deepEqual(await load(), [...devnet, token]);
  const logo = path.join(asset, 'logo.png');
  for (const invalid of [Buffer.from('not PNG'), png.subarray(0, 8), Buffer.alloc(256 * 1024 + 1)]) {
    await fs.writeFile(logo, invalid);
    assert.deepEqual(await load(), [...devnet, token]);
  }
  await fs.writeFile(logo, png);
  for (const status of ['active', 'spam', 'abandoned']) {
    await write({ ...info, status });
    assert.deepEqual(await load(), [...devnet, { ...token, payload: { ...token.payload, spam: status === 'spam',
      logoUrl: `https://raw.githubusercontent.com/trustwallet/assets/${revision}/blockchains/solana/assets/${mint}/logo.png` } }]);
  }
  const invalidAsset = path.join(path.dirname(asset), 'not-a-mint');
  await fs.mkdir(invalidAsset);
  await fs.writeFile(path.join(invalidAsset, 'info.json'), JSON.stringify({ ...info, id: 'not-a-mint' }));
  for (const invalid of [{ id: mint.toLowerCase() }, { id: undefined }, { type: 'spl' }, { type: 'ERC20' },
    { status: 'Active' }, { status: ['spam'] }, { status: undefined }, { symbol: ' TEST' }, { symbol: 'A\u200bB' },
    { name: 'bad\nname' }, { name: null }, { decimals: '6' }, { decimals: -1 }, { decimals: 256 }, { decimals: 1.1 }]) {
    await write({ ...info, ...invalid });
    assert.deepEqual(await load(), devnet);
  }
  await assert.rejects(importSolanaSources({ ...options, revisions: { curated: revision, trustWallet: 'main' } }), /pinned/);
  await assert.rejects(importSolanaSources({ revisions: options.revisions }), /pinned/);
});

test('checked-in mainnet source is independently valid and imported in full with no implicit additions', async t => {
  const { options } = await fixture(t);
  const curatedDirectory = fileURLToPath(new URL('../catalog/', import.meta.url));
  const source = JSON.parse(await fs.readFile(path.join(curatedDirectory, 'solana.mainnet.json'), 'utf8'));
  const rows = await importSolanaSources({ ...options, curatedDirectory }, true);
  assert.deepEqual(rows.filter(row => isSolanaMainnetConfig(row.scope)), [
    { kind: 'networks', scope: SOLANA_MAINNET_SCOPE, payload: source.network },
    { kind: 'networks', scope: SOLANA_MAINNET_ASSETS_SCOPE, payload: source.assets },
  ]);
  for (const row of rows) validateMetadataPayload(row.kind, row.scope, row.payload);
});

test('mainnet opt-in needs both curated records and keeps independent pinned SPL and spam evidence', async t => {
  const { root, options, write } = await fixture(t);
  const input = { ...options, curatedDirectory: root };
  const save = (source: unknown) => fs.writeFile(path.join(root, 'solana.mainnet.json'), JSON.stringify(source));
  const load = () => importSolanaSources(input, true);
  await assert.rejects(load(), /ENOENT/);
  await assert.rejects(importSolanaSources(options, true), /pinned curated/);
  await assert.rejects(importSolanaSources({ ...input, revisions: { ...input.revisions, curated: 'main' } }, true), /pinned curated/);
  for (const source of [{ assets }, { network }, { network, assets, defaults: [] },
    { network: { ...network, genesisHash: 'wrong' }, assets }, { network: { ...network, rpcUrl: 'http://node.example.org' }, assets },
    { network, assets: SOLANA_DEVNET_ASSETS }, { network, assets: { ...assets, tokens: [asset, asset] } },
    { network, assets: { ...assets, tokens: [{ ...asset, logoUrl: SOLANA_MAINNET_ASSETS.native.logoUrl }] } }]) {
    await save(source);
    await assert.rejects(load());
  }
  await save({ network, assets });
  await write({ ...info, status: 'spam' });
  const prepared = { schema: 1 as const, sequence: 1, issuedAt: 1, expiresAt: 2, sources: [], records: await load() };
  assert.deepEqual(prepared.records.find(row => row.scope === solanaTokenScope(mint))?.payload, {
    network: 'mainnet', mint, symbol: 'TEST', name: 'Test', decimals: 6, spam: true, source: 'trustwallet', revision,
  });
  const report = publicationReport(prepared);
  assert.deepEqual(report.spamConflicts, [solanaTokenScope(mint)]);
  assert.match(report.notes.join(' '), /curated mints: 1; defaults: 1; verified: 1/);
  await save({ network, assets: { ...assets, tokens: [] } });
  const changed = { ...prepared, records: await load() };
  assert.notEqual(preparedDigest(changed), preparedDigest(prepared));
  assert.deepEqual(changed.records.filter(row => row.kind === 'token'), prepared.records.filter(row => row.kind === 'token'));
  assert.deepEqual(publicationReport(changed).spamConflicts, []);
  assert.match(publicationReport(changed).notes.join(' '), /curated mints: 0; defaults: 0; verified: 0/);
});

test('Devnet market references are optional for old catalogs and restricted to valid verified assets', () => {
  const validate = (payload: unknown) => validateMetadataPayload('networks', SOLANA_DEVNET_ASSETS_SCOPE, payload);
  const { native, tokens } = SOLANA_DEVNET_ASSETS;
  assert.equal(native.cgCoinId, 'solana');
  assert.equal(tokens[0]!.cgCoinId, 'usd-coin');
  validate(SOLANA_DEVNET_ASSETS);

  const legacy = structuredClone(SOLANA_DEVNET_ASSETS);
  delete legacy.native.cgCoinId;
  for (const asset of legacy.tokens) delete asset.cgCoinId;
  validate(legacy);
  assert.ok(!Object.hasOwn(legacy.native, 'cgCoinId') && !Object.hasOwn(legacy.tokens[0]!, 'cgCoinId'));

  assert.throws(() => validate({ ...legacy, native: { ...native, cgCoinId: 'other' } }), /Invalid Solana Devnet native asset/);
  for (const change of [{ cgCoinId: '' }, { cgCoinId: 'other,coin' }, { cgCoinId: null },
    { isDefault: false, isVerified: false }]) {
    assert.throws(() => validate({ ...legacy, tokens: [{ ...tokens[0], ...change }] }), /Invalid Solana market reference/);
  }
});

test('local prepare requires an explicit flag and binds Solana rows in the flat snapshot', async t => {
  const { root, options } = await fixture(t);
  await fs.mkdir(path.join(root, 'dapps'));
  const artwork = { version: 1, rules: [] };
  await fs.writeFile(path.join(root, 'artwork-policy.json'), JSON.stringify(artwork));
  const config = { ...options, curatedDirectory: root, sequence: 1, issuedAt: 1, expiresAt: 2, domains: { patterns: [] },
    networks: { '1': { name: 'Fixture', nativeSymbol: 'ETH', rpcUrl: 'https://rpc.example.com', isTestnet: false,
      appContracts: { chatGCAddress: null, cipherDataGcAddress: null, memoGcAddress: null } } } };
  await fs.writeFile(path.join(root, 'config.json'), JSON.stringify(config));
  const cli = fileURLToPath(new URL('./cli.ts', import.meta.url));
  const run = (flags: string[], github = false) => execFileSync(process.execPath, [cli, 'prepare', 'config.json', 'out.json', ...flags],
    { cwd: root, encoding: 'utf8', env: { GITHUB_ACTIONS: String(github) }, stdio: 'pipe' });
  const snapshot = async () => decodePrepared(JSON.parse(await fs.readFile(path.join(root, 'out.json'), 'utf8')));
  run([]);
  const legacy = await snapshot();
  assert.deepEqual(legacy.records.find(row => row.scope === ARTWORK_POLICY_SCOPE)?.payload, artwork);
  assert.ok(!legacy.records.some(row => isSolanaScope(row.scope)));
  const result = JSON.parse(run(['--solana-v1']));
  const mixed = await snapshot();
  assert.equal(result.approvedDigest, preparedDigest(mixed));
  assert.deepEqual(mixed.records.filter(row => !isSolanaScope(row.scope)), legacy.records);
  assert.deepEqual(mixed.records.filter(row => isSolanaScope(row.scope)).map(row => row.scope),
    [SOLANA_DEVNET_SCOPE, SOLANA_DEVNET_ASSETS_SCOPE, solanaTokenScope(mint)]);
  assert.deepEqual(mixed.records.find(row => row.scope === SOLANA_DEVNET_ASSETS_SCOPE)?.payload, SOLANA_DEVNET_ASSETS);
  const flags = ['--solana-v1', '--solana-mainnet-v1'];
  await fs.writeFile(path.join(root, 'solana.mainnet.json'), JSON.stringify({ network, assets }));
  const mainnet = JSON.parse(run(flags));
  const expanded = await snapshot();
  assert.equal(mainnet.approvedDigest, preparedDigest(expanded));
  assert.notEqual(mainnet.approvedDigest, result.approvedDigest);
  assert.deepEqual(expanded.records.filter(row => !isSolanaMainnetConfig(row.scope)), mixed.records);
  assert.deepEqual(expanded.records.filter(row => isSolanaMainnetConfig(row.scope)), [
    { kind: 'networks', scope: SOLANA_MAINNET_SCOPE, payload: network },
    { kind: 'networks', scope: SOLANA_MAINNET_ASSETS_SCOPE, payload: assets },
  ]);
  validatePublicationCandidates(expanded.records);
  for (const scope of [SOLANA_MAINNET_SCOPE, SOLANA_MAINNET_ASSETS_SCOPE]) {
    assert.throws(() => validatePublicationCandidates(expanded.records.filter(row => row.scope !== scope)), /Incomplete Solana mainnet/);
  }
  assert.throws(() => decodePrepared({ ...mixed, solanaMainnetV1: [] }), /single bounded/);
  assert.throws(() => run(['--solana-mainnet-v1']), /local prepare only/);
  assert.throws(() => run(flags, true), /local prepare only/);
  assert.throws(() => run(['--solana-v1'], true), /local prepare only/);
  assert.throws(() => run(['--jupiter-verified']), /local prepare only/);
  assert.throws(() => run([...flags, '--jupiter-verified'], true), /local prepare only/);
  assert.throws(() => run(['--solana-v2']), /Unknown option/);
});
