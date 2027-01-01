import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { ethers } from 'ethers';
import { metadataDigest, signatureDigest, SOLANA_DEVNET, SOLANA_DEVNET_SCOPE, SOLANA_DEVNET_ASSETS, SOLANA_DEVNET_ASSETS_SCOPE,
  SOLANA_MAINNET, SOLANA_MAINNET_SCOPE, SOLANA_MAINNET_ASSETS, SOLANA_MAINNET_ASSETS_SCOPE,
  ARTWORK_POLICY_SCOPE, solanaTokenScope, type MetadataKind, type TrustPayload } from './protocol.ts';
import { artifactJson, encodeSignedPart, decodeSignedPart, decodePrepared, MAX_PUBLICATION_RECORDS } from './publicationArtifacts.ts';
import { publicationReport, renderPublicationReview } from './publicationReport.ts';
import { signTrust, signPublication, preparedDigest, compactPublication, type PreparedPublication } from './publisher.ts';
import { verifyPrevious, finalizePublication, catalogDigest, prepareSolanaChanges } from './publicationLifecycle.ts';
import { emptyConfigurationFixture } from './configurationFixtures.ts';
import { positionPolicyWithdrawals } from './positionPolicyDescriptors.ts';
import { checkJupiterCoverage } from './jupiter.ts';
import { assertApprovedTrust, assertUpstreamSnapshot, publicationPath } from './publicationApproval.ts';

const root = new ethers.SigningKey('0x' + '11'.repeat(32));
const key = new ethers.SigningKey('0x' + '22'.repeat(32));
const configurationKey = new ethers.SigningKey('0x' + '44'.repeat(32));
const roots = [{ id: 'root', publicKey: root.compressedPublicKey }];
const now = Date.now();
const payload = { chainId: 1, address: '0x' + '33'.repeat(20), symbol: 'T', decimals: 6 };
const policy: TrustPayload = { schema: 2, sequence: 1, issuedAt: now - 1000, expiresAt: null,
  keys: [{ id: 'token', publicKey: key.compressedPublicKey, kinds: ['token'], notBefore: now - 2000, expiresAt: null },
    { id: 'configuration', publicKey: configurationKey.compressedPublicKey, kinds: ['networks', 'domains', 'classification'], notBefore: now - 2000, expiresAt: null }], revokedDigests: [],
  minimumSequences: { token: 1, asset: 1, descriptor: 1, networks: 1, domains: 1, classification: 1 } };
const trust = (p = policy) => signTrust(p, 'root', root.privateKey);
const prepared: PreparedPublication = { schema: 1, sequence: 2, issuedAt: now, expiresAt: now + 60000,
  sources: [{ name: 'fixture', revision: 'a'.repeat(40) }], records: [{ kind: 'token', scope: `1:${payload.address}`, payload }, ...emptyConfigurationFixture(),
    { kind: 'networks', scope: ARTWORK_POLICY_SCOPE, payload: { version: 1, rules: [] } }] };
const publication = () => signPublication(prepared, preparedDigest(prepared), trust(), roots, { token: key.privateKey, configuration: configurationKey.privateKey });
const previous = () => verifyPrevious(compactPublication(publication()), roots, now);

const mint = ethers.encodeBase58('0x' + 'ab'.repeat(32));
const spl = { network: 'mainnet', mint, symbol: 'TEST', decimals: 6, spam: true, source: 'trustwallet', revision: 'a'.repeat(40) };
const solana = [
  { kind: 'networks' as const, scope: SOLANA_DEVNET_SCOPE, payload: SOLANA_DEVNET },
  { kind: 'token' as const, scope: solanaTokenScope(mint), payload: spl },
];
const mixed: PreparedPublication = { ...prepared, records: [...prepared.records, ...solana] };
const signingKeys = { token: key.privateKey, configuration: configurationKey.privateKey };
const publishMixed = (snapshot = mixed) => compactPublication(signPublication(snapshot, preparedDigest(snapshot), trust(), roots, signingKeys));

const local = 'b'.repeat(40);
const sources = [{ name: 'curated', revision: local }, { name: 'trustWallet', revision: spl.revision },
  { name: 'registry', revision: 'c'.repeat(40) }];
const anchored = { ...prepared, sources, records: [
  { ...prepared.records[0]!, payload: { ...payload, source: 'ciphertrade', revision: local } },
  ...prepared.records.slice(1),
] };

test('only signed local revisions enable automatic updates; schedules never supersede local work', () => {
  const baseline = verifyPrevious(publishMixed(anchored), roots, now);
  const input = { previous: baseline, revision: local, changed: true, scheduled: true, enabled: true, requestFeed: false };
  assert.equal(publicationPath(input), 'upstream');
  assert.equal(publicationPath({ ...input, scheduled: false }), 'upstream');
  assert.equal(publicationPath({ ...input, changed: false }), 'unchanged');
  for (const change of [{ previous: null }, { previous: previous() }, { revision: 'd'.repeat(40) },
    { revision: 'd'.repeat(40), changed: false }, { enabled: false }, { requestFeed: true }]) {
    assert.equal(publicationPath({ ...input, ...change }), 'deferred');
    assert.equal(publicationPath({ ...input, ...change, scheduled: false }), 'review');
  }
});

test('upstream updates and renewals preserve the local approval anchor and bind the actual snapshot', () => {
  const baseline = verifyPrevious(publishMixed(anchored), roots, now);
  const address = '0x' + '99'.repeat(20);
  const refresh: PreparedPublication = { ...anchored, baseDigest: baseline.contentDigest, records: [
    ...anchored.records, { kind: 'token', scope: '1:' + address, payload: { ...payload, address,
      source: 'trustwallet', revision: spl.revision, spam: false } },
  ] };
  const options = { previous: baseline, roots, trust: trust(), now };
  const renewed = finalizePublication({ ...options, mode: 'renewal' });
  const latest = verifyPrevious(publishMixed(renewed), roots, now);
  assertUpstreamSnapshot(refresh, latest, local, trust());
  const accepted = finalizePublication({ ...options, previous: latest, mode: 'changes',
    reviewed: refresh, approvedDigest: preparedDigest(refresh) });
  const published = verifyPrevious(publishMixed(accepted), roots, now);
  const removal = { ...anchored, baseDigest: published.contentDigest };
  assertUpstreamSnapshot(removal, published, local, trust());
  assert.throws(() => assertUpstreamSnapshot(refresh, published, local, trust()), /base/);
  assert.throws(() => assertUpstreamSnapshot(refresh, baseline, 'd'.repeat(40), trust()), /base/);
  const pendingTrust = trust({ ...policy, sequence: 2 });
  assertApprovedTrust(latest, trust());
  assert.throws(() => assertApprovedTrust(latest, pendingTrust), /Trust policy/);
  assert.throws(() => assertUpstreamSnapshot(refresh, baseline, local, pendingTrust), /Trust policy/);
  assert.throws(() => assertUpstreamSnapshot({ ...refresh, sources: [...sources, sources[0]!] }, baseline, local, trust()), /sources/);
  assert.throws(() => assertUpstreamSnapshot({ ...refresh, sources: sources.map(s => s.name === 'trustWallet'
    ? { ...s, revision: 'e'.repeat(40) } : s) }, baseline, local, trust()), /revision/);
});

test('external display and spam updates cannot grant local authority or remove protected records', () => {
  const baseline = verifyPrevious(publishMixed(anchored), roots, now);
  const check = (records: PreparedPublication['records']) => assertUpstreamSnapshot({
    ...anchored, records, baseDigest: baseline.contentDigest,
  }, baseline, local, trust());
  const app = { kind: 'domains' as const, scope: 'dapp:example.org',
    payload: { source: 'trustwallet', revision: spl.revision, verified: false } };
  check([...anchored.records, app, { kind: 'descriptor', scope: '1:' + payload.address + ':0x12345678', payload: {} }]);
  const logo = { kind: 'asset' as const, scope: '1:' + '0x' + '99'.repeat(20),
    payload: { chainId: 1, address: '0x' + '99'.repeat(20), source: 'ciphertrade', revision: local, logoUrl: 'https://example.org/logo.png' } };
  check([...anchored.records, logo]);
  assert.throws(() => check([...anchored.records, { ...logo, payload: { ...logo.payload, revision: 'e'.repeat(40) } }]), /local record revision/);
  check(anchored.records.map(row => row.kind !== 'token' ? row
    : { ...row, payload: { ...row.payload as object, spam: true, logoUrl: 'https://example.org/logo.png' } }));
  for (const extra of [
    { ...app, payload: { ...app.payload, verified: true } },
    { kind: 'descriptor' as const, scope: 'position-actions:v1:1', payload: {} },
    { kind: 'classification' as const, scope: '1:' + payload.address, payload: {} },
    { kind: 'networks' as const, scope: 'new-network', payload: {} },
  ]) assert.throws(() => check([...anchored.records, extra]), /requires review/);
  assert.throws(() => check(anchored.records.filter(row => row.scope !== 'domains')), /Missing/);
  assert.throws(() => check(anchored.records.map(row => row.scope === 'chains' ? { ...row, payload: {} } : row)), /requires review/);
  assert.throws(() => check([...anchored.records, solana[1]!]), /Solana feed/);
});

test('only explicit review adds Solana feeds; routine updates follow the authenticated release', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'solana-review-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const config = { curatedDirectory: root, trustWalletDirectory: root,
    revisions: { curated: 'b'.repeat(40), trustWallet: spl.revision } };
  const snapshot = (base: ReturnType<typeof previous> | null) => ({
    ...prepared, baseDigest: base?.contentDigest ?? null, records: [...prepared.records],
    sources: Object.entries(config.revisions).map(([name, revision]) => ({ name, revision })),
  });
  const legacy = previous();
  for (const base of [legacy, null]) {
    const batch = snapshot(base);
    await prepareSolanaChanges(batch, base, config, false);
    assert.deepEqual(batch, snapshot(base));
  }
  const asset = path.join(root, 'blockchains/solana/assets', mint);
  await fs.mkdir(asset, { recursive: true });
  const info = path.join(asset, 'info.json');
  const token = { type: 'SPL', id: mint, symbol: 'TEST', decimals: 6, status: 'active' };
  await fs.writeFile(info, JSON.stringify(token));
  const partial = verifyPrevious(publishMixed(), roots, now);
  const older = snapshot(partial);
  await prepareSolanaChanges(older, partial, config, false);
  assert.deepEqual(older.records.filter(row => row.scope.startsWith('solana:')).map(row => row.scope),
    [SOLANA_DEVNET_SCOPE, solanaTokenScope(mint)]);
  await assert.rejects(prepareSolanaChanges(snapshot(legacy), legacy, config, true), /ENOENT/);
  await fs.writeFile(path.join(root, 'solana.mainnet.json'), JSON.stringify({
    network: SOLANA_MAINNET, assets: SOLANA_MAINNET_ASSETS,
  }));
  const reviewed = snapshot(legacy);
  await prepareSolanaChanges(reviewed, legacy, config, true);
  const approvedDigest = preparedDigest(reviewed);
  assert.notEqual(approvedDigest, preparedDigest(snapshot(legacy)));
  const options = { roots, trust: trust(), now };
  const next = finalizePublication({ ...options, mode: 'changes', previous: legacy, reviewed, approvedDigest });
  const active = verifyPrevious(publishMixed(next), roots, now);
  const unchanged = snapshot(active);
  await prepareSolanaChanges(unchanged, active, config, false);
  assert.deepEqual(unchanged.records, reviewed.records);
  assert.deepEqual(publicationReport(unchanged, active).changed, []);
  await fs.writeFile(info, JSON.stringify({ ...token, status: 'spam' }));
  const updated = snapshot(active);
  await prepareSolanaChanges(updated, active, config, false);
  const report = publicationReport(updated, active);
  assert.deepEqual(report.changed, ['token:' + solanaTokenScope(mint)]);
  assert.deepEqual(report.removed, []);
  assert.throws(() => finalizePublication({ ...options, mode: 'changes', previous: active,
    reviewed: updated, approvedDigest }), /Reviewed snapshot changed/);
  await assert.rejects(prepareSolanaChanges(snapshot(active), active,
    { ...config, revisions: { ...config.revisions, trustWallet: 'c'.repeat(40) } }, false), /source revision/);
  await fs.unlink(info);
  await assert.rejects(prepareSolanaChanges(snapshot(active), active, config, false), /token feed/);
  const renewal = finalizePublication({ ...options, mode: 'renewal', previous: active });
  assert.equal(verifyPrevious(publishMixed(renewal), roots, now).contentDigest, active.contentDigest);
});

test('Jupiter activation is separately reviewed, follows signed content and never refetches on renewal', async t => {
  const tmp = await fs.realpath(os.tmpdir());
  const dir = await fs.mkdtemp(path.join(tmp, 'jupiter-review-'));
  t.after(async () => {
    assert.equal(await fs.realpath(dir), dir);
    assert.equal(path.dirname(dir), tmp);
    await fs.rm(dir, { recursive: true, force: true });
  });
  const config = { curatedDirectory: dir, trustWalletDirectory: dir,
    revisions: { curated: 'b'.repeat(40), trustWallet: spl.revision } };
  const asset = path.join(dir, 'blockchains/solana/assets', mint);
  await fs.mkdir(asset, { recursive: true });
  await fs.writeFile(path.join(asset, 'info.json'), JSON.stringify({ type: 'SPL', id: mint, symbol: 'TW', decimals: 6, status: 'active' }));
  await fs.writeFile(path.join(dir, 'solana.mainnet.json'), JSON.stringify({ network: SOLANA_MAINNET, assets: SOLANA_MAINNET_ASSETS }));
  const batch = (base: ReturnType<typeof previous>): PreparedPublication => ({
    ...anchored, records: [...anchored.records], baseDigest: base.contentDigest, sources: [...sources],
  });
  const feed = Array.from({ length: 3000 }, (_, i) => ({ id: i ? ethers.encodeBase58(ethers.toBeHex(i, 32)) : mint,
    symbol: 'JUPITER', decimals: 6, tokenProgram: SOLANA_MAINNET_ASSETS.tokens[0]!.program, isVerified: true, tags: ['verified'] }));
  let requests = 0;
  const request = async () => { requests++; return Response.json(feed); };
  const old = previous();
  await assert.rejects(prepareSolanaChanges(batch(old), old, config, false, true, request), /include_solana_v1/);
  const initial = batch(old);
  await prepareSolanaChanges(initial, old, config, true, false, request);
  const twOnly = verifyPrevious(publishMixed(initial), roots, now);
  await prepareSolanaChanges(batch(twOnly), twOnly, config, false, false, request);
  assert.equal(requests, 0);
  const reviewed = batch(twOnly);
  await prepareSolanaChanges(reviewed, twOnly, config, false, true, request);
  assert.equal(requests, 1);
  assert.match(publicationReport(reviewed, twOnly).notes.join(' '), /First Jupiter publication/);
  const options = { roots, trust: trust(), now };
  const approve = (candidate: PreparedPublication, base = twOnly) => finalizePublication({
    ...options, mode: 'changes', previous: base, reviewed: candidate, approvedDigest: preparedDigest(candidate),
  });
  const approved = approve(reviewed);
  assert.throws(() => assertUpstreamSnapshot(reviewed, twOnly, local, trust()), /sources/);
  assert.throws(() => approve({ ...reviewed, sources: initial.sources }), /Jupiter source/);
  const tampered = structuredClone(reviewed);
  const changed = tampered.records.find(row => row.scope === solanaTokenScope(mint))!;
  changed.payload = { ...changed.payload as object, symbol: 'ALTERED' };
  assert.throws(() => approve(tampered), /Jupiter revision/);
  // Sign one representative overlap, not thousands of independent test proofs.
  const sample = { ...approved, records: approved.records.filter(row => row.kind !== 'token'
    || !row.scope.startsWith('solana:') || row.scope === solanaTokenScope(mint)) };
  const wire = publishMixed(sample);
  assert.equal(wire.solanaV1?.find(row => row.statement.kind === 'token')?.statement.keyId, 'token');
  const active = verifyPrevious(wire, roots, now);
  const refresh = batch(active);
  await prepareSolanaChanges(refresh, active, config, false, false, request);
  assertUpstreamSnapshot(refresh, active, local, trust());
  assert.deepEqual(refresh.records, reviewed.records);
  assert.deepEqual(refresh.sources, reviewed.sources);
  assert.equal(requests, 2);
  const good = structuredClone(refresh);
  await prepareSolanaChanges(refresh, active, config, false, false, request);
  assert.deepEqual(refresh, good);
  await assert.rejects(prepareSolanaChanges(refresh, active, config, false, false, async () => Response.json([])), /Incomplete/);
  assert.deepEqual(refresh, good);
  assert.throws(() => approve({ ...initial, baseDigest: active.contentDigest }, active), /Excessive Jupiter removals/);
  const renewal = finalizePublication({ ...options, mode: 'renewal', previous: active });
  assert.equal(verifyPrevious(publishMixed(renewal), roots, now).contentDigest, active.contentDigest);
  assert.equal(checkJupiterCoverage(renewal.records, active.records), checkJupiterCoverage(sample.records, []));
  assert.equal(requests, 3);
});

test('Solana additions, scoped signing, final partition and renewal bind the same flat catalog', () => {
  const legacy = compactPublication(publication());
  assert.ok(!Object.hasOwn(legacy, 'solanaV1'));
  const old = verifyPrevious(legacy, roots, now);
  const reviewed = { ...mixed, baseDigest: old.contentDigest };
  const approvedDigest = preparedDigest(reviewed);
  const report = publicationReport(reviewed, old);
  assert.deepEqual(report.added, solana.map(row => `${row.kind}:${row.scope}`));
  assert.match(renderPublicationReview(report, approvedDigest, true), /Solana v1: devnet included; mainnet tokens: 1/);
  const options = { roots, trust: trust(), now };
  const next = finalizePublication({ ...options, mode: 'changes', previous: old, reviewed, approvedDigest });
  const parts = [['token'], ['networks', 'domains']].map(kinds => {
    const signed = signPublication(next, preparedDigest(next), options.trust, roots, signingKeys, kinds as MetadataKind[]);
    return decodeSignedPart(JSON.parse(artifactJson(encodeSignedPart(signed))));
  });
  const wire = compactPublication({ ...parts[0]!, records: parts.flatMap(part => part.records) });
  assert.deepEqual(wire.records.map(row => row.statement.scope), legacy.records.map(row => row.statement.scope));
  assert.deepEqual(wire.solanaV1?.map(row => [row.statement.scope, row.statement.keyId, row.statement.sequence, row.payload]),
    [[solanaTokenScope(mint), 'token', next.sequence, spl], [SOLANA_DEVNET_SCOPE, 'configuration', next.sequence, SOLANA_DEVNET]]);
  const baseline = verifyPrevious(JSON.parse(artifactJson(wire)), roots, now + 31 * 86400000);
  assert.equal(baseline.contentDigest, catalogDigest(next.records));
  assert.notEqual(baseline.contentDigest, old.contentDigest);
  const renewed = finalizePublication({ ...options, mode: 'renewal', previous: baseline, now: now + 1 });
  assert.equal(verifyPrevious(publishMixed(renewed), roots, now).contentDigest, baseline.contentDigest);
  assert.deepEqual(publicationReport(renewed, baseline).changed, []);
  const changed = { ...mixed, baseDigest: baseline.contentDigest,
    records: [...mixed.records.slice(0, -1), { ...solana[1]!, payload: { ...spl, spam: false } }] };
  assert.deepEqual(publicationReport(changed, baseline).changes[0]?.fields, [{ path: '/spam', before: true, after: false }]);
  assert.throws(() => signPublication(changed, preparedDigest(renewed), options.trust, roots, signingKeys), /approved digest/);
  const update = finalizePublication({ ...options, mode: 'changes', previous: baseline, reviewed: changed, approvedDigest: preparedDigest(changed) });
  assert.equal(verifyPrevious(publishMixed(update), roots, now).contentDigest, catalogDigest(changed.records));
  for (const remaining of [[], [solana[0]!], [solana[1]!]]) {
    const dropped = { ...prepared, baseDigest: baseline.contentDigest, records: [...prepared.records, ...remaining] };
    assert.equal(publicationReport(dropped, baseline).removed.length, 2 - remaining.length);
    assert.throws(() => finalizePublication({ ...options, mode: 'changes', previous: baseline, reviewed: dropped,
      approvedDigest: preparedDigest(dropped) }), /Solana coverage/);
  }
  const revoked = trust({ ...policy, sequence: 2, revokedDigests: [metadataDigest(spl)] });
  assert.throws(() => finalizePublication({ ...options, mode: 'renewal', previous: baseline, trust: revoked }), /no longer authorized/);
});

test('mainnet changes preserve separate v1 sections and renew the authenticated catalog, not new defaults', () => {
  const pair = [
    { kind: 'networks' as const, scope: SOLANA_MAINNET_SCOPE, payload: SOLANA_MAINNET },
    { kind: 'networks' as const, scope: SOLANA_MAINNET_ASSETS_SCOPE, payload: SOLANA_MAINNET_ASSETS },
  ];
  const old = publishMixed({ ...mixed, records: [...mixed.records, ...pair] });
  const previous = verifyPrevious(old, roots, now);
  const options = { roots, trust: trust(), now, previous };
  const network = { ...SOLANA_MAINNET, rpcUrl: 'https://node.example.org', name: 'Updated Solana' };
  const assets = { ...SOLANA_MAINNET_ASSETS, tokens: [] };
  const reviewed = { ...mixed, baseDigest: previous.contentDigest, records: [...mixed.records,
    { ...pair[0]!, payload: network }, { ...pair[1]!, payload: assets }] };
  const approvedDigest = preparedDigest(reviewed);
  const report = publicationReport(reviewed, previous);
  assert.deepEqual(report.changed, pair.map(row => 'networks:' + row.scope));
  assert.match(report.notes.join(' '), /curated mints: 0; defaults: 0; verified: 0/);
  const next = finalizePublication({ ...options, mode: 'changes', reviewed, approvedDigest });
  const wire = publishMixed(next);
  assert.deepEqual(wire.records.map(row => row.statement.scope), old.records.map(row => row.statement.scope));
  assert.deepEqual(wire.solanaV1?.map(row => row.payload), old.solanaV1?.map(row => row.payload));
  assert.deepEqual(wire.solanaMainnetV1?.map(row => row.payload), [network, assets]);
  const baseline = verifyPrevious(JSON.parse(artifactJson(wire)), roots, now);
  const renewed = finalizePublication({ ...options, mode: 'renewal', previous: baseline, now: now + 1 });
  assert.equal(verifyPrevious(publishMixed(renewed), roots, now).contentDigest, baseline.contentDigest);
  const dropped = { ...mixed, baseDigest: baseline.contentDigest };
  assert.throws(() => finalizePublication({ ...options, mode: 'changes', previous: baseline, reviewed: dropped,
    approvedDigest: preparedDigest(dropped) }), /Solana coverage/);
  assert.throws(() => verifyPrevious({ ...wire, solanaMainnetV1: old.solanaMainnetV1 }, roots, now), /Invalid Solana mainnet/);
  assert.throws(() => verifyPrevious({ ...wire, solanaMainnetV1: wire.solanaMainnetV1!.map(row =>
    row.statement.scope === SOLANA_MAINNET_SCOPE ? { ...row, payload: SOLANA_MAINNET } : row) }, roots, now), /mismatched/);
});

test('Devnet assets upgrade a v1 publication without changing legacy renewal or allowing a later downgrade', () => {
  const previous = verifyPrevious(publishMixed(), roots, now);
  const options = { roots, trust: trust(), now, previous };
  assert.equal(catalogDigest(finalizePublication({ ...options, mode: 'renewal' }).records), catalogDigest(mixed.records));
  const assets = { kind: 'networks' as const, scope: SOLANA_DEVNET_ASSETS_SCOPE, payload: SOLANA_DEVNET_ASSETS };
  const reviewed = { ...mixed, baseDigest: previous.contentDigest, records: [...mixed.records, assets] };
  const approvedDigest = preparedDigest(reviewed);
  const report = publicationReport(reviewed, previous);
  assert.deepEqual(report.additions, [{ id: 'networks:solana:v1:devnet:assets', after: SOLANA_DEVNET_ASSETS }]);
  assert.match(renderPublicationReview(report, approvedDigest, true), /devnet assets: included; devnet tokens: 1/);
  const next = finalizePublication({ ...options, mode: 'changes', reviewed, approvedDigest });
  const wire = publishMixed(next);
  assert.ok(wire.records.every(row => row.statement.scope !== assets.scope));
  const catalog = wire.solanaV1!.find(row => row.statement.scope === assets.scope)!;
  assert.equal(catalog.statement.kind, 'networks');
  assert.equal(catalog.statement.keyId, 'configuration');
  assert.equal(catalog.statement.sequence, next.sequence);
  assert.deepEqual(catalog.payload, assets.payload);
  const baseline = verifyPrevious(JSON.parse(artifactJson(wire)), roots, now);
  const renewed = finalizePublication({ ...options, mode: 'renewal', previous: baseline, now: now + 1 });
  assert.equal(verifyPrevious(publishMixed(renewed), roots, now).contentDigest, catalogDigest(next.records));
  const dropped = { ...mixed, baseDigest: baseline.contentDigest };
  assert.deepEqual(publicationReport(dropped, baseline).removed, ['networks:' + assets.scope]);
  assert.throws(() => finalizePublication({ ...options, mode: 'changes', previous: baseline, reviewed: dropped,
    approvedDigest: preparedDigest(dropped) }), /Solana coverage/);
  assert.throws(() => publishMixed({ ...prepared, records: [...prepared.records, assets] }), /Missing Solana Devnet network/);
  assert.throws(() => verifyPrevious({ ...wire, solanaV1: [catalog] }, roots, now), /Missing Solana Devnet network/);
  const other = new ethers.SigningKey('0x' + '77'.repeat(32));
  const extended = trust({ ...policy, keys: [...policy.keys, { ...policy.keys[1]!, id: 'alternate', publicKey: other.compressedPublicKey }] });
  const alternate = <T extends typeof catalog | (typeof wire.records)[number]>(row: T) => {
    const statement = { ...row.statement, keyId: 'alternate' };
    return { ...row, statement, signature: other.sign(signatureDigest('record', statement)).compactSerialized };
  };
  // An unrelated legacy networks proof from this key must not authorize the catalog.
  const records = wire.records.map(row => row.statement.scope === 'tokens:1' ? alternate(row) : row);
  const solanaV1 = wire.solanaV1!.map(row => row === catalog ? alternate(row) : row);
  assert.throws(() => verifyPrevious({ ...wire, records, solanaV1, trust: extended }, roots, now), /signer or sequence/);
});

test('Solana payloads cannot change identity, source, pinned logo, badge policy or devnet configuration', () => {
  const token = solana[1]!;
  const logo = `https://raw.githubusercontent.com/trustwallet/assets/${spl.revision}/blockchains/solana/assets/${mint}/logo.png`;
  for (const row of [
    { ...solana[0]!, payload: { ...SOLANA_DEVNET, rpcUrl: 'https://other.example.com' } },
    { ...token, kind: 'classification' as const }, { ...token, scope: 'solana:v2:mainnet:' + mint },
    ...[{ mint: mint.toLowerCase() }, { network: 'devnet' }, { verified: true }, { badge: 'official' }, { source: 'ciphertrade' },
      { spam: 'false' }, { logoUrl: logo + '?v=1' }, { logoUrl: logo.replace(spl.revision, 'b'.repeat(40)) },
      { logoUrl: logo.replace(mint, mint.toLowerCase()) }].map(fields => ({ ...token, payload: { ...spl, ...fields } })),
  ]) {
    const invalid = { ...prepared, records: [...prepared.records, row] };
    assert.throws(() => publishMixed(invalid));
  }
});

test('Solana wire validation rejects misplaced, detached, oversized and mismatched proofs', () => {
  const wire = publishMixed();
  const [devnet, token] = wire.solanaV1!;
  const invalid = (solanaV1: unknown) => assert.throws(() => verifyPrevious({ ...wire, solanaV1 } as typeof wire, roots, now));
  for (const rows of [null, {}, [wire.records[0]], [devnet, devnet], [{ ...token, payloadRef: token!.statement.digest }],
    [{ ...token, payload: { ...spl, decimals: 9 } }], [{ ...token, signature: devnet!.signature }]]) invalid(rows);
  assert.throws(() => verifyPrevious({ ...wire, records: [...wire.records, token!] }, roots, now), /Misplaced/);
  assert.throws(() => verifyPrevious({ ...wire, solanaV1: Array(MAX_PUBLICATION_RECORDS).fill(token) }, roots, now), /Invalid previous/);
  assert.throws(() => decodePrepared({ ...prepared, solanaV1: solana }), /single bounded/);
  assert.throws(() => decodeSignedPart(wire), /single bounded/);
  const other = new ethers.SigningKey('0x' + '77'.repeat(32));
  const extended = trust({ ...policy, keys: [...policy.keys, { ...policy.keys[0]!, id: 'alternate', publicKey: other.compressedPublicKey }] });
  for (const [signer, changes] of [[other, { keyId: 'alternate' }], [key, { sequence: prepared.sequence + 1 }]] as const) {
    const statement = { ...token!.statement, ...changes };
    const signed = { ...token!, statement, signature: signer.sign(signatureDigest('record', statement)).compactSerialized };
    assert.throws(() => verifyPrevious({ ...wire, trust: extended, solanaV1: [devnet!, signed] }, roots, now), /signer or sequence/);
  }
});

function legacyPublication() {
  const sign = (kind: MetadataKind, scope: string, payload: unknown) => {
    const statement = { schema: 1 as const, kind, scope, keyId: 'configuration', sequence: 2,
      issuedAt: now, expiresAt: now + 60000, digest: metadataDigest(payload) };
    return { payload, statement, signature: configurationKey.sign(signatureDigest('record', statement)).compactSerialized };
  };
  return { ...publication(), records: [publication().records[0]!,
    sign('networks', 'chains', { '1': { name: 'Ethereum', nativeSymbol: 'ETH', rpcUrl: 'https://rpc.example.com', supportsSwap: true } }),
    sign('domains', 'domains', { origins: [] }),
  ] };
}

test('old signed configuration authenticates change-review history but cannot become active or renew', () => {
  const old = verifyPrevious(legacyPublication(), roots, now);
  assert.equal(old.sequence, 2);
  assert.throws(() => finalizePublication({ mode: 'renewal', previous: old, roots, trust: trust(), now }), /Incomplete|metadata format/);
  const reviewed = { ...prepared, baseDigest: old.contentDigest };
  const next = finalizePublication({ mode: 'changes', previous: old, reviewed, approvedDigest: preparedDigest(reviewed), roots, trust: trust(), now });
  const published = signPublication(next, preparedDigest(next), trust(), roots, { token: key.privateKey, configuration: configurationKey.privateKey });
  assert.ok(verifyPrevious(compactPublication(published), roots, now).sequence > old.sequence);
});

test('historical config still rejects modified payloads, forged proofs, wrong roles and mixed schemas', () => {
  const old = legacyPublication();
  for (const mutate of [
    (p: ReturnType<typeof legacyPublication>) => { p.records[1]!.payload = { '1': { name: 'Forged', nativeSymbol: 'ETH', rpcUrl: 'https://attacker.example.com' } }; },
    (p: ReturnType<typeof legacyPublication>) => { p.records[1]!.signature = root.sign(signatureDigest('record', p.records[1]!.statement)).compactSerialized; },
    (p: ReturnType<typeof legacyPublication>) => { p.records[1]!.statement.keyId = 'token'; p.records[1]!.signature = key.sign(signatureDigest('record', p.records[1]!.statement)).compactSerialized; },
  ]) {
    const p = structuredClone(old);
    mutate(p);
    assert.throws(() => verifyPrevious(p, roots, now), /digest|signature|not authorized/i);
  }
  const mixed = structuredClone(old);
  const payload = { '1': { name: 'Mixed', nativeSymbol: 'ETH', rpcUrl: 'https://rpc.example.com', swapRoutes: [] } };
  mixed.records[1]!.payload = payload;
  mixed.records[1]!.statement.digest = metadataDigest(payload);
  mixed.records[1]!.signature = configurationKey.sign(signatureDigest('record', mixed.records[1]!.statement)).compactSerialized;
  assert.throws(() => verifyPrevious(mixed, roots, now), /metadata format/);
});

test('automatic renewal revalidates expired prior signatures and preserves every approved payload', () => {
  const future = now + 86400000;
  const prior = verifyPrevious(compactPublication(publication()), roots, future);
  const renewed = finalizePublication({ mode: 'renewal', previous: prior, roots, trust: trust(), now: future });
  assert.deepEqual(renewed.records, prepared.records);
  assert.equal(renewed.sequence, future);
  assert.equal(renewed.expiresAt, future + 30 * 86400000);
  assert.equal(catalogDigest(renewed.records), prior.contentDigest);
});
test('unattended renewal cannot import an unsigned candidate or bootstrap without approval', () => {
  assert.throws(() => finalizePublication({ mode: 'renewal', previous: null, roots, trust: trust(), now }), /previous/);
  assert.throws(() => finalizePublication({ mode: 'renewal', previous: previous(), roots, trust: trust(), now, reviewed: prepared }), /only/);
  assert.throws(() => finalizePublication({ mode: 'renewal', previous: previous(), roots, trust: trust(), now, approvedDigest: preparedDigest(prepared) }), /only/);
  const tampered = structuredClone(publication());
  tampered.records[0]!.payload = { ...payload, decimals: 18 };
  assert.throws(() => verifyPrevious(compactPublication(tampered), roots), /digest/);
  const duplicate = publication();
  duplicate.records.push(duplicate.records[0]!);
  assert.throws(() => verifyPrevious(compactPublication(duplicate), roots), /Duplicate/);
});

test('renewal leaves awaiting additions and the review digest untouched', () => {
  const prior = previous();
  const pending = structuredClone({ ...prepared, baseDigest: prior.contentDigest });
  pending.records.push({ kind: 'token', scope: `1:0x${'55'.repeat(20)}`, payload: { ...payload, address: '0x' + '55'.repeat(20) } });
  const snapshot = structuredClone(pending), digest = preparedDigest(pending);
  const renewed = finalizePublication({ mode: 'renewal', previous: prior, roots, trust: trust(), now });
  const release = signPublication(renewed, preparedDigest(renewed), trust(), roots, { token: key.privateKey, configuration: configurationKey.privateKey });
  const delivered = verifyPrevious(compactPublication(release), roots, now);
  assert.deepEqual(renewed.records, prepared.records);
  assert.equal(delivered.contentDigest, prior.contentDigest);
  assert.deepEqual(pending, snapshot);
  assert.equal(preparedDigest(pending), digest);
  const changed = finalizePublication({ mode: 'changes', previous: delivered, reviewed: pending, approvedDigest: digest, roots, trust: trust(), now });
  assert.deepEqual(changed.records, pending.records);
});

test('expired prior data still needs authentic proofs and current authority for renewal', () => {
  const future = now + 86400000;
  const old = compactPublication(publication());
  const prior = verifyPrevious(old, roots, future);
  const invalid = structuredClone(old);
  invalid.records[0]!.signature = root.sign(signatureDigest('record', invalid.records[0]!.statement)).compactSerialized;
  assert.throws(() => verifyPrevious(invalid, roots, future), /signature/);
  for (const change of [
    { keys: policy.keys.map(row => row.id === 'token' ? { ...row, expiresAt: future } : row) },
    { keys: policy.keys.map(row => row.id === 'token' ? { ...row, notBefore: now + 1 } : row) },
    { keys: policy.keys.map(row => row.id === 'token' ? { ...row, kinds: ['asset' as const] } : row) },
    { revokedDigests: [metadataDigest(payload)] },
    { minimumSequences: { ...policy.minimumSequences, token: 3 } },
  ]) {
    assert.throws(() => finalizePublication({ mode: 'renewal', previous: prior, roots, now: future,
      trust: trust({ ...policy, ...change, sequence: 2 }) }), /no longer authorized/);
  }
});
test('revoked payloads, removed/changed keys and raised floors cannot silently renew', () => {
  for (const change of [{ revokedDigests: [metadataDigest(payload)] }, { keys: [] },
    { keys: [{ ...policy.keys[0]!, publicKey: root.compressedPublicKey }] },
    { minimumSequences: { ...policy.minimumSequences, token: 3 } }]) {
    assert.throws(() => finalizePublication({ mode: 'renewal', previous: previous(), roots, now, trust: trust({ ...policy, ...change, sequence: 2 }) }), /no longer authorized/);
  }
});
test('pending approved changes survive intervening identical renewals, but not different catalog changes', () => {
  const prior = previous();
  const reviewed = structuredClone(prepared);
  reviewed.baseDigest = prior.contentDigest;
  reviewed.records[0]!.payload = { ...payload, symbol: 'APPROVED' };
  const options = { mode: 'changes' as const, reviewed, approvedDigest: preparedDigest(reviewed), previous: { ...prior, sequence: now + 1 }, roots, trust: trust(), now };
  assert.equal(finalizePublication(options).sequence, now + 2);
  assert.deepEqual(finalizePublication(options).records, reviewed.records);
  assert.throws(() => finalizePublication({ ...options, previous: { ...prior, contentDigest: 'different' } }), /superseded/);
  reviewed.records[0]!.payload = { ...payload, symbol: 'NOT-APPROVED' };
  assert.throws(() => finalizePublication(options), /snapshot changed/);
});
test('record version allocation, legacy authorization deadline and compact history remain valid', () => {
  const compact = compactPublication(publication());
  assert.equal(verifyPrevious(compact, roots).contentDigest, previous().contentDigest);
  const finite = { ...policy, sequence: 2, schema: 1 as const, expiresAt: now + 10000,
    keys: policy.keys.map(key => ({ ...key, expiresAt: now + 10000 })) };
  const result = finalizePublication({ mode: 'renewal', previous: previous(), roots, trust: trust(finite), now });
  assert.equal(result.expiresAt, finite.expiresAt);
  assert.throws(() => finalizePublication({ mode: 'renewal', previous: previous(), roots, trust: trust(finite), now: now + 10001 }), /validity/);
});

test('compaction and renewal preserve optional spam flags and legacy absence', () => {
  for (const extra of [{}, { spam: true }, { spam: false }]) {
    const p = structuredClone(prepared);
    p.records[0]!.payload = { ...payload, ...extra };
    const published = signPublication(p, preparedDigest(p), trust(), roots,
      { token: key.privateKey, configuration: configurationKey.privateKey });
    const prior = verifyPrevious(compactPublication(published), roots, now);
    const renewed = finalizePublication({ mode: 'renewal', previous: prior, roots, trust: trust(), now: now + 86400000 });
    assert.deepEqual(renewed.records[0]!.payload, { ...payload, ...extra });
    assert.equal(catalogDigest(renewed.records), prior.contentDigest);
  }
});

test('a pre-migration approved publication cannot renew or publish without complete configuration', () => {
  const legacy = publication();
  legacy.records = legacy.records.filter(row => row.statement.kind === 'token');
  const old = verifyPrevious(legacy, roots, now);
  assert.throws(() => finalizePublication({ mode: 'renewal', previous: old, roots, trust: trust(), now }), /Incomplete/);
  const incomplete = { ...prepared, records: prepared.records.filter(row => row.kind === 'token') };
  assert.throws(() => signPublication(incomplete, preparedDigest(incomplete), trust(), roots, { token: key.privateKey }), /Incomplete/);
  assert.throws(() => compactPublication(legacy), /Incomplete/);
});

test('existing publication rolls from no policies through reviewed additions and an explicit renewable withdrawal', () => {
  const descriptor = new ethers.SigningKey('0x' + '55'.repeat(32));
  const signedTrust = trust({ ...policy, keys: [...policy.keys, { id: 'descriptors', publicKey: descriptor.compressedPublicKey,
    kinds: ['descriptor'], notBefore: now - 2000, expiresAt: null }] });
  const keys = { token: key.privateKey, configuration: configurationKey.privateKey, descriptors: descriptor.privateKey };
  const publish = (p: PreparedPublication) => verifyPrevious(compactPublication(signPublication(p, preparedDigest(p), signedTrust, roots, keys)), roots, now);
  const display = { kind: 'descriptor' as const, scope: `1:${payload.address}:0x12345678`, payload: { display: { formats: {} } } };
  const legacy = { ...prepared, records: [...prepared.records, display] };
  const old = publish(legacy);
  const params = { roots, trust: signedTrust, now };
  assert.equal(publish(finalizePublication({ ...params, mode: 'renewal', previous: old })).contentDigest, old.contentDigest);
  const scope = 'position-actions:v1:1';
  const fixture = { schemaVersion: 1, id: 'fixture-reveal', chainId: 1, protocolId: 'cipherdex', actionId: 'reveal-position',
    descriptor: { execution: 'local', family: 'reveal', label: 'Test', title: 'Test', icon: 'eye', group: 'read', order: 0, inputs: [], defaults: {}, spend: [] },
    deployment: { kind: 'local', capability: 'cipherdex-deployment-v1', scope: { kind: 'liquidity', mode: 1 } },
    execution: { kind: 'local', capability: 'cipherdex-liquidity-v1' } };
  const approved = { ...legacy, baseDigest: old.contentDigest, records: [...legacy.records,
    { kind: 'descriptor' as const, scope, payload: { schemaVersion: 1, policies: [fixture] } }] };
  const active = publish(finalizePublication({ ...params, mode: 'changes', previous: old, reviewed: approved, approvedDigest: preparedDigest(approved) }));
  assert.equal(active.records.find(row => row.statement.scope === scope)?.statement.keyId, 'descriptors');
  const renewal = publish(finalizePublication({ ...params, mode: 'renewal', previous: active }));
  assert.equal(renewal.contentDigest, active.contentDigest);
  const dropped = { ...legacy, baseDigest: active.contentDigest };
  assert.throws(() => finalizePublication({ ...params, mode: 'changes', previous: renewal, reviewed: dropped, approvedDigest: preparedDigest(dropped) }), /empty position policy/);
  const empty = { kind: 'descriptor' as const, scope, payload: { schemaVersion: 1, policies: [] } };
  assert.deepEqual(positionPolicyWithdrawals(dropped.records, renewal), [empty]);
  const retired = { ...dropped, records: [...dropped.records, empty] };
  const baseline = publish(finalizePublication({ ...params, mode: 'changes', previous: renewal, reviewed: retired, approvedDigest: preparedDigest(retired) }));
  assert.ok(baseline.sequence > renewal.sequence);
  assert.deepEqual(baseline.records.find(row => row.statement.scope === scope)?.payload, empty.payload);
  assert.equal(publish(finalizePublication({ ...params, mode: 'renewal', previous: baseline })).contentDigest, baseline.contentDigest);
  assert.deepEqual(positionPolicyWithdrawals(retired.records, baseline), []);
  assert.throws(() => finalizePublication({ ...params, mode: 'changes', previous: baseline, reviewed: approved, approvedDigest: preparedDigest(approved) }), /superseded/);
  const mixed = { ...retired, records: [...legacy.records, { ...empty, payload: { schemaVersion: 1, policies: [{ ...fixture, chainId: 2 }] } }] };
  assert.throws(() => signPublication(mixed, preparedDigest(mixed), signedTrust, roots, keys), /chain differs/);
});
