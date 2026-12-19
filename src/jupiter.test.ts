import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { ethers } from 'ethers';
import { checkJupiterCoverage, importJupiter } from './jupiter.ts';
import { canonicalMetadata, SOLANA_MAINNET_ASSETS, SOLANA_MAINNET_ASSETS_SCOPE, solanaTokenScope,
  validateMetadataPayload, type SignedRecord, type SolanaTokenPublication } from './protocol.ts';
import { preparedDigest, type Candidate } from './publisher.ts';
import { publicationReport, renderPublicationReview } from './publicationReport.ts';

const usdc = SOLANA_MAINNET_ASSETS.tokens[0]!;
const id = (n: number) => ethers.encodeBase58(ethers.toBeHex(100000 + n, 32));
const mint = (n: number) => ({ id: id(n), name: ' Test ', symbol: 'TEST', decimals: 6, tokenProgram: usdc.program,
  icon: 'https://images.example.org/token.png', isVerified: true, tags: ['verified', 'community', 'strict'] });
const feed = Array.from({ length: 3000 }, (_, index) => mint(index + 100));
const catalog: Candidate = { kind: 'networks', scope: SOLANA_MAINNET_ASSETS_SCOPE, payload: SOLANA_MAINNET_ASSETS };
const tw = (n: number, spam = false): Candidate => {
  const revision = 'a'.repeat(40);
  return { kind: 'token', scope: solanaTokenScope(id(n)), payload: {
    network: 'mainnet', mint: id(n), symbol: 'TW', decimals: 6, spam, source: 'trustwallet', revision,
    logoUrl: `https://raw.githubusercontent.com/trustwallet/assets/${revision}/blockchains/solana/assets/${id(n)}/logo.png`,
  } };
};
const baseline = (rows: Candidate[]) => rows.map(({ kind, scope, payload }) => ({ statement: { kind, scope }, payload })) as SignedRecord[];
const prepare = (rows: Candidate[], extra: unknown[], previous: SignedRecord[] = []) =>
  importJupiter(rows, previous, async () => Response.json([...extra, ...feed]));
const snapshot = ({ records, source }: Awaited<ReturnType<typeof importJupiter>>) =>
  ({ schema: 1 as const, sequence: 1, issuedAt: 1, expiresAt: 2, sources: [source], records });

test('one bounded keyless import; exact mints, SPL programs, curated and spam precedence, trusted artwork and normalized hashes', async () => {
  const unsafe = ['http://example.org/a', 'https://user:pass@example.org/a', 'https://127.1/a', 'https://[::1]/a',
    'https://192.168.1.1/a', 'https://foo.internal/a', 'https://a.example.org/a?token=secret', 'not a URL'];
  const rows = [
    { ...mint(0), id: usdc.mint }, mint(1), mint(2), { ...mint(3), audit: { isSus: true } },
    { ...mint(4), isVerified: false }, { ...mint(5), tags: ['strict'], tokenProgram: 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb' },
    { ...mint(6), tags: ['community'] }, { ...mint(7), decimals: 9 }, ...unsafe.map((icon, i) => ({ ...mint(10 + i), icon })),
  ];
  let requests = 0;
  const result = await importJupiter([catalog, tw(1), tw(2, true), tw(7)], [], async (url, init) => {
    requests++;
    assert.equal(url, 'https://api.jup.ag/tokens/v2/tag?query=verified');
    assert.equal(init?.credentials, 'omit');
    assert.equal(init?.redirect, 'error');
    assert.ok(init?.signal instanceof AbortSignal);
    assert.deepEqual(init.headers, { Accept: 'application/json' });
    return Response.json([...rows, ...feed]);
  });
  assert.equal(requests, 1);
  const map = new Map(result.records.map(row => [row.scope, row.payload as SolanaTokenPublication]));
  assert.equal(map.size, result.records.length);
  assert.equal(map.has(solanaTokenScope(usdc.mint)), false);
  assert.equal(map.get(catalog.scope), catalog.payload);
  const get = (n: number) => map.get(solanaTokenScope(id(n)));
  assert.deepEqual(get(2), tw(2, true).payload);
  assert.equal(get(3), undefined);
  assert.equal(get(4), undefined);
  assert.equal(get(7)?.decimals, 9);
  assert.equal(get(7)?.logoUrl, mint(7).icon);
  const { revision, ...metadata } = get(1)!;
  assert.deepEqual(metadata, { network: 'mainnet', mint: id(1), program: usdc.program, decimals: 6, symbol: 'TEST', name: 'Test',
    source: 'jupiter', spam: false, isVerified: true, isDefault: true, verification: 'official',
    logoUrl: (tw(1).payload as SolanaTokenPublication).logoUrl });
  assert.equal(revision, createHash('sha256').update(canonicalMetadata(metadata)).digest('hex'));
  for (const n of [5, 6]) assert.equal(get(n)?.verification, 'community');
  for (const i of unsafe.keys()) assert.ok(!Object.hasOwn(get(i + 10)!, 'logoUrl'));
  assert.equal(get(5)?.logoUrl, mint(5).icon);
});

test('per-mint verification is mainnet-only, program-bound and cannot be inherited from artwork', () => {
  const { scope, payload } = tw(1);
  const check = (value: unknown) => validateMetadataPayload('token', scope, value);
  const row = { ...payload as SolanaTokenPublication, source: 'jupiter', revision: 'a'.repeat(64),
    program: usdc.program, isDefault: true, isVerified: true, verification: 'official' };
  check(row);
  for (const fields of [{ verification: 'strict' }, { verification: 'unverified' }, { isVerified: false },
    { isVerified: false, verification: 'unverified' }, { spam: true }, { program: undefined },
    { network: 'devnet' }, { mint: id(2) }, { logoUrl: 'http://example.org/a' }]) {
    assert.throws(() => check({ ...row, ...fields }));
  }
  for (const extra of [{ isDefault: true }, { verification: 'official' }, { isVerified: true }]) {
    assert.throws(() => check({ ...payload as SolanaTokenPublication, ...extra }));
  }
});

test('market metrics and order do not trigger review; badges, artwork and delistings do', async () => {
  const rows = [catalog, tw(1)];
  const first = snapshot(await prepare(rows, [mint(1), mint(2), mint(3)]));
  const previous = { records: baseline(first.records) };
  const repeat = snapshot(await importJupiter(rows, previous.records, async () => Response.json(
    [...feed, mint(1), mint(2), mint(3)].reverse().map(row => ({ ...row, tags: [...row.tags].reverse(),
      marketCap: 22.2, stats24h: { priceChange: 0.1 }, updatedAt: 'different', audit: { isSus: false } })))));
  assert.equal(preparedDigest(first), preparedDigest(repeat));
  assert.deepEqual(publicationReport(repeat, previous).changed, []);
  const next = snapshot(await prepare(rows, [{ ...mint(2), tags: ['verified'], icon: 'https://example.org/new.png' }], previous.records));
  assert.notEqual(first.sources[0]!.revision, next.sources[0]!.revision);
  const report = publicationReport(next, previous);
  assert.deepEqual(report.removed, ['token:' + solanaTokenScope(id(3))]);
  assert.deepEqual(next.records.find(row => row.scope === tw(1).scope), tw(1));
  assert.equal(report.changed.length, 2);
  assert.deepEqual(report.changes.find(row => row.scope === solanaTokenScope(id(2)))?.fields.map(field => field.path), ['/logoUrl', '/verification']);
  assert.match(renderPublicationReview(report, preparedDigest(next), true), /no longer Jupiter: 2 \(Trust Wallet fallback: 1\)/);
  const replaced = next.records.filter(row => row.kind === 'token').slice(0, 251);
  assert.throws(() => checkJupiterCoverage(next.records.filter(row => !replaced.includes(row)), previous.records), /Excessive/);
  assert.throws(() => checkJupiterCoverage(replaced.slice(0, 8), baseline(replaced.slice(0, 10))), /Excessive/);
});

test('outages, partial bodies, invalid counts and malformed feed identities fail closed', async () => {
  const fail = (response: Response) => assert.rejects(importJupiter([catalog], [], async () => response));
  await assert.rejects(importJupiter([catalog], [], async () => { throw new Error('timeout'); }), /timeout/);
  for (const response of [
    new Response(null, { status: 503 }), Response.json(feed, { status: 206 }), Response.json(feed, { headers: { link: 'next' } }),
    Response.json(feed, { headers: { 'x-total-count': '4000' } }), Response.json(feed, { headers: { 'content-length': '20' } }),
    Response.json([], { headers: { 'content-length': '99999999' } }), new Response('[]'), Response.json({ data: feed }),
    new Response('[', { headers: { 'content-type': 'application/json' } }), Response.json(feed.slice(1)),
    Response.json(feed.map(row => ({ ...row, isVerified: false }))),
  ]) await fail(response);
  for (const change of [{ id: 'bad' }, { id: id(100) }, { isVerified: 'true' }, { tags: 'strict' }, { audit: { isSus: 'false' } },
    { symbol: 'A\u200bB' }, { tokenProgram: id(2) }, { decimals: 256 }]) {
    await assert.rejects(prepare([catalog, tw(1)], [{ ...mint(1), ...change }]));
  }
});
