import fs from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { ethers } from 'ethers';
import { latestPublication } from './latest-publication.mjs';
import { artifactJson, encodePrepared, decodePrepared, decodeSignedPart } from '../src/publicationArtifacts.ts';
import { PUBLICATION_LIFETIME, assertRecordPublication } from '../src/publicationValidity.ts';
import { assertApprovedTrust, assertUpstreamSnapshot, publicationPath } from '../src/publicationApproval.ts';

const mode = process.argv[2];
const json = async file => JSON.parse(await fs.readFile(file, 'utf8'));

function localRevision(prepared) {
  const revision = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const local = prepared.sources.filter(source => source.name === 'curated');
  if (!/^[a-f0-9]{40}$/.test(revision) || local.length !== 1 || local[0].revision !== revision
    || (process.env.GITHUB_ACTIONS === 'true' && revision !== process.env.GITHUB_SHA)) {
    throw new Error('Prepared local revision does not match the workflow checkout');
  }
  return revision;
}

function reviewWaiting() {
  // An explicit first-feed review can be pending even at an approved commit.
  const runs = JSON.parse(execFileSync('gh', ['run', 'list', '--workflow', 'publish.yml', '--branch', 'main',
    '--status', 'waiting', '--limit', '1', '--json', 'databaseId'], { encoding: 'utf8', timeout: 30000 }));
  if (!Array.isArray(runs)) throw new Error('Invalid pending review response');
  return runs.length > 0;
}

await fs.mkdir('work', { recursive: true });
if (mode === 'prepare') {
  if (process.env.GITHUB_RUN_ATTEMPT && process.env.GITHUB_RUN_ATTEMPT !== '1') throw new Error('Start a new change-review run instead of re-importing sources into an existing approval');
  const revisions = Object.fromEntries([
    ['curated', '.'], ['trustWallet', 'sources/trustwallet'], ['registry', 'sources/registry'],
  ].map(([name, dir]) => [name, execFileSync('git', ['-C', dir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim()]));
  if (Object.values(revisions).some(value => !/^[a-f0-9]{40}$/.test(value))) throw new Error('Invalid source revision');
  const issuedAt = Date.now();
  const networks = await json('catalog/public-chains.json');
  await fs.writeFile('work/config.json', JSON.stringify({
    curatedDirectory: 'catalog', trustWalletDirectory: 'sources/trustwallet', registryDirectory: 'sources/registry',
    revisions, chains: networks, networks, domains: await json('catalog/domains.json'),
    sequence: Number(process.env.GITHUB_RUN_NUMBER), issuedAt, expiresAt: issuedAt + PUBLICATION_LIFETIME,
  }));
} else if (mode === 'digest') {
  const { preparedDigest } = await import('../src/publisher.ts');
  const { prepareSolanaChanges } = await import('../src/publicationLifecycle.ts');
  const prepared = decodePrepared(await json('work/prepared.json'));
  const { publicationReport, renderPublicationReview } = await import('../src/publicationReport.ts');
  const { publicationReviewContext } = await import('./publication-review.mjs');
  const previous = await latestPublication((await json('trust/roots.json')).keys);
  await prepareSolanaChanges(prepared, previous, await json('work/config.json'),
    process.env.INCLUDE_SOLANA_V1 === 'true', process.env.INCLUDE_JUPITER_VERIFIED === 'true');
  const { positionPolicyWithdrawals } = await import('../src/positionPolicyDescriptors.ts');
  prepared.records.push(...positionPolicyWithdrawals(prepared.records, previous));
  prepared.baseDigest = previous?.contentDigest ?? null;
  await fs.writeFile('work/prepared.json', artifactJson(encodePrepared(prepared)));
  const digest = preparedDigest(prepared);
  const context = await publicationReviewContext(prepared, previous);
  const report = publicationReport(prepared, previous ?? undefined, context);
  const changed = !previous || report.added.length + report.changed.length + report.removed.length > 0;
  const revision = localRevision(prepared);
  let path = publicationPath({ previous, revision, changed,
    scheduled: process.env.GITHUB_EVENT_NAME === 'schedule', enabled: !process.env.METADATA_UPSTREAM_PAUSED,
    requestFeed: process.env.INCLUDE_SOLANA_V1 === 'true' || process.env.INCLUDE_JUPITER_VERIFIED === 'true' });
  if (path === 'upstream' && reviewWaiting()) path = 'deferred';
  if (path === 'upstream') assertUpstreamSnapshot(prepared, previous, revision, await json('trust/policy.json'));
  await fs.writeFile('work/review.json', JSON.stringify(report, null, 2));
  await fs.writeFile('work/review.md', renderPublicationReview(report, digest, false, path));
  await fs.appendFile(process.env.GITHUB_OUTPUT, `digest=${digest}\npath=${path}\n`);
  await fs.appendFile(process.env.GITHUB_STEP_SUMMARY, renderPublicationReview(report, digest, true, path));
} else if (mode === 'finalize') {
  const { finalizePublication } = await import('../src/publicationLifecycle.ts');
  const { preparedDigest } = await import('../src/publisher.ts');
  const roots = (await json('trust/roots.json')).keys;
  const previous = await latestPublication(roots);
  const publicationMode = process.env.PUBLICATION_MODE;
  if (!['changes', 'upstream', 'renewal'].includes(publicationMode)) throw new Error('Invalid publication mode');
  const trust = await json('trust/policy.json');
  if (publicationMode === 'renewal') assertApprovedTrust(previous, trust);
  const reviewed = publicationMode === 'renewal' ? null : decodePrepared(await json('work/prepared.json'));
  if (publicationMode === 'upstream') {
    if (process.env.METADATA_UPSTREAM_PAUSED || reviewWaiting()) throw new Error('Automatic publication paused or manual review pending');
    assertUpstreamSnapshot(reviewed, previous, localRevision(reviewed), trust);
  }
  const prepared = finalizePublication({ mode: publicationMode === 'renewal' ? 'renewal' : 'changes', previous, roots, trust,
    ...(publicationMode === 'renewal' ? {} : { reviewed, approvedDigest: process.env.APPROVED_DIGEST }) });
  await fs.writeFile('work/prepared.json', artifactJson(encodePrepared(prepared)));
  const digest = preparedDigest(prepared);
  await fs.appendFile(process.env.GITHUB_OUTPUT, `digest=${digest}\nsequence=${prepared.sequence}\n`);
  const title = { renewal: 'Approved catalog renewal', changes: 'Approved changes', upstream: 'Automatic upstream refresh' }[publicationMode];
  await fs.appendFile(process.env.GITHUB_STEP_SUMMARY, `## ${title}\n\nSnapshot: \`${digest}\`\n\nRecords: ${prepared.records.length}. Publication version: ${prepared.sequence}.\n`);
} else if (mode === 'sign-config') {
  const roles = { tokens: ['token', 'asset'], descriptors: ['descriptor'], configuration: ['networks', 'domains', 'classification'] };
  const kinds = roles[process.env.METADATA_ROLE];
  if (!kinds || !/^0x[0-9a-f]{64}$/.test(process.env.APPROVED_DIGEST ?? '')) throw new Error('Invalid approved role or digest');
  await fs.writeFile('work/sign.json', JSON.stringify({ prepared: 'work/prepared.json', approvedDigest: process.env.APPROVED_DIGEST,
    trustFile: 'trust/policy.json', rootsFile: 'trust/roots.json', kinds }));
} else if (mode === 'assemble') {
  const { MetadataVerifier, metadataDigest, validateConfigurationPublication } = await import('../src/protocol.ts');
  const { preparedDigest } = await import('../src/publisher.ts');
  const prepared = decodePrepared(await json('work/prepared.json'));
  if (preparedDigest(prepared) !== process.env.APPROVED_DIGEST) throw new Error('Prepared artifact changed');
  const roots = await json('trust/roots.json');
  const latest = await latestPublication(roots.keys);
  if ((latest?.contentDigest ?? null) !== prepared.baseDigest || (latest && latest.sequence >= prepared.sequence)) throw new Error('Publication base changed while signing; start a new run');
  const verifier = new MetadataVerifier(roots.keys);
  const parts = await Promise.all(['tokens', 'descriptors', 'configuration'].map(async role => decodeSignedPart(await json(`work/${role}.json`))));
  const trust = verifier.acceptTrust(parts[0].trust);
  const records = new Map();
  for (const part of parts) {
    if (metadataDigest(part.trust) !== metadataDigest(trust)) throw new Error('Signing roles used different trust policies');
    for (const record of part.records) {
      assertRecordPublication(record.statement, prepared, trust.payload);
      verifier.verify(record.payload, { statement: record.statement, signature: record.signature }, record.statement.kind, record.statement.scope);
      const id = `${record.statement.kind}:${record.statement.scope}`;
      if (records.has(id)) throw new Error('Duplicate signed scope');
      records.set(id, record);
    }
  }
  if (records.size !== prepared.records.length) throw new Error('Incomplete role publication');
  for (const row of prepared.records) {
    if (records.get(`${row.kind}:${row.scope}`)?.statement.digest !== metadataDigest(row.payload)) throw new Error('Signed artifact differs from reviewed source');
  }
  validateConfigurationPublication([...records.values()].map(record => ({ kind: record.statement.kind, scope: record.statement.scope, payload: record.payload })));
  const { assertConfigurationHeaderBudget } = await import('../src/publisher.ts');
  assertConfigurationHeaderBudget([...records.values()], trust);
  await fs.mkdir('dist', { recursive: true });
  const { compactPublication } = await import('../src/publisher.ts');
  const bytes = JSON.stringify(compactPublication({ schema: 1, trust, records: [...records.values()] }));
  if (Buffer.byteLength(bytes) > 64 * 1024 * 1024) throw new Error('Publication exceeds API artifact budget');
  await fs.writeFile('dist/publication.json', bytes);
  await fs.writeFile('dist/publication.sha256', ethers.sha256(ethers.toUtf8Bytes(bytes)) + '\n');
  const { publicationProvenance } = await import('./publication-review.mjs');
  await fs.writeFile('dist/review-provenance.json', JSON.stringify(await publicationProvenance(prepared, latest), null, 2));
} else if (mode === 'check-setup') {
  const roots = await json('trust/roots.json');
  const { MetadataVerifier } = await import('../src/protocol.ts');
  if (!roots.keys?.length) throw new Error('Production trust roots must be provisioned before publication');
  const trust = new MetadataVerifier(roots.keys).acceptTrust(await json('trust/policy.json'));
  const { assertPublishingRoles, assertReviewerEnvironment, assertSigningEnvironment } = await import('../src/publishingPolicy.ts');
  assertPublishingRoles(trust.payload);
  const reviewers = await json('trust/reviewers.json');
  if (!Array.isArray(reviewers.userIds) || !reviewers.userIds.length || reviewers.userIds.some(id => !Number.isSafeInteger(id) || id <= 0)) throw new Error('Configure stable GitHub reviewer account IDs');
  if (process.env.GITHUB_ACTIONS === 'true') {
    const repository = process.env.GITHUB_REPOSITORY;
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository ?? '')) throw new Error('Invalid publisher repository');
    for (const role of ['review', 'tokens', 'descriptors', 'configuration']) {
      const response = await fetch(`https://api.github.com/repos/${repository}/environments/metadata-${role}`, {
        headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${process.env.GH_TOKEN}`, 'X-GitHub-Api-Version': '2022-11-28' },
        signal: AbortSignal.timeout(15000), redirect: 'error',
      });
      if (!response.ok) throw new Error(`Cannot verify metadata-${role} approval protection`);
      const environment = await response.json();
      if (role === 'review') assertReviewerEnvironment(environment, reviewers.userIds);
      else assertSigningEnvironment(environment);
    }
  }
} else throw new Error('Unknown workflow command');
