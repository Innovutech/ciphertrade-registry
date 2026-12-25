import fs from 'node:fs/promises';
import test from 'node:test';
import assert from 'node:assert/strict';

test('every publisher Node workflow uses the approved runtime', async () => {
  const directory = new URL('../.github/workflows/', import.meta.url);
  let pins = 0;
  for (const name of await fs.readdir(directory)) {
    if (!name.endsWith('.yml')) continue;
    const source = await fs.readFile(new URL(name, directory), 'utf8');
    for (const match of source.matchAll(/node-version:\s*['"]?([^'"\s]+)/g)) {
      assert.equal(match[1], '24.22.1', name);
      pins++;
    }
  }
  assert.equal(pins, 8);
});

test('change approval and renewal are independent entry points with one serialized writer', async () => {
  const read = (name: string) => fs.readFile(new URL(`../.github/workflows/${name}.yml`, import.meta.url), 'utf8');
  const publish = await read('publish');
  const renew = await read('renew');
  const sign = await read('sign-publication');
  assert.match(publish, /environment: metadata-review/);
  assert.match(publish, /needs: \[prepare, review\]/);
  assert.match(publish, /if: needs\.review\.result == 'success'/);
  assert.match(publish, /mode: changes/);
  assert.match(renew, /vars\.METADATA_AUTORENEW_ENABLED == 'true'/);
  assert.match(renew, /mode: renewal/);
  assert.doesNotMatch(renew, /trustwallet|registryDirectory|prepared-metadata/);
  assert.match(sign, /group: metadata-publication-write/);
  assert.match(sign, /cancel-in-progress: false/);
  assert.match(sign, /if: inputs\.mode == 'changes'/);
  assert.match(sign, /node scripts\/workflow\.mjs finalize/);
  assert.match(sign, /environment: metadata-\$\{\{ matrix\.role \}\}/);
  assert.doesNotMatch(sign, /secrets\.METADATA_ROOT_KEY/);
  assert.doesNotMatch(publish + renew, /group: metadata-publication-write/);
  // Supersession is scoped to unsigned work; it must not cancel a signed writer.
  assert.doesNotMatch(publish, /^concurrency:/m);
  assert.match(publish, /group: metadata-change-prepare-.*github\.event_name == 'schedule'.*'scheduled'.*'local'/);
  assert.equal((publish.match(/group: metadata-change-review-gate/g) ?? []).length, 2);
  assert.match(publish, /needs: \[prepare, notify\]/);
  assert.match(publish, /node scripts\/approval-notification\.mjs ready/);
  assert.match(publish, /node scripts\/approval-notification\.mjs finish/);
  assert.match(publish, /needs\.publish\.outputs\.sequence/);
});

test('only upstream refreshes bypass the reviewer and they share the protected signing pipeline', async () => {
  const read = (file: string) => fs.readFile(new URL('../' + file, import.meta.url), 'utf8');
  const publish = await read('.github/workflows/publish.yml');
  const sign = await read('.github/workflows/sign-publication.yml');
  const script = await read('scripts/workflow.mjs');
  assert.doesNotMatch(publish.split('  workflow_dispatch:')[0], /paths:/);
  assert.match(publish, /path: \$\{\{ steps.digest.outputs.path \}\}/);
  assert.match(publish, /needs.prepare.result == 'success' && github.event_name != 'schedule'/);
  assert.match(publish, /REVIEW_REQUIRED: .*needs.prepare.outputs.path == 'review'/);
  assert.match(publish, /review:\s+needs: \[prepare, notify\]\s+if: needs.prepare.outputs.path == 'review'/);
  const auto = publish.slice(publish.indexOf('  upstream:'), publish.indexOf('  finish:'));
  assert.match(auto, /needs: prepare\s+if: needs.prepare.outputs.path == 'upstream' && vars.METADATA_UPSTREAM_PAUSED == ''/);
  assert.match(auto, /uses: .\/.github\/workflows\/sign-publication.yml/);
  assert.match(auto, /mode: upstream\s+approved-digest: .*needs.prepare.outputs.digest/);
  assert.doesNotMatch(auto, /environment:|issues: write|review.result/);
  assert.match(publish, /if: needs.upstream.result == 'failure'\s+run: node scripts\/approval-notification.mjs upstream-failed/);
  assert.match(sign, /if: inputs.mode == 'changes' \|\| inputs.mode == 'upstream'/);
  assert.match(sign, /METADATA_UPSTREAM_PAUSED: .*vars.METADATA_UPSTREAM_PAUSED/);
  assert.match(script, /if \(path === 'upstream' && reviewWaiting\(\)\) path = 'deferred'/);
  assert.match(script, /if \(publicationMode === 'renewal'\) assertApprovedTrust\(previous, trust\)/);
  assert.match(script, /if \(publicationMode === 'upstream'\)[\s\S]*METADATA_UPSTREAM_PAUSED \|\| reviewWaiting\(\)[\s\S]*assertUpstreamSnapshot\(reviewed, previous, localRevision\(reviewed\), trust\)[\s\S]*finalizePublication\(/);
});

test('only a manual change review can request new Solana feeds, before the digest is bound', async () => {
  const read = (file: string) => fs.readFile(new URL('../' + file, import.meta.url), 'utf8');
  const publish = await read('.github/workflows/publish.yml');
  assert.match(publish, /workflow_dispatch:\s+inputs:\s+include_solana_v1:\s+description: [^\n]+\s+type: boolean\s+default: false/);
  assert.match(publish, /INCLUDE_SOLANA_V1: \$\{\{ github\.event_name == 'workflow_dispatch' && inputs\.include_solana_v1 \}\}/);
  assert.equal(publish.match(/INCLUDE_SOLANA_V1/g)?.length, 1);
  assert.match(publish, /include_jupiter_verified:\s+description: [^\n]+\s+type: boolean\s+default: false/);
  assert.match(publish, /INCLUDE_JUPITER_VERIFIED: \$\{\{ github\.event_name == 'workflow_dispatch' && inputs\.include_jupiter_verified \}\}/);
  assert.equal(publish.match(/INCLUDE_JUPITER_VERIFIED/g)?.length, 1);
  assert.doesNotMatch(publish.slice(0, publish.indexOf('  notify:')), /secrets\.|--jupiter|api\.jup\.ag/);
  for (const name of ['renew', 'sign-publication']) {
    assert.doesNotMatch(await read(`.github/workflows/${name}.yml`), /include_solana_v1|--solana|jupiter/i);
  }
  const script = await read('scripts/workflow.mjs');
  const digest = script.slice(script.indexOf("mode === 'digest'"), script.indexOf("mode === 'finalize'"));
  assert.match(digest, /await latestPublication\([\s\S]*await prepareSolanaChanges\(prepared, previous, [\s\S]*INCLUDE_SOLANA_V1 === 'true', process\.env\.INCLUDE_JUPITER_VERIFIED === 'true'\);[\s\S]*preparedDigest\(prepared\)/);
});

test('reusable signing explicitly declares its secret without inheriting unrelated secrets', async () => {
  const read = (name: string) => fs.readFile(new URL(`../.github/workflows/${name}.yml`, import.meta.url), 'utf8');
  const sign = await read('sign-publication');
  assert.match(sign, /\n    secrets:\r?\n      METADATA_SIGNING_KEYS:\r?\n/);
  assert.match(sign, /environment: metadata-\$\{\{ matrix\.role \}\}/);
  for (const name of ['publish', 'renew']) {
    const workflow = await read(name);
    assert.match(workflow, /uses: \.\/\.github\/workflows\/sign-publication\.yml\r?\n    secrets:\r?\n      METADATA_SIGNING_KEYS: \$\{\{ secrets\.METADATA_SIGNING_KEYS \}\}/);
    assert.doesNotMatch(workflow, /secrets: inherit/);
  }
});

test('delivery monitoring has its own schedule and reviewer notifications but cannot sign or approve', async () => {
  const workflow = await fs.readFile(new URL('../.github/workflows/monitor-delivery.yml', import.meta.url), 'utf8');
  assert.match(workflow, /cron: '17 \*\/6 \* \* \*'/);
  assert.match(workflow, /group: metadata-delivery-monitor/);
  assert.match(workflow, /issues: write/);
  assert.match(workflow, /contents: read/);
  assert.match(workflow, /node scripts\/delivery-monitor\.mjs/);
  assert.match(workflow, /node-version: '24\.22\.1'/);
  assert.doesNotMatch(workflow, /contents: write|environment:|sign-publication|approval-notification\.mjs|METADATA_SIGNING_KEYS|METADATA_ROOT_KEY|secrets:|push:/);
  const script = await fs.readFile(new URL('../scripts/workflow.mjs', import.meta.url), 'utf8');
  assert.match(script, /expiresAt: issuedAt \+ PUBLICATION_LIFETIME/);
  assert.match(script, /assertRecordPublication\(record.statement, prepared, trust.payload\)/);
  assert.doesNotMatch(script, /record.statement.expiresAt !== prepared.expiresAt/);
});
