import fs from 'node:fs/promises';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { importTokenSources, importSolanaSources, importDescriptors, importPositionPolicyDescriptors, preparedDigest, signPublication, compactPublication, type ImportOptions, type PreparedPublication } from './publisher.ts';
import type { MetadataKind, RootKey, SignedTrust } from './protocol.ts';
import { importConfigurationSources } from './configuration.ts';
import { validatePublicNetworkPayload } from './protocol.ts';
import { importDappSources } from './dapps.ts';
import { importJupiter } from './jupiter.ts';
import { artifactJson, encodePrepared, decodePrepared, encodeSignedPart } from './publicationArtifacts.ts';

const { values, positionals: [command, configFile, output = 'work/prepared.json', ...extra] } = parseArgs({
  allowPositionals: true, options: { 'solana-v1': { type: 'boolean' }, 'solana-mainnet-v1': { type: 'boolean' },
    'jupiter-verified': { type: 'boolean' } },
});
const solana = values['solana-v1'];
const mainnet = values['solana-mainnet-v1'];
const jupiter = values['jupiter-verified'];
if (!configFile || !['prepare', 'sign'].includes(command ?? '') || extra.length
  || (mainnet && !solana) || (jupiter && !mainnet)
  || (solana && (command !== 'prepare' || process.env.GITHUB_ACTIONS === 'true'))) {
  throw new Error('Usage: node src/cli.ts prepare|sign <config.json> [output.json] [--solana-v1 [--solana-mainnet-v1 [--jupiter-verified]] (local prepare only)]');
}
const config = JSON.parse(await fs.readFile(configFile, 'utf8')) as ImportOptions & {
  sequence: number; issuedAt: number; expiresAt: number;
  prepared?: string; approvedDigest?: string; trustFile?: string; rootsFile?: string;
  kinds?: MetadataKind[];
};
await fs.mkdir(path.dirname(output), { recursive: true });
if (command === 'prepare') {
  if (!config.networks || !config.domains) throw new Error('Preparation requires complete public configuration');
  validatePublicNetworkPayload(config.networks);
  const records = await importTokenSources({ ...config, chains: config.networks });
  const sources = Object.entries(config.revisions).map(([name, revision]) => ({ name, revision }));
  if (solana) {
    let rows = await importSolanaSources(config, mainnet);
    if (jupiter) {
      if (!rows.some(row => row.kind === 'token')) throw new Error('Missing Solana token feed in the pinned Trust Wallet source');
      const imported = await importJupiter(rows, []);
      rows = imported.records;
      sources.push(imported.source);
    }
    for (const row of rows) records.push(row);
  }
  const dapps = await importDappSources(config);
  records.push(...dapps.records);
  if (dapps.skipped.length) console.warn(JSON.stringify({ skippedDappAssets: dapps.skipped }));
  if (config.registryDirectory) records.push(...await importDescriptors(config.registryDirectory));
  records.push(...await importPositionPolicyDescriptors(config.curatedDirectory, config.networks));
  records.push(...await importConfigurationSources({ curatedDirectory: config.curatedDirectory, networks: config.networks, domains: config.domains }));
  records.sort((a, b) => `${a.kind}:${a.scope}`.localeCompare(`${b.kind}:${b.scope}`, 'en'));
  const prepared: PreparedPublication = {
    schema: 1, sequence: config.sequence, issuedAt: config.issuedAt, expiresAt: config.expiresAt,
    sources, records,
  };
  await fs.writeFile(output, artifactJson(encodePrepared(prepared)));
  console.log(JSON.stringify({ records: records.length, approvedDigest: preparedDigest(prepared) }));
} else {
  if (!config.prepared || !config.approvedDigest || !config.trustFile || !config.rootsFile) throw new Error('Signing requires prepared snapshot, approved digest, trust policy and roots');
  const prepared = decodePrepared(JSON.parse(await fs.readFile(config.prepared, 'utf8')));
  const trust = JSON.parse(await fs.readFile(config.trustFile, 'utf8')) as SignedTrust;
  const roots = JSON.parse(await fs.readFile(config.rootsFile, 'utf8')) as { keys: RootKey[] };
  // Secrets exist only in this isolated process; never read from an upstream source file.
  let keys: Record<string, string>;
  try { keys = JSON.parse(process.env.METADATA_SIGNING_KEYS ?? '{}') as Record<string, string>; }
  catch { throw new Error('Invalid signing secret configuration'); }
  const result = signPublication(prepared, config.approvedDigest, trust, roots.keys, keys, config.kinds);
  await fs.writeFile(output, artifactJson(config.kinds ? encodeSignedPart(result) : compactPublication(result)));
  console.log(JSON.stringify({ signedRecords: result.records.length }));
}
