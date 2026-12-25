import { canonicalMetadata, metadataDigest, isSolanaScope, solanaTokenScope, MAX_RECORD_BYTES, SOLANA_DEVNET_SCOPE, SOLANA_DEVNET_ASSETS_SCOPE,
  SOLANA_MAINNET_ASSETS_SCOPE, type SignedRecord, type SolanaDevnetCatalog, type SolanaMainnetCatalog } from './protocol.ts';
import { assertFlatArtifact } from './publicationArtifacts.ts';
import type { PreparedPublication } from './publisher.ts';
import { isJupiter } from './jupiter.ts';
import type { PublicationPath } from './publicationApproval.ts';

export type ReviewContext = {
  repository?: string;
  baseline?: { sequence: number; contentDigest: string; publishedAt?: string };
  previousSources?: PreparedPublication['sources'];
  notes?: string[];
};
export type FieldChange = { path: string; before?: unknown; after?: unknown };

function fieldChanges(before: unknown, after: unknown, path = ''): FieldChange[] {
  if (canonicalMetadata(before) === canonicalMetadata(after)) return [];
  if (before && after && typeof before === 'object' && typeof after === 'object' && !Array.isArray(before) && !Array.isArray(after)) {
    const a = before as Record<string, unknown>, b = after as Record<string, unknown>;
    return [...new Set([...Object.keys(a), ...Object.keys(b)])].sort().flatMap(key => {
      const pointer = `${path}/${key.replaceAll('~', '~0').replaceAll('/', '~1')}`;
      if (!Object.hasOwn(a, key)) return [{ path: pointer, after: b[key] }];
      if (!Object.hasOwn(b, key)) return [{ path: pointer, before: a[key] }];
      return fieldChanges(a[key], b[key], pointer);
    });
  }
  return [{ path: path || '/', before, after }];
}

export function publicationReport(prepared: PreparedPublication, previous?: { records: SignedRecord[] }, context: ReviewContext = {}) {
  assertFlatArtifact(prepared);
  if (previous) assertFlatArtifact(previous);
  const cache = new WeakMap<object, string>();
  const hash = (value: unknown) => {
    if (value && typeof value === 'object') {
      const cached = cache.get(value);
      if (cached) return cached;
      const digest = metadataDigest(value);
      cache.set(value, digest);
      return digest;
    }
    return metadataDigest(value);
  };
  const payload = (kind: string, value: unknown) => {
    if (kind !== 'token' && kind !== 'asset' && !(kind === 'domains' && (value as { host?: unknown })?.host)) return value;
    const { revision: _revision, ...rest } = value as Record<string, unknown>;
    return rest;
  };
  const beforeRows = new Map((previous?.records ?? []).map(row => [`${row.statement.kind}:${row.statement.scope}`, row]));
  const afterRows = new Map(prepared.records.map(row => [`${row.kind}:${row.scope}`, row]));
  const added: string[] = [], changed: string[] = [], removed: string[] = [];
  const changes: { id: string; kind: string; scope: string; category: string; fields: FieldChange[]; document?: string }[] = [];
  const documents = new Map<string, { id: string; label: string; records: string[]; category: string; fields: FieldChange[] }>();
  const descriptorPayloads: Record<string, unknown> = Object.create(null);
  const summary = { tokenDetailsChanged: 0, logoUrlsChanged: 0, descriptorSchemaRecords: 0, descriptorSchemaDocuments: 0, otherChangedRecords: 0 };
  for (const [id, row] of afterRows) {
    const prior = beforeRows.get(id);
    if (!prior) { added.push(id); continue; }
    // Include every URL and schema edit regardless of the approval path.
    if (hash(payload(row.kind, prior.payload)) === hash(payload(row.kind, row.payload))) continue;
    changed.push(id);
    const documentKey = row.kind === 'descriptor' ? `${hash(prior.payload)}:${hash(row.payload)}` : undefined;
    const fields = (documentKey ? documents.get(documentKey)?.fields : undefined) ?? fieldChanges(prior.payload, row.payload).filter(field => !((['token', 'asset'].includes(row.kind)
      || (row.kind === 'domains' && row.scope.startsWith('dapp:'))) && field.path === '/revision'));
    let category = 'content';
    if (row.kind === 'token' || row.kind === 'asset') {
      if (fields.some(field => field.path !== '/logoUrl')) summary.tokenDetailsChanged++;
      if (fields.some(field => field.path === '/logoUrl')) {
        summary.logoUrlsChanged++;
        if (fields.length === 1) category = 'logo-url';
      }
    } else if (row.kind === 'descriptor') {
      if (fields.length === 1 && fields[0]!.path === '/$schema') {
        category = 'schema-reference';
        summary.descriptorSchemaRecords++;
      }
      const key = documentKey!;
      let document = documents.get(key);
      if (!document) {
        const data = row.payload as { metadata?: { owner?: string; contractName?: string }; context?: { $id?: string } };
        const label = [data.metadata?.owner, data.metadata?.contractName ?? data.context?.$id].filter(Boolean).join(' — ') || row.scope;
        document = { id: key, label, records: [], category, fields };
        documents.set(key, document);
      }
      document.records.push(id);
    }
    if (category === 'content' && row.kind !== 'token' && row.kind !== 'asset') summary.otherChangedRecords++;
    changes.push({ id, kind: row.kind, scope: row.scope, category, fields: documentKey ? [] : fields, ...(documentKey ? { document: documentKey } : {}) });
  }
  for (const id of beforeRows.keys()) if (!afterRows.has(id)) removed.push(id);
  summary.descriptorSchemaDocuments = [...documents.values()].filter(document => document.category === 'schema-reference').length;
  const repositories: Record<string, string> = { trustWallet: 'trustwallet/assets', registry: 'ethereum/clear-signing-erc7730-registry' };
  if (context.repository && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(context.repository)) repositories.curated = context.repository;
  const sources = prepared.sources.map(source => {
    const prior = context.previousSources?.find(row => row.name === source.name)?.revision;
    const repository = repositories[source.name];
    const exact = /^[a-f0-9]{40}$/.test(source.revision);
    return { ...source, ...(prior ? { previousRevision: prior } : {}),
      ...(repository && exact ? { url: `https://github.com/${repository}/commit/${source.revision}` } : {}),
      ...(repository && exact && prior && /^[a-f0-9]{40}$/.test(prior) && prior !== source.revision
        ? { compareUrl: `https://github.com/${repository}/compare/${prior}...${source.revision}` } : {}) };
  });
  const baseline = context.baseline ? { ...context.baseline,
    ...(repositories.curated ? { url: `https://github.com/${repositories.curated}/releases/tag/metadata-${context.baseline.sequence}` } : {}) } : null;
  const curated = new Set(prepared.records.filter(row => row.kind === 'classification'
    && ((row.payload as { verified?: boolean }).verified === true || (row.payload as { default?: boolean }).default === true))
    .map(row => row.scope));
  const mainnet = afterRows.get('networks:' + SOLANA_MAINNET_ASSETS_SCOPE)?.payload as SolanaMainnetCatalog | undefined;
  for (const token of mainnet?.tokens ?? []) {
    if (token.isVerified || token.isDefault) curated.add(solanaTokenScope(token.mint));
  }
  const spamConflicts = prepared.records.filter(row => row.kind === 'token'
    && (row.payload as { spam?: boolean }).spam === true && curated.has(row.scope)).map(row => row.scope);
  const reference = (payload: unknown) => { const digest = hash(payload); descriptorPayloads[digest] = payload; return digest; };
  const additions = added.map(id => {
    const row = afterRows.get(id)!;
    return row.kind === 'descriptor' ? { id, afterRef: reference(row.payload) } : { id, after: row.payload };
  });
  const removals = removed.map(id => {
    const row = beforeRows.get(id)!;
    return row.statement.kind === 'descriptor' ? { id, beforeRef: reference(row.payload) } : { id, before: row.payload };
  });
  const descriptorSizes = new Map<string, number>();
  for (const row of prepared.records.filter(row => row.kind === 'descriptor')) {
    const digest = hash(row.payload);
    if (!descriptorSizes.has(digest)) descriptorSizes.set(digest, Buffer.byteLength(canonicalMetadata(row.payload)));
  }
  const capacity = { largestDescriptorBytes: Math.max(0, ...descriptorSizes.values()), recordLimitBytes: MAX_RECORD_BYTES,
    uniqueDescriptorDocuments: descriptorSizes.size };
  const notes = [...(context.notes ?? [])];
  const solana = prepared.records.filter(row => isSolanaScope(row.scope));
  const priorSolana = previous?.records.filter(row => isSolanaScope(row.statement.scope)) ?? [];
  if (solana.length || priorSolana.length) {
    const missing = priorSolana.filter(({ statement }) => !afterRows.has(`${statement.kind}:${statement.scope}`));
    const devnet = afterRows.has('networks:' + SOLANA_DEVNET_SCOPE) ? 'included' : 'absent';
    const assets = afterRows.get('networks:' + SOLANA_DEVNET_ASSETS_SCOPE)?.payload as SolanaDevnetCatalog | undefined;
    const tokens = solana.filter(row => row.kind === 'token').length;
    notes.push(`Solana v1: devnet ${devnet}; mainnet tokens: ${tokens}; devnet assets: ${assets ? 'included' : 'absent'}; devnet tokens: ${assets?.tokens.length ?? 0}; removed records: ${missing.length}. Trust Wallet metadata does not grant verification or default status.`);
    const jupiter = solana.filter(row => isJupiter(row, row.payload));
    const priorJupiter = priorSolana.filter(row => isJupiter(row.statement, row.payload));
    if (jupiter.length || priorJupiter.length) {
      const official = jupiter.filter(row => (row.payload as { verification: string }).verification === 'official').length;
      const scopes = new Set(jupiter.map(row => row.scope));
      const lost = priorJupiter.filter(row => !scopes.has(row.statement.scope));
      const fallback = lost.filter(row => afterRows.has('token:' + row.statement.scope)).length;
      notes.push(`Jupiter verified defaults: ${jupiter.length}; official: ${official}; community: ${jupiter.length - official}; no longer Jupiter: ${lost.length} (Trust Wallet fallback: ${fallback}). No swap authorization.`);
      if (!priorJupiter.length) notes.push('First Jupiter publication: confirm reader compatibility before approval.');
    }
    if (mainnet) {
      const defaults = mainnet.tokens.filter(row => row.isDefault).length;
      const verified = mainnet.tokens.filter(row => row.isVerified).length;
      notes.push(`Solana mainnet v1: network and native SOL included; curated mints: ${mainnet.tokens.length}; defaults: ${defaults}; verified: ${verified}. No swap authorization.`);
    }
  }
  if (capacity.largestDescriptorBytes >= MAX_RECORD_BYTES * 0.9) notes.push(`Descriptor capacity: the largest canonical document uses ${capacity.largestDescriptorBytes} of ${MAX_RECORD_BYTES} bytes. Documents over this per-record limit are rejected; this is separate from total catalog capacity.`);
  return { firstPublication: !previous, sequence: prepared.sequence, sources, added, changed, removed, spamConflicts,
    recordCount: prepared.records.length, baseline, summary, changes, documents: [...documents.values()],
    additions, removals, descriptorPayloads, capacity, notes };
}

export type PublicationReport = ReturnType<typeof publicationReport>;

function escape(value: string) {
  return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('\\', '&#92;').replaceAll('*', '&#42;').replaceAll('_', '&#95;')
    .replaceAll('|', '&#124;').replaceAll('`', '&#96;').replaceAll('[', '&#91;').replaceAll(']', '&#93;').replaceAll('\r', '').replaceAll('\n', '<br>');
}
function display(value: unknown, complete = false) {
  const text = JSON.stringify(value) ?? '(absent)';
  return escape(!complete && text.length > 500 ? `${text.slice(0, 500)}… (full value in review.json)` : text);
}

export function renderPublicationReview(report: PublicationReport, digest: string, compact = false, path: PublicationPath = 'review') {
  if (!/^0x[0-9a-f]{64}$/.test(digest)) throw new Error('Invalid review snapshot digest');
  const label = { review: 'Snapshot awaiting approval', upstream: 'Automatic upstream refresh',
    unchanged: 'No metadata changes', deferred: 'Refresh deferred pending local approval or reactivation' }[path];
  const lines = ['## Metadata publication review', '', `${label}: \`${digest}\``, ''];
  if (report.baseline) {
    const name = `metadata-${report.baseline.sequence}`;
    lines.push(`Compared with: ${report.baseline.url ? `[${name}](${report.baseline.url})` : name}${report.baseline.publishedAt ? ` (published ${escape(report.baseline.publishedAt)})` : ''}.`,
      `Baseline content digest: \`${report.baseline.contentDigest}\``, '');
  } else lines.push(report.firstPublication ? 'First publication; all records require review.' : 'Baseline publication details unavailable.', '');
  if (report.spamConflicts.length) {
    lines.push('### Spam classification conflicts', '',
      `${report.spamConflicts.length} flagged tokens are also curated as verified/default:`,
      ...report.spamConflicts.slice(0, compact ? 20 : report.spamConflicts.length).map(scope => `- ${escape(scope)}`), '');
    if (compact && report.spamConflicts.length > 20) lines.push('The full conflict list is in review.md and review.json.', '');
  }
  lines.push(`Records: ${report.recordCount}. Added: ${report.added.length}; changed: ${report.changed.length}; removed: ${report.removed.length}.`, '',
    '| Change category | Count |', '| --- | ---: |',
    `| Token details changed, excluding logo URLs | ${report.summary.tokenDetailsChanged} |`,
    `| Exact logo URLs changed | ${report.summary.logoUrlsChanged} |`,
    `| Descriptor schema references | ${report.summary.descriptorSchemaDocuments} documents / ${report.summary.descriptorSchemaRecords} records |`,
    `| Other changed records | ${report.summary.otherChangedRecords} |`, '',
    'Every URL and schema edit is reported. Signing and verification bind the exact logo URL; image content is not used to suppress URL changes.', '',
    '### Sources', '', '| Source | Previous revision | Prepared revision | Comparison |', '| --- | --- | --- | --- |');
  for (const source of report.sources) {
    const revision = source.url ? `[${source.revision.slice(0, 12)}](${source.url})` : escape(source.revision);
    const comparison = source.compareUrl ? `[View changes](${source.compareUrl})` : source.previousRevision === source.revision
      ? 'Unchanged' : source.previousRevision ? 'Changed' : 'Previous revision unavailable';
    lines.push(`| ${escape(source.name)} | ${source.previousRevision ? escape(source.previousRevision.slice(0, 12)) : 'Unavailable'} | ${revision} | ${comparison} |`);
  }
  const details: { label: string; fields: FieldChange[] }[] = [
    ...report.documents.map(document => ({ label: `${document.label} (${document.records.length} records; ${document.category})`, fields: document.fields })),
    ...report.changes.filter(change => change.kind !== 'descriptor').map(change => ({ label: change.id, fields: change.fields })),
    ...report.additions.filter(change => !change.afterRef).map(change => ({ label: `Added ${change.id}`, fields: [{ path: '/', after: change.after }] })),
    ...report.removals.filter(change => !change.beforeRef).map(change => ({ label: `Removed ${change.id}`, fields: [{ path: '/', before: change.before }] })),
    ...Object.entries(report.descriptorPayloads).flatMap(([digest, payload]) => {
      const added = report.additions.filter(row => row.afterRef === digest).length;
      const removed = report.removals.filter(row => row.beforeRef === digest).length;
      return [
        ...(added ? [{ label: `Added descriptor ${digest.slice(0, 14)} (${added} records)`, fields: [{ path: '/', after: payload }] }] : []),
        ...(removed ? [{ label: `Removed descriptor ${digest.slice(0, 14)} (${removed} records)`, fields: [{ path: '/', before: payload }] }] : []),
      ];
    }),
  ];
  lines.push('', '### Before / after', '');
  const limit = compact ? 20 : details.length;
  if (!details.length) lines.push('No field changes.');
  for (const item of details.slice(0, limit)) {
    lines.push(`**${escape(item.label.length > 200 ? `${item.label.slice(0, 200)}…` : item.label)}**`, '', '| Field (JSON Pointer) | Before | After |', '| --- | --- | --- |');
    for (const field of item.fields.slice(0, compact ? 10 : item.fields.length)) lines.push(`| ${escape(field.path)} | ${display(field.before, field.path === '/logoUrl')} | ${display(field.after, field.path === '/logoUrl')} |`);
    if (compact && item.fields.length > 10) lines.push('', 'Additional fields are included in review.md and review.json.');
    lines.push('');
  }
  if (details.length > limit) lines.push(`Showing ${limit} of ${details.length} entries; the complete list is in review.md and review.json.`, '');
  if (report.notes.length) lines.push('### Review notes', '', ...report.notes.map(note => `- ${escape(note)}`), '');
  lines.push('Download **prepared-metadata** from this run’s **Artifacts** section: **review.md** is the readable report, **review.json** contains complete field values and scopes, and **prepared.json** is the exact prepared snapshot.', '');
  return lines.join('\n');
}
