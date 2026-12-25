# CipherTrade Registry

Signed public configuration, token metadata and ERC-7730 Clear Signing descriptors for CipherTrade.

- `catalog/`: curated assets, networks and domain records.
- `src/`: source importers, validation and signing.
- `trust/`: public keys, trust policy and reviewer configuration.
- `.github/workflows/`: CI and approved publication.

Sources include CipherTrade's curated catalog, Trust Wallet assets, Jupiter verified
Solana tokens and the ERC-7730 registry. Trust Wallet artwork never grants verification.

## Solana v1 change review

For first inclusion, run **Publish signed metadata** manually on `main`
and check **Review first inclusion of Solana v1** (`include_solana_v1`).
The checkbox defaults to off. A push, a scheduled run or an unchecked
dispatch cannot add a new Solana feed. After the first approved release,
these runs refresh the already published feeds from the pinned checkouts.
Leaving the box unchecked does not remove existing coverage. If a later
run supersedes the first unapproved review, dispatch again with the box
checked.

The digest step authenticates the previous release, then adds the requested
network, asset and SPL records to the same snapshot as EVM. It checks the
curated and Trust Wallet revisions and rejects an empty requested SPL feed.
Review the **entire** batch, including unrelated changes, through
`metadata-review`. Check the RPC and genesis, default mints, spam conflicts,
and reader compatibility before approving. Dispatch is not approval.
Role signing and renewal do not read this input or re-import sources.
Renewal reissues only the authentic last release. No wallet feature switch
or swap route is enabled by this workflow.

### Jupiter verified tokens

Deploy compatible full-publication readers first. On mainnet, dispatch **Publish
signed metadata** with `include_jupiter_verified` for the first review. Once
approved, subsequent upstream refreshes include this source automatically. Signing
and renewal never fetch it. For local preparation, append `--jupiter-verified`
to the command with both Solana flags below.

Preparation requests `https://api.jup.ag/tokens/v2/tag?query=verified` once,
without wallet information or a swap API key. Only verified, non-suspicious
entries qualify. Both `strict` and `community` together map to `official`;
other qualifying entries map to `community`. Each gets `isDefault: true`.
These are publisher rules, not app-side tags, swap permissions or market IDs.

Curated entries take precedence. Trust Wallet spam vetoes an import; reuse
pinned artwork only when mint and decimals match. Rebuild from fresh sources
so delisted mints lose the inherited classification. Review changes and
removals against the normalized SHA-256 digest, not live price or volume data.
The single response must arrive within 20 seconds and fit 16 MiB. Incomplete
responses, fewer than 3,000 qualifying entries, or loss of more than 250 or
10% of previously imported identities block preparation for investigation.
These checks do not cap token eligibility or alter the last approved release.

### Local preparation

`node src/cli.ts prepare work/config.json work/prepared.json --solana-v1`
opts in locally. Running the local preparation command without flags still
omits Solana.
Use a Trust Wallet checkout matching the 40-character commit in
`revisions.trustWallet`. The importer reads only SPL metadata with a matching
case-sensitive mint under `blockchains/solana/assets/<mint>/info.json`.
Accepted statuses are `active`, `abandoned` and `spam`; only the last sets
`spam: true`. Optional PNG URLs are pinned to that commit and mint. No
classification or mainnet RPC configuration is inferred.

The same flag includes two `networks` records from the protocol:
`solana:v1:devnet` (configuration) and `solana:v1:devnet:assets` (native SOL
and the reviewed Devnet token list). The catalog uses the bootstrap artwork
pin. Its mints, programs, decimals, default and verified flags come from the
Devnet catalog, never from mainnet discovery or an artwork URL. Both records
must match the signer and sequence of `networks:chains`.

For local mainnet preparation, append `--solana-mainnet-v1` to the command
above. The pinned curated checkout must contain `catalog/solana.mainnet.json`.
Its `network` and `assets` are the two complete reviewed payloads. Missing
or invalid input fails preparation; no bundled defaults are merged. Neither
Solana catalog switch is accepted by the signing command or inside GitHub Actions.
The workflow uses the separate change-review input described above.

The full genesis hash and native SOL units identify the cluster. Review
public HTTPS RPC and explorer endpoints (one `{hash}` outside the origin)
and verify the RPC genesis before use. Review each mint, token program and
decimals against chain data independently. Use exact-case mint-specific
Trust Wallet artwork URLs pinned to a commit. Only verified entries may be
defaults or carry a market ID. The separate Trust Wallet mint feed never
sets these fields; flagged conflicts appear in the review. The catalog can
replace or remove entries, including all SPL defaults, without changing
the scope or affecting mint discovery.

All Solana rows stay in the flat review and role-signing inputs. Only the
final release separates the optional mainnet configuration pair into inline
`solanaMainnetV1` records alongside the unchanged `solanaV1` section. The
pair must match the signer, sequence and lifetime of `networks:chains`.
Individual mainnet tokens
match a legacy token signer and sequence. The combined limits remain 100,000
records and 64 MiB per artifact. Each mainnet response, including the signed
record envelope, must fit the client's 192 KiB budget. Upgrade full-release
readers and clients that still require the original exact mainnet values
before changing those values. Renewals preserve the authenticated snapshot, including older
publications without assets. A later change review can remove individual
mainnet mints, but cannot drop the entire mainnet token feed or either
previously published Devnet scope or mainnet configuration pair. Devnet
assets require the Devnet configuration.

## dApp directory

`catalog/dapps.json` is a separate curated directory. Preparation discovers PNG
logos from the pinned Trust Wallet `dapps/` tree; those entries have hostname-only
names, no descriptions, and are unverified. Explicit curated fields override
discovery and can add apps absent from Trust Wallet. `verified: true` is a reviewed
identity assertion, not a contract audit or a browser security-check bypass.

Each entry has a canonical `host`; optional `name`, `description`, `canonicalUrl`,
`logoUrl`, `verified`, `enabled`, `domainAliases`, and `searchAliases` customize it.
Canonical URLs must be HTTPS on that host. Domain aliases explicitly merge
discovered identities; search aliases are keywords only. Keep disabled entries as
`enabled: false, verified: false` to suppress upstream rediscovery. Duplicate or
conflicting identities fail preparation. Invalid external asset names are reported
and skipped. Curated SVG/PNG logos may use public HTTPS URLs; discovered logo URLs
are pinned to the exact Trust Wallet source commit.

Records use `domains` / `dapp:<host>` under the existing configuration signing
role, without changing the `domains` trusted-site pattern scope. They do not belong
in chain configuration or bundled network files. Publish updated API/schema support
before introducing these scopes. Existing review, signature expiry, monotonic
publication versions, and content-preserving renewal apply unchanged.

### COTI Mode 3 LP rollout

Keep `token_families.<chainId>.json` compatible with installed wallets (modes
0-2). Preparation adds reviewed `token_families.v2-additions.<chainId>.json`
entries only to `token-families:<chainId>:v2`. Both network records are signed
independently in the same publication, including empty records on other chains.
The COTI v2 scope identifies the Mode 3 LP as a public ERC-20. Legacy bundled
fallbacks still use only the legacy scope.

Deploy dual-scope support to full-publication readers before approving the new
catalog. The existing CipherTools COTI subset reader selects network scopes
ending in `:2632500`, so it ignores `:2632500:v2` and keeps validating legacy.
An indexer that needs v2 policy must explicitly select and verify the exact new
scope; discovering Mode 3 holdings is a separate classifier capability.
Wallet API clients opt in with `tokenFamilyVersion=2` on GET `/tokens/metadata`,
`/wallet/tokens` (including cursor pages), and `/search`. The response marker
sits beside the original signed `tokenFamilyConfig` body, nested under
`tokens.metadata` for search. Do not infer the scope from the catalog revision.

## Development

Requires Node.js 24 or later.

```sh
npm ci --ignore-scripts
npm test
```

### Configuration tests

The catalog is the source of truth for configurable values. Tests against it
must validate schemas, completeness, signatures, size limits and faithful
signed/release output, not pin current RPC providers, explorer URLs, contract
addresses, network membership, ordering, asset lists or record counts.
Use isolated synthetic catalogs for specific values and behavioral edge cases,
including valid additions, replacements and removals. A valid catalog update
within the protocol's limits must not require matching edits to test constants.

## Publishing

Each new local revision requires reviewer approval. Routine upstream updates
on the approved revision publish automatically. A separate scheduled workflow
renews the last approved catalog without importing upstream changes. All three
paths use the same serialized signer. Consumers verify short-lived records using trusted public keys;
root-authorized publishing keys can have non-expiring authorization.
Private keys belong in protected signing environments, never in this repository.

### Automatic upstream refresh

- Approve the first batch after merging this workflow through `metadata-review`.
  Each new `main` commit triggers review, even when only code changes. Approval
  covers the exact combined snapshot, including any external updates in it.
- Monday and Thursday at 08:00 UTC, or on explicit dispatch, an upstream-only
  change can publish without a reviewer prompt. This includes Trust Wallet
  metadata, logos, spam and unverified dApp discovery, existing Jupiter imports,
  and display-only ERC-7730 descriptors. It does not activate new feeds.
- The signed CipherTrade token, asset and dApp revisions identify the approved
  local commit. Preparation and finalization check it against the checkout and
  workflow SHA, the authenticated baseline and the protected record set. Neither
  the trigger, release notes nor unsigned provenance authorize a refresh.
  Network settings, local token catalogs and classifications, trusted domains,
  dApp identity, position policies and trust must remain unchanged.
- Scheduled runs defer when the local revision is not approved or a review is
  waiting. They do not cancel the review, replace its issue or approve local
  edits. Use **Run workflow** to request a fresh review after a failed or
  expired local run. A failed automatic publication alerts reviewers separately.
- To pause automatic upstream publication, set the repository Actions variable
  `METADATA_UPSTREAM_PAUSED` to `true`. Remove it to resume (any nonempty value
  pauses). While paused, dispatching a changed batch requires review. This
  switch does not disable renewals or recall releases already being signed.
- Ordinary renewals keep using the signed catalog even while local edits wait.
  If the trust policy itself changes, publish it through manual review before
  the next renewal. Automated signing stops instead of adopting unapproved
  policy changes or falling back to potentially revoked permissions.

Protect changes to the publisher, workflows and trust settings on `main` at
merge time. The publication gate is not a substitute for review of code that
implements the gate itself. Upstream metadata can still be wrong: its existing
validators and source limits run before signing, not a human review of each edit.

### Record validity and renewal

New signed records use these publisher lifetimes, within the existing consumer
verifier ceilings; the public release and statement schemas are unchanged:

| Kind | Issued validity | Existing verifier ceiling |
| --- | --- | --- |
| `networks` (chains and all per-chain configuration, including token catalogs) | 30 days | 30 days |
| `token`, `asset` (identity and presentation) | 30 days | 90 days |
| `classification`, `descriptor` | 30 days | 30 days |
| `domains` (trusted-site patterns and every `dapp:*` record) | 7 days | 7 days |

Each record is also capped by the prepared upper deadline, its actual signing
key's authorization expiry, and the signed trust policy expiry. A short-lived key
or domain record does not shorten unrelated records. Non-expiring authorization
never makes a record non-expiring. The existing `preparedDigest` format still
binds payloads, sources, scopes, sequence, issue time, deadline and catalog base;
descriptor artifact compaction does not change that digest. Assembly verifies
the exact per-record deadline, not a global expiry shared by all signing roles.

Renewal authenticates the last published catalog at its original issue times,
even after those records expire, then rechecks current root-authorized policy,
key identity/roles, revocations and sequence floors. It renews only those approved
payloads. It cannot import pending additions, substitute a prepared review, or
bootstrap a first publication without review. An awaiting change batch and its
approval digest stay untouched; identical-content renewals do not supersede its
catalog base. Historical verification is for renewal/review only, not permission
for consumers to use expired records.

Activation is separate from delivery:

- `publish.yml` prepares changes for review or automatic upstream refresh as
  described above. An unchanged approved revision with no content changes is a no-op.
- `renew.yml` runs Monday/Thursday at 09:00 UTC or by explicit dispatch, only on
  `main` with `METADATA_AUTORENEW_ENABLED=true`. Its next run on this code issues
  the new lifetimes without approving pending changes. A push alone does not
  re-sign an existing release; dispatch is needed only to activate before the
  next enabled schedule. Both paths use the same serialized signing writer.
- Installing an already-published approved renewal does not change its signed
  validity. The API downloader must separately validate, install and serve it.
  A successful GitHub auto-renewal can coexist with failed VPS delivery, as in
  the observed delivery incident. Do not resolve that failure by approving an
  unrelated waiting batch. Consumer cache/startup scope isolation is separate
  from this publisher's issuance policy.

### Delivery and expiry alerts

`monitor-delivery.yml` checks production at minute 17 every six hours UTC, or by
explicit dispatch. It has no signing secrets, approval environment, release-write
permission or workflow-dispatch calls. A push does not run the check immediately;
its schedule becomes available when the workflow reaches the default branch.

The actual public endpoint is
`https://api.ciphertrade.org/chains?configuration=static`: the body is the signed
`networks:chains` payload and `Cipher-Metadata` also carries the complete signed
`domains:domains` trusted-site pattern catalog. There is no separate public
`/domains` endpoint. `Cipher-Metadata-Trust` authenticates the response policy.
Plain `/chains` may contain runtime availability, so it is not used for this check.
The API header packer may omit an additional domain record when the combined
header budget is exceeded. Publisher signing/assembly already rejects a chains
and domains pair that exceeds that budget; the monitor still treats missing
domains as a delivery failure, never a healthy chains-only response. Tests cover
both the current domain catalog and an oversized, omitted domain payload.
The monitor validates each required scope independently, including current trust
revocations/authority, and compares its signed sequence with the newest published
`metadata-*` GitHub release. It fetches only this bounded response and release
metadata, not a full descriptor catalog. Optional authenticated dApp search is not
an exhaustive delivery probe; dApp record expiry remains seven days.

Alerts cover HTTP/network failures, missing/invalid/expired proofs, mixed serving
versions, release lag beyond a two-hour delivery grace period, validity remaining
at or below 48 hours (including finite authority), incomplete/unreadable releases,
and no release for five days. Chains can remain healthy while domains alert.
Strict validation of every record in a new release remains the API updater's job.

The monitor creates/reopens **Metadata delivery or expiry needs attention**, a
separate bot-owned issue assigned to the existing allowlisted `metadata-review`
reviewers. New problems and daily UTC reminders post fresh mentions; retries are
deduplicated. Recovery comments and closes only that monitor issue. Pending
approval issues are never modified, approved or closed by this check. GitHub
inbox, email and mobile notifications still depend on each reviewer's settings.
If GitHub or reviewer lookup itself is unavailable, the workflow fails visibly;
it cannot deliver an issue notification through an unavailable GitHub service.

CI, preparation, notification, signing and delivery monitoring all pin the
API-approved Node `24.22.1`. Workflow tests reject a mismatched runtime pin.

### Focused verification

Use synthetic keys only. Run these suites sequentially on the verification host;
neither command approves, signs a production release or dispatches a workflow:

```sh
node --test --test-concurrency=1 src/publicationValidity.test.ts src/publicationLifecycle.test.ts src/publisher.test.ts src/deliveryMonitor.test.ts src/approvalNotification.test.ts src/workflows.test.ts
node --test --test-concurrency=1 src/*.test.ts
```

Every curated public network must declare boolean `isTestnet`, including `false`
for mainnets. Historical records without it remain verifiable; new preparation
requires explicit classification. Deploy updated consumers before publishing a
catalog with a new field, since older consumers reject unknown network fields.

### Reviewing a change

When a manual review is required, one GitHub issue assigned to the configured reviewers links to
the exact batch, source comparisons and before/after report. A new candidate
updates that issue and posts a fresh mention; publication closes it. Enable GitHub
and email notifications for participating conversations in your personal settings
to receive these alerts. Workflow completion notifications alone do not cover a
job that is still waiting for approval.
Preparation failures also alert the reviewers, including failures before a report
can be created; an earlier valid approval request remains available.

New manual preparations supersede older unsigned manual preparations and unapproved review jobs.
Every comparison is against the last published catalog, so still-needed changes
remain visible in the latest batch. Already approved signing is serialized
separately and is not cancelled by a newer review request. A failed preparation
leaves the previous approval request available. Snapshots and reports are retained
for 35 days, beyond GitHub's 30-day environment approval wait limit.

The prepare job's Actions summary links to the baseline release and exact source
comparisons, counts exact logo URL edits and groups descriptor documents,
and shows before/after field values. Download the `prepared-metadata` artifact
for `review.md` (readable report), `review.json` (complete values and scopes), and
`prepared.json` (the snapshot bound to approval).

Every logo URL edit shows the complete old and new URLs. Signing and verification continue to bind the
exact URL. Image content is not compared or used to suppress URL changes.
Schema-reference edits remain visible on both automatic and reviewed runs.

Descriptor documents are stored once and referenced by digest in prepared and
signed-role artifacts, as they already are in published releases. Review JSON
uses `descriptorPayloads` for descriptor additions/removals and `documents` for
shared field changes; every affected scope remains listed. These references do
not change approval digests, signed statements, or the public release format.
Review notes warn when a descriptor reaches 90% of the existing 192 KiB canonical
record limit. Formatted input files have a separate bounded 1 MiB read allowance.

Releases also retain `review-provenance.json` for future source comparisons. It is
informational and is matched to the verified catalog digest; consumers continue
to use `publication.json` and `publication.sha256` without a protocol change.

## Position action policies

The existing `publication.json` carries one ordinary `descriptor` record per
curated chain, scoped exactly to `position-actions:v1:<chainId>` (positive
canonical decimal). Its payload is `{"schemaVersion":1,"policies":[...]}`.
Only `catalog/position-actions.<chainId>.json` supplies these records; every
policy must pass the shared parser and match the chain in the filename.
External ERC-7730 registry records remain display-only.

Change the curated file through normal metadata review. Removing policies
replaces the entire chain catalog; removing a previously published file
produces a reviewed empty catalog at the same scope. Renewal re-signs only
the authenticated previous contents (including an empty catalog); it never
imports a pending file. Publications predating these records remain valid.
There is no separate key, approval, release, endpoint, or renewal switch.

The unsigned candidates cover all 33 actions in the initial templates: four
Carbon strategy actions on each of Ethereum and COTI, plus nine CipherDEX
order actions and sixteen liquidity actions on COTI. The [deployment evidence](evidence/position-actions-v1.json)
records the source commits, per-chain observation blocks, and exact inputs used
to reproduce both catalogs. The publisher never imports that evidence or fetches
deployment data during preparation, signing or renewal.

Carbon binds both proxies to their observed runtime hashes, EIP-1967
implementations and implementation runtime hashes. CipherDEX still requires
the native deployment and execution validators; a book identity alone is not
trading permission. Public order amendment pins the revision derived from the
committed indexer policy, corroborated by the public endpoint. For an upgrade
or revision change, repeat the evidence checks and submit the new catalog to
ordinary metadata review. These observations are not approvals.

The existing authenticated wallet positions response body may include
`positionPolicies: { trust, record }`. There is no policy transport header.
`trust` is the signed metadata trust policy; `record` is the original signed
descriptor record for the requested chain, or `null` if none is available.
Verify trust and the record's kind, exact chain scope, signature, digest,
sequence and validity before using its parsed policies. An omitted field or
a null record grants no authority; neither is a signed empty catalog.
The shared engine still requires the specified native validation at execution.
