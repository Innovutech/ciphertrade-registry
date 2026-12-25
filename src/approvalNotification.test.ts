import test from 'node:test';
import assert from 'node:assert/strict';
import { notifyApproval, finishApproval, preparationFailed, upstreamFailed } from '../scripts/approval-notification.mjs';

const context = { repository: 'example/registry', runId: '101', runNumber: 5, digest: `0x${'a'.repeat(64)}` };
const reviewers = ['reviewer'];
const report = {
  added: ['token:1:new'], changed: ['token:1:existing'], removed: [], recordCount: 20,
  summary: { logoUrlsChanged: 1 }, spamConflicts: [], baseline: { sequence: 123 },
  sources: [{ name: 'curated', revision: 'a'.repeat(40), previousRevision: 'b'.repeat(40) }],
  changes: [{ id: 'token:1:existing', fields: [{ path: '/name', before: 'old', after: '@outsider ``` </details>' }] }],
  additions: [{ id: 'token:1:new' }], removals: [],
};
const empty = { ...report, added: [], changed: [], removed: [], changes: [], additions: [], summary: { logoUrlsChanged: 0 } };

function fixture() {
  const issues: any[] = [], calls: any[] = [], comments: any[] = [];
  const api = async (method: string, path: string, body?: any) => {
    calls.push({ method, path, body });
    if (method === 'GET' && path.includes('/comments?')) {
      return calls.filter(call => call.method === 'POST' && call.path === path.split('?')[0])
        .map(call => ({ body: call.body.body, user: { login: 'github-actions[bot]' } }));
    }
    if (method === 'GET') return structuredClone(issues);
    if (path === 'issues' && method === 'POST') {
      const number = issues.length + 1;
      const issue = { number, html_url: `https://github.com/example/registry/issues/${number}`, state: 'open', user: { login: 'github-actions[bot]' }, ...body };
      issues.unshift(issue);
      return structuredClone(issue);
    }
    if (path.endsWith('/comments')) { comments.push(body.body); return { id: comments.length }; }
    const issue = issues.find(row => path === `issues/${row.number}`);
    assert.ok(issue);
    Object.assign(issue, body);
    return structuredClone(issue);
  };
  return { api, issues, calls, comments };
}

test('an approval issue contains the exact digest, changes and reviewer notification while upstream mentions stay inert', async () => {
  const f = fixture();
  const issue = await notifyApproval(f.api, context, report, reviewers);
  assert.equal(f.issues.length, 1);
  assert.deepEqual(issue.assignees, reviewers);
  assert.ok(issue.body.includes(context.digest));
  assert.ok(issue.body.includes('1 added, 1 changed, 0 removed'));
  assert.ok(issue.body.includes('actions/runs/101#artifacts'));
  assert.ok(issue.body.includes('compare/' + 'b'.repeat(40)));
  assert.ok(issue.body.includes('@reviewer'));
  assert.match(issue.body, /scheduled upstream-only updates.*never supersede a pending manual review/);
  assert.doesNotMatch(issue.body, /every exact logo URL edit require approval/);
  assert.ok(!issue.body.includes('@outsider'));
  assert.ok(!issue.body.includes('``` </details>'));
  assert.ok(issue.body.includes('\\u0040outsider'));
});

test('Jupiter source digests appear without pretending to be git revisions', async () => {
  const notify = (revision: string) => notifyApproval(fixture().api, context, {
    ...report, sources: [...report.sources, { name: 'jupiter', revision }],
  }, reviewers);
  const digest = 'd'.repeat(64);
  const issue = await notify(digest);
  assert.ok(issue.body.includes(digest));
  assert.match(issue.body, /Jupiter verified.*reader compatibility/);
  await assert.rejects(notify('d'.repeat(40)), /Invalid notification source/);
});

test('the first mainnet publication is called out on the approval issue, not on normal updates', async () => {
  const first = await notifyApproval(fixture().api, context, { ...report, added: ['networks:solana:v1:mainnet'] }, reviewers);
  assert.match(first.body, /First Solana mainnet publication/);
  const next = await notifyApproval(fixture().api, context, { ...report, changed: ['networks:solana:v1:mainnet'] }, reviewers);
  assert.doesNotMatch(next.body, /First Solana mainnet publication/);
});

test('a newer batch reuses one issue, reopens it and posts a fresh notification; retries do not duplicate it', async () => {
  const f = fixture();
  await notifyApproval(f.api, context, report, reviewers);
  f.issues[0].state = 'closed';
  const newer = { ...context, runId: '102', runNumber: 6, digest: `0x${'b'.repeat(64)}` };
  await notifyApproval(f.api, newer, report, reviewers);
  await notifyApproval(f.api, newer, report, reviewers);
  assert.equal(f.issues.length, 1);
  assert.equal(f.issues[0].state, 'open');
  assert.equal(f.comments.length, 1);
  assert.ok(f.comments[0].includes('@reviewer'));
  assert.ok(f.issues[0].body.includes(newer.digest));
  assert.ok(!f.issues[0].body.includes(context.digest));
});

test('older preparations and publication completions cannot overwrite or close a newer request', async () => {
  const f = fixture();
  await notifyApproval(f.api, { ...context, runId: '102', runNumber: 6 }, report, reviewers);
  const before = JSON.stringify(f.issues);
  await notifyApproval(f.api, context, report, reviewers);
  await finishApproval(f.api, context, 'success', reviewers, '999');
  assert.equal(JSON.stringify(f.issues), before);
  assert.equal(f.comments.length, 0);
});

test('successful publication closes only its own approval issue with the exact release link', async () => {
  const f = fixture();
  await notifyApproval(f.api, context, report, reviewers);
  await finishApproval(f.api, context, 'success', reviewers, '999');
  await finishApproval(f.api, context, 'success', reviewers, '999');
  assert.equal(f.issues[0].state, 'closed');
  assert.ok(f.issues[0].body.includes('**Status:** Published'));
  assert.equal(f.comments.length, 1);
  assert.ok(f.comments[0].includes('/releases/tag/metadata-999'));
});

test('a failed publication leaves a visible open request and alerts its reviewer', async () => {
  const f = fixture();
  await notifyApproval(f.api, context, report, reviewers);
  await finishApproval(f.api, context, 'failure', reviewers);
  assert.equal(f.issues[0].state, 'open');
  assert.ok(f.issues[0].body.includes('Publication failure'));
  assert.ok(f.comments[0].includes('@reviewer'));
});

test('a no-change preparation creates no issue and closes an obsolete request', async () => {
  const f = fixture();
  await notifyApproval(f.api, context, empty, reviewers);
  assert.equal(f.issues.length, 0);
  await notifyApproval(f.api, context, report, reviewers);
  await notifyApproval(f.api, { ...context, runId: '102', runNumber: 6, reviewRequired: false }, empty, reviewers);
  await finishApproval(f.api, context, 'cancelled', reviewers);
  assert.equal(f.issues[0].state, 'closed');
});

test('required source-only review opens a manual request once even with zero payload changes', async () => {
  const f = fixture();
  const required = { ...context, reviewRequired: true };
  const issue = await notifyApproval(f.api, required, empty, reviewers);
  assert.match(issue.title, /local source inputs changed/);
  assert.match(issue.body, /Awaiting approval/);
  assert.match(issue.body, /0 added, 0 changed, 0 removed/);
  assert.match(issue.body, /@reviewer.*no payload changes/);
  assert.ok(issue.body.includes(context.digest));
  await notifyApproval(f.api, required, empty, reviewers);
  assert.equal(f.issues.length, 1);
  assert.equal(f.comments.length, 0);
  await finishApproval(f.api, required, 'success', reviewers, '999');
  assert.equal(f.issues[0].state, 'closed');
});

test('retrying a notification after a comment delivery failure still alerts the reviewer', async () => {
  const f = fixture();
  await notifyApproval(f.api, context, report, reviewers);
  const newer = { ...context, runId: '102', runNumber: 6 };
  const failing = async (method: string, path: string, body?: any) => {
    if (method === 'POST' && path.endsWith('/comments')) throw new Error('Transient comment failure');
    return f.api(method, path, body);
  };
  await assert.rejects(notifyApproval(failing, newer, report, reviewers), /Transient/);
  await notifyApproval(f.api, newer, report, reviewers);
  assert.equal(f.comments.length, 1);
  assert.ok(f.comments[0].includes('@reviewer'));
});

test('a user-created lookalike issue cannot intercept approval updates', async () => {
  const f = fixture();
  await notifyApproval(f.api, context, report, reviewers);
  f.issues[0].user.login = 'outsider';
  const body = f.issues[0].body;
  await notifyApproval(f.api, { ...context, runId: '102', runNumber: 6 }, report, reviewers);
  assert.equal(f.issues.length, 2);
  assert.equal(f.issues[1].body, body);
});

test('a failure before artifact creation still notifies reviewers and can be replaced by a valid batch', async () => {
  const f = fixture();
  await preparationFailed(f.api, context, reviewers);
  assert.equal(f.issues[0].state, 'open');
  assert.ok(f.issues[0].body.includes('@reviewer'));
  assert.ok(f.issues[0].body.includes('Preparation failed'));
  await notifyApproval(f.api, { ...context, runId: '102', runNumber: 6 }, report, reviewers);
  assert.equal(f.issues.length, 1);
  assert.ok(f.issues[0].body.includes('Awaiting approval'));
});

test('a failed newer preparation alerts once without destroying an earlier valid approval request', async () => {
  const f = fixture();
  await notifyApproval(f.api, context, report, reviewers);
  const before = f.issues[0].body;
  const failed = { ...context, runId: '102', runNumber: 6 };
  await preparationFailed(f.api, failed, reviewers);
  await preparationFailed(f.api, failed, reviewers);
  assert.equal(f.issues[0].body, before);
  assert.equal(f.comments.length, 1);
  assert.ok(f.comments[0].includes('@reviewer'));
});

test('automatic upstream failure alerts are independent of pending manual review in both directions', async () => {
  const f = fixture();
  const manual = await notifyApproval(f.api, context, report, reviewers);
  const failed = { repository: context.repository, runId: '102', runNumber: 6 };
  const upstream = await upstreamFailed(f.api, failed, reviewers);
  await upstreamFailed(f.api, failed, reviewers);
  assert.equal(f.issues.length, 2);
  assert.deepEqual(f.issues[1], manual);
  assert.deepEqual(upstream.assignees, reviewers);
  assert.match(upstream.body, /@reviewer.*signing or publication failed.*actions\/runs\/102/);
  assert.match(upstream.body, /not an approval request/);
  assert.equal(f.comments.length, 0);
  await finishApproval(f.api, context, 'success', reviewers, '999');
  assert.equal(f.issues[1].state, 'closed');
  assert.deepEqual(f.issues[0], upstream);
});

test('upstream failures reuse one issue, notify once per run and ignore stale runs and closed retries', async () => {
  const f = fixture();
  await upstreamFailed(f.api, context, reviewers);
  f.issues[0].state = 'closed';
  await upstreamFailed(f.api, context, reviewers);
  assert.equal(f.issues[0].state, 'closed');
  const newer = { ...context, runId: '102', runNumber: 6 };
  await upstreamFailed(f.api, newer, reviewers);
  await upstreamFailed(f.api, newer, reviewers);
  await upstreamFailed(f.api, context, reviewers);
  assert.equal(f.issues.length, 1);
  assert.equal(f.issues[0].state, 'open');
  assert.match(f.issues[0].body, /actions\/runs\/102/);
  assert.equal(f.comments.length, 1);
  assert.match(f.comments[0], /@reviewer.*actions\/runs\/102/);
});
