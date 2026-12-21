import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, unlink, readFile, symlink, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const cli = fileURLToPath(new URL('./integrity-check.mjs', import.meta.url));
function run(...args) {
  const result = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  if (result.error) throw result.error;
  return result;
}

async function fixture(t) {
  const temp = await mkdtemp(path.join(tmpdir(), 'folder-integrity-test-'));
  t.after(async () => { await rm(temp, { recursive: true, force: true }); });
  const root = path.join(temp, 'scan');
  const manifest = path.join(temp, 'baseline.json');
  await mkdir(path.join(root, 'nested'), { recursive: true });
  await writeFile(path.join(root, 'original.txt'), 'original\n');
  await writeFile(path.join(root, 'nested', 'remove.txt'), 'remove\n');
  return { root, manifest, temp };
}

test('initial baseline and unchanged comparison', async t => {
  const { root, manifest } = await fixture(t);
  assert.equal(run('init', root, manifest).status, 0);
  const result = run('check', root, manifest, '--json');
  assert.equal(result.status, 0);
  assert.deepEqual(JSON.parse(result.stdout), { status: 'unchanged', added: [], removed: [], modified: [], skipped: [], exclusions: [], excluded: [] });
});

test('detects nested deletion, new file and same-size content modification', async t => {
  const { root, manifest } = await fixture(t);
  assert.equal(run('init', root, manifest).status, 0);
  await writeFile(path.join(root, 'original.txt'), 'changed!\n');
  await unlink(path.join(root, 'nested', 'remove.txt'));
  await writeFile(path.join(root, 'with spaces.txt'), 'new');
  const result = run('check', root, manifest, '--json');
  assert.equal(result.status, 1);
  assert.deepEqual(JSON.parse(result.stdout), { status: 'changed', added: ['with spaces.txt'], removed: ['nested/remove.txt'], modified: ['original.txt'], skipped: [], exclusions: [], excluded: [] });
});

test('does not overwrite a baseline or accept one within the monitored folder', async t => {
  const { root, manifest } = await fixture(t);
  assert.equal(run('init', root, manifest).status, 0);
  const before = await readFile(manifest, 'utf8');
  assert.equal(run('init', root, manifest).status, 2);
  assert.equal(await readFile(manifest, 'utf8'), before);
  assert.match(run('init', root, path.join(root, 'unsafe.json')).stderr, /outside/);
});

test('malformed baseline returns an error', async t => {
  const { root, manifest } = await fixture(t);
  await writeFile(manifest, JSON.stringify({ format: 'folder-integrity-monitor/v1', files: [{ path: '../bad', size: 0, sha256: '0'.repeat(64) }] }));
  assert.equal(run('check', root, manifest).status, 2);
});

test('saved exclusions consistently omit matching subtrees and future files', async t => {
  const { root, manifest } = await fixture(t);
  await mkdir(path.join(root, 'nested-copy'));
  assert.equal(run('init', root, manifest, '--exclude', 'nested', '--exclude', 'scratch.txt').status, 0);
  await writeFile(path.join(root, 'nested', 'new.txt'), 'not monitored');
  await writeFile(path.join(root, 'scratch.txt'), 'not monitored');
  await writeFile(path.join(root, 'nested-copy', 'visible.txt'), 'monitored');
  const result = run('check', root, manifest, '--json');
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout);
  assert.deepEqual(report.added, ['nested-copy/visible.txt']);
  assert.deepEqual(report.excluded, ['nested', 'scratch.txt']);
  assert.deepEqual(report.exclusions, ['nested', 'scratch.txt']);
});

test('rejects unsafe exclusion paths and check-time scope changes', async t => {
  const { root, manifest } = await fixture(t);
  assert.equal(run('init', root, manifest, '--exclude', '../outside').status, 2);
  assert.equal(run('init', root, manifest, '--exclude', '/absolute').status, 2);
  assert.equal(run('init', root, manifest).status, 0);
  assert.equal(run('check', root, manifest, '--exclude', 'nested').status, 2);
});

test('existing manifests without exclusions remain compatible', async t => {
  const { root, manifest } = await fixture(t);
  assert.equal(run('init', root, manifest).status, 0);
  const data = JSON.parse(await readFile(manifest, 'utf8'));
  delete data.exclusions;
  await writeFile(manifest, JSON.stringify(data));
  assert.equal(run('check', root, manifest).status, 0);
});

test('reports symlinks without reading their targets', async t => {
  const { root, manifest, temp } = await fixture(t);
  const external = path.join(temp, 'outside.txt');
  await writeFile(external, 'not part of the scan');
  try { await symlink(external, path.join(root, 'link.txt'), 'file'); }
  catch (err) { if (['EPERM', 'EACCES', 'ENOSYS'].includes(err.code)) { t.skip('Symlink creation not permitted on this system'); return; } throw err; }
  assert.equal(run('init', root, manifest).status, 0);
  const result = run('check', root, manifest, '--json');
  assert.equal(result.status, 0);
  assert.deepEqual(JSON.parse(result.stdout).skipped, ['link.txt']);
  assert.equal(JSON.parse(await readFile(manifest, 'utf8')).files.some(f => f.path === 'link.txt'), false);
});
