#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, readdir, readFile, realpath, writeFile } from 'node:fs/promises';
import path from 'node:path';

const USAGE = `Folder Integrity Monitor

Usage:
  node integrity-check.mjs init  <folder> <manifest.json> [--exclude relative/path ...]
  node integrity-check.mjs check <folder> <manifest.json> [--json]

Keep the manifest outside the scanned folder, in a trusted location.
Exit codes: 0 = success/unchanged; 1 = changes found; 2 = error.`;
const FORMAT = 'folder-integrity-monitor/v1';
const comparePaths = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function isInside(root, candidate) {
  const relative = path.relative(root, candidate);
  return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative));
}

async function hashFile(filePath) {
  const before = await lstat(filePath);
  if (!before.isFile()) throw new Error(`File type changed during scan: ${filePath}`);
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(filePath)) hash.update(chunk);
  const after = await lstat(filePath);
  if (!after.isFile() || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ino !== after.ino) {
    throw new Error(`File changed during scan: ${filePath}. Retry when the folder is idle.`);
  }
  return { size: after.size, sha256: hash.digest('hex') };
}

function validateExclusions(values) {
  if (!Array.isArray(values) || values.length > 1000) throw new Error('Invalid exclusion list.');
  for (const value of values) {
    if (typeof value !== 'string' || !value || value.includes('\\') || value.includes('\0') ||
        /^[a-z]:/i.test(value) || value.split('/').some(p => !p || p === '.' || p === '..')) {
      throw new Error(`Invalid exclusion: ${JSON.stringify(value)}. Use a relative path with forward slashes.`);
    }
  }
  return [...new Set(values)].sort(comparePaths);
}

function isExcluded(relative, exclusions) {
  return exclusions.some(value => relative === value || relative.startsWith(`${value}/`));
}

async function scan(root, exclusions = []) {
  const files = [];
  const skipped = [];
  const excluded = [];
  async function walk(directory, prefix = '') {
    const entries = await readdir(directory, { withFileTypes: true });
    entries.sort((a, b) => comparePaths(a.name, b.name));
    for (const entry of entries) {
      const absolute = path.join(directory, entry.name);
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (isExcluded(relative, exclusions)) { excluded.push(relative); continue; }
      // Never descend into symlinks, junctions or other non-regular entries.
      const info = await lstat(absolute);
      if (info.isSymbolicLink()) skipped.push(relative);
      else if (info.isDirectory()) await walk(absolute, relative);
      else if (info.isFile()) files.push({ path: relative, ...await hashFile(absolute) });
      else skipped.push(relative);
    }
  }
  await walk(root);
  files.sort((a, b) => comparePaths(a.path, b.path));
  skipped.sort(comparePaths);
  excluded.sort(comparePaths);
  return { files, skipped, excluded };
}

function validateManifest(manifest) {
  if (!manifest || manifest.format !== FORMAT || !Array.isArray(manifest.files)) {
    throw new Error('Invalid or unsupported manifest format.');
  }
  const exclusions = validateExclusions(manifest.exclusions ?? []);
  const seen = new Set();
  for (const entry of manifest.files) {
    if (!entry || typeof entry.path !== 'string' || entry.path.includes('\0') ||
        entry.path.startsWith('/') || entry.path.split('/').some(p => !p || p === '.' || p === '..') ||
        !Number.isSafeInteger(entry.size) || entry.size < 0 ||
        typeof entry.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(entry.sha256) || seen.has(entry.path) || isExcluded(entry.path, exclusions)) {
      throw new Error('Manifest contains malformed or duplicate file entries.');
    }
    seen.add(entry.path);
  }
  return { files: manifest.files, exclusions };
}

function diff(before, after) {
  const oldFiles = new Map(before.map(f => [f.path, f]));
  const newFiles = new Map(after.map(f => [f.path, f]));
  const added = [], removed = [], modified = [];
  for (const [name, current] of newFiles) {
    const previous = oldFiles.get(name);
    if (!previous) added.push(name);
    else if (current.size !== previous.size || current.sha256 !== previous.sha256) modified.push(name);
  }
  for (const name of oldFiles.keys()) if (!newFiles.has(name)) removed.push(name);
  return { added: added.sort(comparePaths), removed: removed.sort(comparePaths), modified: modified.sort(comparePaths) };
}

async function main(args) {
  if (args.length === 0 || args[0] === '--help' || args[0] === '-h') {
    console.log(USAGE);
    return 0;
  }
  const [command, folder, manifestArg, ...flags] = args;
  if (!['init', 'check'].includes(command) || !folder || !manifestArg) {
    throw new Error(`Invalid arguments.\n\n${USAGE}`);
  }
  let json = false, exclusions = [];
  for (let i = 0; i < flags.length; i++) {
    if (flags[i] === '--exclude' && command === 'init' && i + 1 < flags.length) exclusions.push(flags[++i]);
    else if (flags[i] === '--json' && command === 'check' && !json) json = true;
    else throw new Error(`Invalid option: ${flags[i]}.`);
  }
  exclusions = validateExclusions(exclusions);
  const root = await realpath(folder);
  if (!(await lstat(root)).isDirectory()) throw new Error('The scan target must be a directory.');
  const requestedManifest = path.resolve(manifestArg);
  const parent = await realpath(path.dirname(requestedManifest));
  const manifestPath = path.join(parent, path.basename(requestedManifest));
  if (isInside(root, manifestPath)) throw new Error('The manifest must be outside the scanned folder.');

  if (command === 'init') {
    const result = await scan(root, exclusions);
    await writeFile(manifestPath, JSON.stringify({ format: FORMAT, createdAt: new Date().toISOString(), exclusions, files: result.files }, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    console.log(`Baseline saved: ${result.files.length} files.`);
    if (result.skipped.length) console.log(`Skipped non-regular entries: ${result.skipped.map(v => JSON.stringify(v)).join(', ')}`);
    if (exclusions.length) console.log(`Exclusion rules saved: ${exclusions.map(v => JSON.stringify(v)).join(', ')}`);
    return 0;
  }

  const actualManifest = await realpath(manifestPath);
  if (isInside(root, actualManifest)) throw new Error('The manifest must be outside the scanned folder.');
  const before = validateManifest(JSON.parse(await readFile(actualManifest, 'utf8')));
  const current = await scan(root, before.exclusions);
  const changes = diff(before.files, current.files);
  const changed = changes.added.length + changes.removed.length + changes.modified.length > 0;
  const report = { status: changed ? 'changed' : 'unchanged', ...changes, skipped: current.skipped, exclusions: before.exclusions, excluded: current.excluded };
  if (json) console.log(JSON.stringify(report, null, 2));
  else {
    console.log(changed ? 'Changes detected:' : 'No changes detected.');
    for (const [kind, entries] of Object.entries(changes)) for (const name of entries) console.log(`${kind.toUpperCase()} ${JSON.stringify(name)}`);
    if (current.skipped.length) console.log(`Skipped non-regular entries: ${current.skipped.map(v => JSON.stringify(v)).join(', ')}`);
    if (before.exclusions.length) console.log(`Excluded by saved rules: ${current.excluded.map(v => JSON.stringify(v)).join(', ') || '(none currently present)'}`);
  }
  return changed ? 1 : 0;
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (error) {
  console.error(`Error: ${error.message}`);
  process.exitCode = 2;
}
