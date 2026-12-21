# Folder Integrity Monitor

A small, offline file-integrity checker for security students, home labs and developers. Create a SHA-256 baseline of a directory, then compare future scans to identify added, removed or modified regular files. No third-party packages, account, internet connection or administrator access are required.

## Quick start

Requires Node.js 20 or newer. Download or clone this repository and open a terminal in its directory.

```sh
node integrity-check.mjs init ./demo ../baseline.json
node integrity-check.mjs check ./demo ../baseline.json
```

Replace `./demo` with an existing folder. Keep the baseline outside that folder in a trusted location. `init` deliberately refuses to overwrite an existing baseline.

For machine-readable output (e.g. a scheduled local audit):

```sh
node integrity-check.mjs check ./demo ../baseline.json --json
```

### Scope exclusions (v0.2)

Exclude explicitly selected volatile files or folders when creating a *new* baseline. These rules are saved in the manifest and automatically applied to every later comparison, so the comparison scope cannot accidentally change at check time.

```sh
node integrity-check.mjs init ./demo ../baseline.json --exclude logs --exclude cache/temp.txt
```

Use case-sensitive, exact relative paths with forward slashes. A rule matches the exact file or a directory and all descendants, never a similarly named sibling. Exclusions can refer to paths not yet present. No wildcard/glob expansion or implicit defaults are used. Excluded files are not protected by the monitor. To change monitoring scope, create a separate trusted baseline rather than editing the old one. Existing manifests without exclusions remain compatible.

Example report after changes:

```json
{
  "status": "changed",
  "added": ["notes/new.txt"],
  "removed": ["old.txt"],
  "modified": ["settings.json"],
  "skipped": [],
  "exclusions": [],
  "excluded": []
}
```

| Exit code | Meaning |
| --- | --- |
| 0 | Successful baseline or no changed regular files |
| 1 | Added, removed or modified files detected |
| 2 | Invalid arguments, invalid baseline, or scan/read error |

## How it works

1. Recursively enumerate regular files without following symbolic links or junctions.
2. Stream each file through SHA-256, storing its relative path, size and digest.
3. Compare later scans against the saved baseline and report differences.

## Security and scope

- This detects content changes, not malware, compromise or malicious intent. Legitimate edits will appear in the report.
- Store manifests somewhere trusted and protect access. A party who can rewrite both a monitored file and the baseline can defeat this check. A baseline is not a signature, backup or recovery tool.
- The baseline contains filenames and hashes; do not publish it if those details are private.
- Only regular file contents are monitored. Empty directories, timestamps, permissions and symlink targets are not tracked; skipped entries are reported. The tool is intended for folders you own or have permission to inspect.
- Take scans when files are not actively changing. It detects several common scan-time changes, but a filesystem scan is not an atomic snapshot or protection against concurrent adversarial changes.

## Development

Run tests using Node's built-in test runner:

```sh
node --test integrity-check.test.mjs
```

Tests exercise unchanged scans, content changes, additions, deletions, manifest validation, overwrite protection, fixed-scope exclusion rules, legacy manifest compatibility and symlink handling (where supported by the operating system).

Contributions are welcome. Please open an issue with reproduction steps or a pull request with tests. Do not include private directory listings or actual baseline manifests in public reports.

## License

MIT. See [LICENSE](LICENSE).
