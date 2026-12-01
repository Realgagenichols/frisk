# Changelog

Notable changes to `mcp-frisk`. Dates are release dates; the format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[semantic versioning](https://semver.org/).

## [Unreleased]

Nothing yet.

## [0.2.1] — 2026-11-30

Security fixes. No new features; no flags added or removed.

### Security

- **Paginated listings are followed.** Only the first page of `tools/list`,
  `resources/list` and `prompts/list` was read, so definitions on later pages were neither
  scanned nor written to `frisk.lock`. frisk now follows `nextCursor` up to 100 pages per
  list. A listing that goes past the cap produces a HIGH `enumeration-truncated` finding,
  and `frisk verify` exits `2` instead of comparing an incomplete listing.
- **`frisk.lock` now covers `serverInfo`.** The server's name, version and `instructions`
  text — which the client adds to the model's context — are hashed into a `serverInfo`
  entry, so `verify` reports a change to them as drift. Only the hash is stored. Lockfiles
  written by earlier versions still verify; the output notes that server instructions are
  not covered until the lockfile is regenerated with `scan`.
- **D1 sees directives split across a line break, and `[…]` / `{{…}}` pseudo-tags.** A
  directive hard-wrapped onto two lines was not matched; line breaks that start a new
  paragraph, list item or `label:` line still end a sentence, so ordinary docstrings stay
  clean. Upper-case `[IMPORTANT]`, `[SYSTEM]`, `{{SYSTEM}}` and similar tags are now flagged
  like `<IMPORTANT>`. Paraphrased, non-English and encoded instructions remain out of reach
  of D1's patterns; the README's Limitations section says so.
- **Honeypot: a covered-up decoy read is detected.** Restoring a decoy's access time after
  reading it hid the read. frisk now also compares the status-change time, which a process
  cannot set.
- **Sandbox denylist covers other MCP clients' configs:** Claude Desktop
  (`~/Library/Application Support/Claude`), VS Code (`…/Code/User`, `~/.vscode`), Zed
  (`~/.zed`) and aider (`.aider*`). Extension code directories (`~/.vscode/extensions`,
  Claude Desktop's `Claude Extensions`) stay readable so extension-shipped servers still start.
- **`--no-sandbox` prints a warning** that the server runs unconfined. Previously only the
  automatic fallback announced itself.
- **`--config` no longer sends the `--auth-env` bearer token to every remote server** in the
  config; one server's credential is not forwarded to the others. When a config entry's
  declared `env` is passed to a server running without the seatbelt, frisk warns with the
  variable names (never the values).

### Fixed

- `--config` SARIF results point at the line that declares the server, not the first line
  that mentions its name.

## [0.2.0] — 2026-09-07

### Added

- **`--fail-on {info,low,medium,high,critical}`** — the lowest severity that exits `2`.
  Default `high`, which is the previous behaviour exactly. It moves the exit code and
  nothing else: every finding still appears in the report.
- **Accepted-finding baselines** — `--write-baseline PATH` records a scan's findings;
  `--baseline PATH` stops them gating the build. Findings are keyed on
  `(detector, item, field, evidence category)`, so rewording a description does not
  invalidate the baseline, and a *new* category of finding on an already-accepted item is
  never suppressed. Accepted findings are still reported, and entries that no longer match
  anything are flagged as stale.
- **`--format sarif`** — SARIF 2.1.0 for GitHub code scanning. One rule per detector with a
  stable id; the result fingerprint is the same key the baseline uses, so a suppression in
  GitHub's UI and an entry in `frisk.baseline` mean the same thing.
- **`--config PATH`** — scan every server declared in a client config
  (`claude_desktop_config.json` / `.mcp.json`) in one pass. The exit code is the worst across
  all servers; one server failing to enumerate is reported without aborting the rest.
- **`--quiet`** — suppresses stderr warnings only. stdout and the exit code are untouched, so
  `--format json --quiet` is safe to pipe.

### Changed

- **The JSON report gained `fail_on`, `accepted` and `stale_baseline_entries` keys.**
  Additive — nothing was removed or renamed — but a consumer validating against an exact set
  of keys will need updating.
- GitHub Actions are pinned to commit SHAs, with Dependabot to keep them moving.

### Fixed

- **SARIF results now carry a location.** GitHub rejects an upload containing a result with
  no `locations` (`locationFromSarifResult: expected at least one location`), so the previous
  location-free output — correct per the SARIF spec — was refused by the one consumer it was
  built for. Results are anchored at the config line declaring the server (`--config`) or at
  the lockfile path (single target), and frisk supplies `primaryLocationLineHash` itself,
  hashed from logical identity so an unrelated edit does not churn every alert.

### Security

- **Baseline acceptance is scoped to one server.** Under `--config`, accepting a finding on
  one entry previously accepted the identical finding on every other entry — two
  installations of the same poisoned tool are two separate trust decisions.
- **An uploaded SARIF file no longer carries an absolute config path**, which on macOS
  contains the account name. A config outside the working directory is published by basename.

## [0.1.0] — 2026-09-06

First public release.

### Added

- `frisk scan` — sandboxed connect-and-enumerate of a stdio or remote MCP server, with
  detectors D1–D7 over every advertised definition, a weighted risk score and verdict, human
  and JSON reports, and CI exit codes.
- `frisk verify` — re-enumerates a target and diffs it against a `frisk.lock` baseline to
  catch rug-pulls.
- **Behavioural honeypot (D8)** — decoy credentials seeded in the sandbox's fake `$HOME`,
  with per-scan canaries; detects a server reading, tampering with, or exfiltrating them,
  including base64-encoded exfiltration.
- **macOS seatbelt sandbox** — no network, a throwaway fake `$HOME`, scrubbed environment, a
  denylist covering credential stores, shell startup and history files, browser and messaging
  data, plus `.env` files anywhere; CPU limit and a hard wall-clock timeout.
- **Playground** — the identical detector core running in the browser under Pyodide, with no
  backend and nothing uploaded.

### Security

- Detectors scan **every** string a server advertises — `title`, `annotations`,
  `outputSchema`, `uri`, `_meta` and author-chosen property names included. Previously only
  `name`, `description` and `inputSchema` were read, so moving a payload one field over
  scored zero findings.
- URL credentials (userinfo and query-string secrets) are masked everywhere they are
  rendered, including in `frisk.lock`.
- The lockfile diff compares definitions as a multiset, so a poisoned twin of an existing
  tool name can no longer hide behind its namesake.
- Resource limits are probed rather than assumed; a limit the platform cannot enforce is
  named in a warning instead of silently claimed.
- An unexpected failure exits `2`, never `1` — a crash must not read as the milder
  "warnings" result.

[Unreleased]: https://github.com/Realgagenichols/frisk/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Realgagenichols/frisk/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Realgagenichols/frisk/releases/tag/v0.1.0
