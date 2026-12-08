# Changelog

All notable changes to this project will be documented in this file.

The project uses semantic versioning.

## [0.2.0] - 2026-12-08

### Added

- Release replay now verifies crawler identity from source addresses, aggregates
  sampled URLs by crawler family/product/verdict, and emits per-crawler findings.
- `--verified-only`, `--crawler`, `--since`, `--until`, and repeated
  `--cohort NAME=PATTERN` filters for crawler-aware traffic selection.
- Named path cohorts in policy, release, terminal, JSON, Markdown, SARIF, and
  HTML reports.
- `snapshot create` for versioned, gzip-compressed, privacy-safe baseline
  observation packs and `release --baseline-snapshot` for offline comparisons.
- `crawlreplay.toml` manifests and `crawlreplay check` for running policy and
  release checks from one command.
- Self-contained filterable HTML reports through `--format html`.
- JSON report schema `1.1.0` adds optional cohort labels to findings.
- Thresholds for every documented finding rule, with optional identity and
  cohort filters.
- Snapshot and report schema documentation, an example manifest, and end-to-end
  tests for manifest checks and snapshot-based release comparisons.
- Tag-driven release workflow for Linux x86_64, Windows x86_64, macOS arm64 and
  x86_64, and an Android arm64 CLI archive, with `SHA256SUMS`.

### Changed

- Release findings now retain crawler attribution instead of anonymous URL
  evidence.
- Markdown reports include crawler and cohort columns.
- Terminal unique-URL totals are deduplicated across crawler cohorts.

## [0.1.0] - 2026-08-01

### Added

- Workspace with `crawlreplay-core`, `crawlreplay-import`, and
  `crawlreplay-report` crates, plus a binary crate with CLI entry point.
- `policy` subcommand that evaluates logged crawler requests against old and
  new `robots.txt` files and reports policy transitions (newly blocked,
  newly allowed) with per-crawler severity.
- `release` subcommand that fetches baseline and candidate URLs for each
  sampled log entry, then compares status codes, redirect chains, canonical
  links, indexability directives, hreflang alternates, schema.org types, and
  content fingerprints through the comparison pipeline.
- Explicit `--baseline-origin` and `--origin` allowlists, so log host fields do
  not control outbound network destinations.
- Streaming Nginx combined-log parser with bounded record handling.
- Streaming Nginx JSON log parser with configurable field mappings.
- Streaming Cloudflare Logpush HTTP request log parser.
- Shared `parse_line()` function in `crawlreplay-import` with automatic
  format detection or explicit `--log-format`
  selection, used by both `policy` and `release` commands.
- Input from plain text, `.gz` (auto-detected by magic bytes), and stdin.
- Crawler classification for Google, Bing, OpenAI, Anthropic, and Perplexity
  with User-Agent pattern matching.
- `verified`, `claimed`, `spoofed`, and `unknown` identity verdicts. Supported
  Google common crawlers and Bingbot are checked against exact bundled CIDR
  snapshots with documented source timestamps and checksums.
- `robots.txt` matching for `Allow`, `Disallow`, wildcards, end
  anchors (`$`), longest-match-wins semantics, and empty-disallow-means-allow.
- Policy evaluation engine with URL/crawler deduplication, request counting,
  and deterministic finding ordering.
- Release comparison engine covering 13 finding rules: `status_regression`,
  `baseline_failure`, `candidate_failure`, `redirect_changed`,
  `redirect_chain_grew`, `canonical_changed`, `canonical_leak`,
  `newly_noindex`, `newly_blocked`, `newly_allowed`, `hreflang_changed`,
  `schema_type_removed`, and `content_changed`.
- Async HTTP fetcher with bounded task concurrency, separate baseline and
  candidate request-start limits, configurable timeouts, exact-origin
  redirects, streaming response limits, proxy isolation, and DNS-aware
  special-address blocking.
- `--requests-per-second` flag on the `release` subcommand (default 10.0)
  controlling the fetcher rate limit.
- HTML extraction for canonical links, robots meta tags, X-Robots-Tag
  headers, hreflang alternates, JSON-LD `@type` values, and SHA-256 content
  fingerprints over visible text.
- URL normalization (lowercase scheme and host, fragment removal, default-port
  stripping).
- Query-safe replay by default: parameter names and duplicate order are
  retained while values are sent empty. `--replay-query-values` is an explicit
  privacy-sensitive opt-in.
- Query-value redaction in reports, diagnostics, redirects, canonicals, and
  hreflang evidence.
- Client addresses used for crawler verification remain in memory and are
  suppressed from reports by default.
- Deterministic sampling for release replay with `--max-urls` and `--seed`.
- Terminal output with severity coloring, grouped findings, and request
  counts; respects `NO_COLOR` and `TERM=dumb`.
- JSON report with schema version, severity/rule summaries, findings array,
  and exit-decision field.
- Markdown report with severity summary table and per-rule finding tables
  (collapsible overflow at 20 entries).
- SARIF 2.1.0 report with rule definitions, severity mapping, artifact
  locations, and deduplication fingerprints for GitHub code scanning.
- CI threshold configuration for `newly_blocked`, `status_regression`, and
  `newly_noindex` with `unique_urls` and `weighted_requests` gates.
- `--thresholds <path>` flag on both `policy` and `release` subcommands to
  load threshold configuration from a JSON file.
- JSON schemas for threshold configuration (`docs/threshold-schema.json`) and
  report output (`docs/report-schema.json`), plus an example threshold file
  (`docs/threshold-example.json`).
- Six deterministic exit codes from `0` through `5`, separating invalid
  arguments, imports, network comparison failure, and internal errors.
- Configuration struct with defaults for concurrency (10), timeout (30 s),
  max response size (5 MiB), max redirects (10), and rate limit (10 req/s).
- Error types using `thiserror` for core, import, and report layers.
- Unit tests for identity classification, IP verification, robots parsing,
  policy evaluation, URL normalization, query redaction, HTML extraction,
  content fingerprinting, private-host detection, and shared `parse_line`
  auto-detection.
- Integration tests covering policy replay with all three log formats,
  all four output formats, verified-only filtering, invalid-argument
  handling, output determinism, threshold config from file, and invalid
  threshold file handling.
- Test fixtures: sample Nginx combined, Nginx JSON, and Cloudflare logs
  plus old/new `robots.txt` files.
- Multi-stage Dockerfile with digest-pinned Rust and Debian bases, a non-root
  runtime user, and the project license included in the runtime image.
- GitHub Action composite wrapper (`action/action.yml`) supporting both
  `policy` and `release` subcommands.
- CI checks for formatting, Clippy, tests, known dependency vulnerabilities,
  crate assembly, the local composite action, and the container image.
- README, fixture provenance, threat model, security policy, and contribution
  guide with privacy-safe examples and operator-facing wording.
- Apache-2.0 license.
- MSRV 1.86, edition 2021, resolver 2.
