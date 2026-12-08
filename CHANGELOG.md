# Changelog

## [0.2.1] - 2026-12-08

- Updated the dependencies used for HTTPS, JSON, and URL handling to address
  security advisories. Timestamp filters still accept both RFC 3339 and Nginx
  log dates on Rust 1.86.

- A manifest can now run both checks on logs piped through stdin. Both checks
  see the same requests. Incomplete release targets and a zero URL limit now
  produce a configuration error.
- Snapshot comparisons use the same HTTP method on both sides. If the capture
  logs contain both HEAD and GET for a page, crawlreplay uses GET so it can
  compare the page content.
- Release findings now point to a log line from the crawler named in the
  finding. A page with several broken hreflang links counts its traffic once
  toward that rule’s threshold.
- Comparing two deployments at the same address no longer flags links to that
  address as preview leaks. On a separate preview site, a new hreflang leak
  is reported even if another language already had one.
- The HTML severity filter now shows the selected severity. Selecting a path
  group matches its full name, so choosing `blog` leaves out `blog-archive`.
  Terminal and SARIF reports now include path groups too.
- SARIF reports use the field names expected by code-scanning tools and link
  to the published SARIF 2.1.0 schema.
- Very small request rates and oversized concurrency settings now give a
  configuration error when they exceed the supported range. At slow rates,
  the first request starts immediately.
- The release checksum file now lists just the downloadable archives, so
  `sha256sum -c SHA256SUMS` can verify them.

## [0.2.0] - 2026-12-08

- Release reports show which crawlers visited each affected URL, how many
  requests they made, and whether their source addresses could be verified.
  Use `--verified-only`, `--crawler`, `--since`, and `--until` to narrow a run.
- Group paths with a name such as `--cohort 'products=/products/*'`. Any
  finding rule can now fail a check, and each threshold can target a specific
  crawler or path group. JSON report schema 1.1.0 adds the optional `cohorts`
  field.
- Capture production once with `snapshot create`, then compare a candidate
  against it with `release --baseline-snapshot`. The compressed snapshot keeps
  the observations needed for comparison and omits response bodies, client
  addresses, and raw query values.
- Put your logs, targets, thresholds, and report formats in `crawlreplay.toml`.
  Run `crawlreplay check crawlreplay.toml` to check a robots.txt change and a
  deployment together.
- Open a self-contained report in your browser with `--format html`. Markdown
  reports also show the crawler and path group for each finding. Terminal
  summaries count each URL once per rule across crawlers.
- The release workflow packages the CLI for Linux and Windows on x86_64, macOS
  on Apple Silicon and Intel, and Android on arm64. Each release includes a
  SHA-256 checksum for each archive.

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
