# crawlreplay

crawlreplay checks how a proposed robots.txt file or candidate deployment would
affect URLs that crawlers have actually requested.

It supports:

- **Policy check:** compare old and new robots.txt rules against access logs.
- **Release check:** fetch the public and candidate versions of sampled URLs,
  then compare status, redirects, canonical links, indexability, hreflang,
  schema types, and content fingerprints.
- **Manifest check:** run policy and release checks together from one
  `crawlreplay.toml` file.
- **Baseline snapshots:** capture reusable, privacy-safe baseline evidence for
  release comparisons that only need a live candidate.

This is pre-release software. Review the privacy and network-safety sections
before using production logs.

## Install from source

You need Rust 1.86 or newer.

~~~bash
cargo install --locked --path .
crawlreplay --version
~~~

No local build or check command pushes a repository or publishes a release.
Pushing a `v*` tag starts the release build. Maintainers can also run the
Release workflow manually for an existing tag after a packaging fix.

## Prebuilt binaries

Each release tag builds archives for the following platforms.

- Linux x86_64 (`x86_64-unknown-linux-musl`)
- Windows x86_64
- macOS arm64
- macOS x86_64
- Android arm64 command-line binary for Termux or ADB

Each archive includes the binary, license, and README. Releases also publish
`SHA256SUMS`. The Android binary runs in a shell on the device. The macOS
archives use ad-hoc signatures. Gatekeeper may ask for approval on first
launch because the builds are unnotarized.

## Check a robots.txt change

~~~bash
crawlreplay policy \
  --old robots.production.txt \
  --new robots.proposed.txt \
  --format markdown \
  access.log
~~~

Use **--verified-only** when findings should include only Google common
crawlers and Bingbot requests whose source addresses match the bundled vendor
CIDR snapshots. Other recognized crawler user agents remain **claimed**, not
verified.

## Check a candidate deployment

~~~bash
crawlreplay release \
  --baseline-origin https://www.example.com \
  --origin https://preview.example.net \
  --max-urls 250 \
  --format json \
  access.log
~~~

**--origin** is the candidate deployment. Name either **--baseline-origin** for
the current public site or **--baseline-snapshot** for captured baseline
evidence. An untrusted host field in a log cannot choose a network destination.
Run separate checks when one log set covers more than one public origin.

Release replay retains crawler attribution from the source logs. Use filters to
focus on the traffic relevant to a release:

~~~bash
crawlreplay release \
  --baseline-origin https://www.example.com \
  --origin https://preview.example.net \
  --verified-only \
  --crawler google,bing \
  --since 2026-10-01T00:00:00+07:00 \
  --cohort 'products=/products/*' \
  --format html \
  access.log > release-impact.html
~~~

`--since` and `--until` accept RFC 3339 values or Nginx log timestamps. A
missing or unsupported timestamp stops a filtered run instead of silently
including or excluding the record.

By default, replay requests retain query parameter names and duplicate order
but send empty values. This prevents a production token or personal value from
being forwarded to the candidate. **--replay-query-values** restores the
original values for both origins; use it only with logs and a candidate
environment you are authorized to share that data with.

## Capture a baseline snapshot

~~~bash
crawlreplay snapshot create \
  --origin https://www.example.com \
  --output production.crawlreplay.json.gz \
  access.log
~~~

Snapshots store normalized URLs, crawler identity summaries, and extracted
release observations. They do not store response bodies, client addresses, raw
query values, cookies, or captured headers.

A later release check fetches only the candidate. For each URL it uses the
same HTTP method as the snapshot. When both GET and HEAD appear in the capture
logs, the snapshot uses GET so it can record the page content.

~~~bash
crawlreplay release \
  --baseline-snapshot production.crawlreplay.json.gz \
  --origin https://preview.example.net \
  --format html \
  access.log > release-impact.html
~~~

Existing snapshots are not replaced unless `--force` is provided.

## One manifest, one check

~~~bash
crawlreplay check crawlreplay.toml
~~~

The manifest declares log inputs, targets, replay limits, path cohorts, report
formats, and thresholds. Paths are resolved relative to the manifest. See
[the annotated example](docs/crawlreplay-example.toml).

## Supported input

- Nginx combined access logs
- line-delimited Nginx JSON logs using the documented default field names
- line-delimited Cloudflare Logpush HTTP request logs
- plain text and gzip data detected by magic bytes
- multiple files in the order provided
- standard input via **-**

Only GET and HEAD records are checked. Each input record is limited to 1 MiB.
Malformed records stop the run and report the source and line without printing
the raw record.

## Reports

Use **--format** with one of:

- **terminal** for a concise operator summary
- **json** for the versioned machine-readable report
- **markdown** for a CI job summary
- **sarif** for SARIF 2.1.0 consumers
- **html** for a self-contained filterable impact report

Query values are redacted in every report. Terminal output uses color only when
stdout is an interactive terminal and NO_COLOR is not set.

HTML reports make no external requests. Crawler, cohort, rule, severity, URL,
and evidence values are escaped before rendering.

Client IP addresses are used in memory when a supported crawler can be checked
against its published address ranges, then discarded by default. Reports never
include them. Use **--drop-client-ip=false** only when the address needs to stay
in memory until the command finishes.

Threshold configuration is documented in [docs/README.md](docs/README.md).
Every documented finding rule can act as a gate, optionally filtered by
crawler identity or named path cohort.

## Exit codes

| Code | Meaning |
| ---: | --- |
| 0 | The check completed and no configured threshold failed. |
| 1 | One or more configured thresholds were reached. |
| 2 | CLI arguments or configuration are invalid. |
| 3 | A log or policy input could not be imported. |
| 4 | No baseline/candidate pair could be compared. |
| 5 | An internal error prevented a valid result. |

HTTP failures for individual URLs appear as findings. A release check exits
with 4 only when every sampled comparison failed.

## Network safety

Release checks:

- send no captured cookies, authorization headers, bodies, or client headers;
- use an identifiable crawlreplay/<version> user agent;
- accept only HTTP and HTTPS URLs without embedded credentials;
- keep baseline and candidate redirects within their exact allowed origins;
- resolve hostnames through a resolver that rejects loopback, private,
  link-local, documentation, metadata, and other special-use addresses;
- disable ambient HTTP proxies so DNS validation remains in the same trust
  boundary as the connection;
- limit concurrency, request starts, redirects, time, and response bytes; and
- request an uncompressed body and enforce the size limit while streaming.

**--allow-private** relaxes the address restriction only for the exact
candidate origin. It is intended for a named local or staging service. It does
not allow a private baseline or cross-origin redirect.

See [docs/threat-model.md](docs/threat-model.md) for assumptions and residual
risks.

## Crawler identity data

The repository includes exact-union snapshots of:

- Google common crawler CIDRs, source timestamp 2026-07-31; and
- Bingbot CIDRs, source timestamp 2024-01-03.

Snapshot sources, checksums, and the update procedure are recorded in
[the crawler data notes](crates/crawlreplay-core/data/README.md). A matching
address verifies only the supported crawler product associated with that
snapshot. User-agent text by itself never produces a verified verdict.

## Docker

~~~bash
docker build -t crawlreplay:local .
docker run --rm -v "$PWD:/work:ro" crawlreplay:local \
  policy \
  --old /work/robots.production.txt \
  --new /work/robots.proposed.txt \
  /work/access.log
~~~

The builder and runtime base images are pinned by digest. The runtime image
uses a non-root user and contains only the binary, CA certificates, and this
project's license.

## GitHub Action

The composite action lives in action/. It builds this locked source tree before
running a check. GitHub-hosted runners already provide Rust; a self-hosted
runner needs Rust 1.86 or newer.

After the v0.2.1 tag is published, use:

~~~yaml
- uses: lame13/crawlreplay/action@v0.2.1
  with:
    command: policy
    old-robots: config/robots.production.txt
    new-robots: public/robots.txt
    files: logs/crawlers.log
    format: json
    thresholds: config/crawlreplay-thresholds.json
~~~

For more than one log, provide one path per line in **files**. Omit
**thresholds** when the workflow should report findings without acting as a
release gate.

## Development

~~~bash
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
~~~

The CI workflow runs compilation and tests with Rust 1.86, checks dependencies
against the RustSec advisory database, and uses Cargo 1.90 to assemble the
interdependent workspace crates. It also smoke-tests the local action and
builds the Docker image. See
[CONTRIBUTING.md](CONTRIBUTING.md) before adding fixtures or changing report
contracts.

## Security and license

Report vulnerabilities using [SECURITY.md](SECURITY.md). The source code is
licensed under Apache-2.0; see [LICENSE](LICENSE).
