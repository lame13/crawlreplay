# Threat model

This document explains the security boundary of crawlreplay. It is not a claim
that arbitrary logs or targets are safe.

## What needs protection

- Access-log contents, including paths, query values, client addresses, and
  local file names.
- Credentials and services reachable from the machine running crawlreplay.
- Public baseline sites and candidate deployments receiving replay traffic.
- CI output consumed by people or other tools.

Access logs, robots.txt files, manifests, threshold files, snapshot packs,
HTML responses, redirects, DNS answers, and action inputs are all treated as
untrusted.

## Main boundaries and controls

During import, records are read one line at a time with a 1 MiB record limit.
Malformed data reports its source and line number without echoing the record.
Gzip is detected by file content rather than its name.

Reports omit client addresses and redact query values. Terminal control bytes
and Markdown metacharacters from untrusted content are escaped. Reports can
still contain URL paths, query parameter names, crawler user agents, and local
source-file paths, so report artifacts should receive the same access control
as the sanitized input set.

HTML reports are self-contained and make no network requests. Every finding
value is HTML-escaped, and the page uses a restrictive content security policy.

A release check sends only a GET or HEAD request with crawlreplay's own user
agent. It does not replay cookies, authorization headers, request bodies, or
captured client headers. Query parameter names and order are retained, but
their values are empty unless `--replay-query-values` is explicitly enabled.

The operator must name both the baseline and candidate origins; host fields in
logs never choose a network destination. Those origins are exact allowlists,
and redirects cannot leave their starting origin. DNS results and literal
addresses are checked against
private, loopback, link-local, documentation, metadata, multicast, and other
special-use ranges, and ambient HTTP proxy settings are disabled. Response
bodies, redirect hops, concurrency, request starts, and request duration are
bounded.

`--allow-private` permits private addressing only for the exact candidate
origin. It does not permit a private baseline or a redirect to another origin.
This option should be used only for a named service the operator controls.

Baseline snapshot packs are decoded with a 512 MiB expanded-size limit and are
validated against their schema and origin before use. They contain extracted
signals rather than page bodies. Treat snapshots as sanitized production
evidence and protect them accordingly.

Crawler verification compares an observed source address with bundled vendor
CIDR snapshots for the supported Google common crawlers and Bingbot. A user
agent without a matching address remains claimed or spoofed; it is never
upgraded to verified by its text alone.

## Residual risks

- A permitted target receives the requested path and query parameter names.
  Enabling `--replay-query-values` can disclose secrets or personal data.
- A large compressed input is processed as a stream with a per-record limit,
  but total decompression work and total file size are not capped.
- DNS can change between runs. The custom resolver validates every address it
  returns for the connection, but crawlreplay is not a general network sandbox.
- `--allow-private` deliberately grants access to one private candidate
  origin; compromise of that named service is outside this tool's boundary.
- CIDR snapshots age and must be refreshed from their recorded authoritative
  sources. A match supports crawler attribution but does not prove that every
  upstream proxy preserved the original client address correctly.
- robots.txt matching follows the behavior documented and tested by this
  project; unusual encodings or vendor-specific extensions can still differ
  from a crawler's implementation.
- HTML extraction is a comparison aid, not a browser or a full search-engine
  renderer. It does not execute JavaScript.
- The composite action builds and runs the checked-out source. Pin the action
  reference to a reviewed commit or release tag when using it from another
  repository.

Use a disposable or tightly scoped environment when checking an unfamiliar
candidate deployment. Review findings before turning them into automated
release gates.
