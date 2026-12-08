# Formats, schemas, and thresholds

## Manifest checks

`crawlreplay check crawlreplay.toml` runs policy evaluation, release replay, or
both from one manifest. Paths in the manifest are resolved relative to the
manifest file.

See [`crawlreplay-example.toml`](crawlreplay-example.toml) for the complete
shape. Use `reports.formats` with `terminal`, `json`, `markdown`, `sarif`, or
`html`. A `reports.directory` is required when more than one format is emitted.

## Log fields

Nginx combined logs use the standard shape:

~~~text
$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
~~~

The default Nginx JSON mapping reads these string fields:

| Purpose | Field |
| --- | --- |
| Time | `time_local` |
| Client address | `remote_addr` |
| Method | `request_method` |
| Request target | `request_uri` |
| User agent | `http_user_agent` |
| Host | `server_name` |

`request_method` and `request_uri` are required. The other fields are optional.
The import library also exposes a custom `JsonFieldMap`; the CLI currently uses
the defaults above.

Cloudflare Logpush records use `ClientRequestMethod` and `ClientRequestURI` as
required string fields. `ClientIP`, `ClientRequestUserAgent`,
`ClientRequestHost`, and `EdgeStartTimestamp` are optional.

For JSON input, one object must appear on each line. Automatic detection uses
Cloudflare's field names when they are present and otherwise treats a JSON
object as Nginx JSON. Use `--log-format` when the source is known and you want
format errors to fail immediately.

## Threshold configuration

The `--thresholds` flag accepts a JSON file that defines CI pass/fail rules.

- **Schema**: [`threshold-schema.json`](threshold-schema.json)
- **Example**: [`threshold-example.json`](threshold-example.json)

### Usage

```bash
crawlreplay policy \
  --old robots-old.txt --new robots-new.txt \
  --thresholds docs/threshold-example.json \
  access.log
```

The file is evaluated after findings are produced. A count equal to or greater
than a configured threshold exits with code `1` and prints the reason to
stderr. Without a threshold file, findings are reported but do not fail the
check.

### Fields

| Field | Description |
|---|---|
| `fail.<rule_id>` | Threshold for any documented finding rule |
| `severity_overrides[]` | Override report severity for any documented rule ID |

Each threshold object accepts:

| Field | Description |
|---|---|
| `identity` | Filter by crawler label or verdict (case-insensitive substring) |
| `cohort` | Filter by an exact named path cohort |
| `unique_urls` | Fail if unique URL count >= this value |
| `weighted_requests` | Fail when the affected traffic reaches this many requests. Each URL and crawler counts once per rule, even if several links on the page changed. |

At least one count must be set for each configured rule. Use a value of `1`
to fail on the first match. An `identity` filter matches the finding's crawler
label case-insensitively; release findings without a crawler label do not match
an identity filter.

Severity overrides change presentation and sort order. They do not create a
failure threshold by themselves. Unknown fields, rule IDs, and severity names
are rejected.

## JSON report output

The `--format json` flag produces machine-readable output.

- **Schema**: [`report-schema.json`](report-schema.json)

`schema_version` versions the machine-readable contract independently of the
binary. The `exit_decision` value is one of `no_findings`, `pass`,
`threshold_exceeded`, or `network_failure`. URLs and before/after evidence keep
query parameter names but never contain captured query values.

Findings may include a `cohorts` array when named path cohorts are configured.
Release findings include the verified or claimed crawler label represented by
the historical requests.

## HTML report output

`--format html` emits one self-contained page with no external fonts, images,
scripts, or analytics. Crawler values, URLs, explanations, and source evidence
are escaped before rendering. Filters operate locally in the browser.

## Baseline snapshots

`crawlreplay snapshot create` writes privacy-safe extracted observations rather
than response bodies. The default destination is gzip-compressed JSON.

- **Schema**: [`snapshot-schema.json`](snapshot-schema.json)

Snapshots contain normalized public URLs, crawler identity summaries, and
redacted release observations. They do not contain client IP addresses, raw
query values, cookies, or response HTML.
