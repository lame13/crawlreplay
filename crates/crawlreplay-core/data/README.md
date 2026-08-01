# Crawler range snapshots

These files contain exact CIDR unions derived from vendor-published JSON. CIDRs
were compacted only when adjacent networks covered the same exact address set;
the compaction does not add addresses.

| File | Vendor source | Source timestamp | Raw JSON SHA-256 |
| --- | --- | --- | --- |
| `google-common-crawlers.txt` | `https://developers.google.com/static/crawling/ipranges/common-crawlers.json` | 2026-07-31T14:48:25Z | `2455647b9e5be6ed1d17b01bd204c7e2eebc11d045ba63cfcb8b8676f1856977` |
| `bingbot.txt` | `https://www.bing.com/toolbox/bingbot.json` | 2024-01-03T10:00:00Z | `a2d1cf229544205a24c61fb7c459408b1afe18f9fd5b172fe181f0eb73c1594d` |

Refresh a snapshot only from the HTTPS source above. Validate its JSON shape,
review the diff, update the timestamp and checksum, and run the identity tests.
