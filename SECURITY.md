# Security policy

crawlreplay reads access logs and can make outbound requests, so reports about
unexpected network access, sensitive-data exposure, parser confusion, or
workflow command injection are especially useful.

## Supported versions

Before the first public release, only the current source tree is supported.
After releases begin, security fixes will target the latest published minor
version unless a release note says otherwise.

## Report a vulnerability

Use GitHub's private **Report a vulnerability** form once it is enabled for the
repository. If that form is not available, open a public issue that asks the
maintainer for a private contact channel, but do not include exploit details,
credentials, production log data, or affected hostnames in the issue.

Please include the affected version, the operating environment, a minimal
reproduction using synthetic data, the likely impact, and any practical
mitigation you have found. The maintainer will confirm receipt and coordinate
disclosure through the private channel; no fixed response-time promise is made
before a maintained release process exists.

## Safe testing

Do not test against systems or logs you do not own or have permission to use.
Remove credentials, query values, client addresses, and customer identifiers
from reproductions. See [the threat model](docs/threat-model.md) for the
security boundaries the project intends to enforce.
