# Test fixture provenance

Every file in this directory is a hand-written, synthetic fixture for the test
suite. It is not copied from a customer or production system.

- `example.com` names are reserved documentation examples.
- Private and documentation-range addresses are used where a non-crawler
  address is needed.
- `66.249.64.1` is a fabricated request source selected only because it falls
  inside the bundled Google common-crawler snapshot and exercises verification.
- Values such as `token=secret` are fake placeholders used to test redaction.
- The robots.txt files contain invented paths and rules.

Do not replace or extend these files with real access-log records. New fixtures
must be synthetic or have an explicit redistribution license and a documented
reason for inclusion.
