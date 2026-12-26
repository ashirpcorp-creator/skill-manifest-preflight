# Skill Manifest Preflight

A dependency-free Python utility for checking proposed agent skill metadata **before** any installation or execution. It identifies incomplete manifests, unrecognized capabilities and declared sensitive actions. It does not establish trust or grant access.

## Try it

```sh
python preflight.py examples/read-only.json
python -m unittest -v
```

Requires Python 3.9+. The included manifest is fictional, including its digest and source URL. Do not attempt to install it.

## Format

Provide an ordinary UTF-8 JSON document with exactly these five fields:

- `name`: lowercase identifier using letters, digits, underscores or hyphens, 64 characters maximum.
- `version`: explicit numeric `major.minor.patch` (no tags, ranges or pre-releases).
- `source`: HTTPS source identifier with a conventional DNS name; no credentials, port, query, fragment or direct IP address.
- `sha256`: 64 hex characters representing the expected artifact digest from a trusted reviewer.
- `capabilities`: nonempty array of unique declared names: `read_workspace`, `write_workspace`, `network`, `external_write`, `shell_execute`, `credential_access`, `financial_action`, `browser_interact`.

The result contains `decision`, `reasons`, and `authorization_granted` (always false). `BLOCK` means invalid or incomplete metadata; `REVIEW_REQUIRED` means only workspace read is declared; `ELEVATED_REVIEW_REQUIRED` means at least one sensitive capability is declared. Exit 1 for blocked input, 0 for either **review required** outcome, 2 for unreadable input. Exit 0 must not be interpreted as approval.

## What this cannot establish

- Declarations may be dishonest. Inspect actual instructions, dependencies, executable content and provenance separately.
- The checker never fetches a URL or verifies its DNS, ownership, redirects, availability, license or contents. URL shape is not a network or SSRF security control.
- It checks digest shape, not artifact bytes or a signature. Independently verify both the expected digest's provenance and the exact artifact bytes.
- Do not use it to grant permissions, waive confirmations or install anything automatically. A responsible reviewer must make the explicit deployment decision.

## Contribute

Report reproducible cases using synthetic manifests only. Include a regression test and keep network and file mutation outside this utility. Do not publish secrets, credentials or private skill contents in issues. MIT licensed.
