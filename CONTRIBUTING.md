# Contributing

Open an issue for a false positive, a missed case or a mistake. Open a pull request for a fix.

## Never include real data

This repository is public. Do not post tenant IDs, organization names, hostnames, user accounts, IP addresses or indicators
from a real environment or incident, in files, issues or screenshots. Use placeholders such as `user@example.com` and
`203.0.113.10`.

## Query format

- One query per `.kql` file, named in lower case with hyphens.
- Put it in `business-premium/` or `plan-2/`, by the license it needs.
- Start with this header:

```kusto
// Title: Short description of what happened
// Severity: High
// Status: Untested
// Requires: License and data the query needs.
// MITRE ATT&CK: T1110.003
// Tables: SigninLogs
// Author: Your name
// Updated: 2026-01-31
//
// Description:
//   What it finds, normal activity that can trigger it, how to respond, and what it misses.

let lookback = 1d; // match to how often the rule runs
```

- `Status` is **Draft**, **Untested** or **Testing** until the query has been run on a live tenant.
- Defender custom detection rules must return `Timestamp`, `DeviceId` and `ReportId` for device tables.
- Use only current [MITRE ATT&CK](https://attack.mitre.org/) IDs. An old ID redirects to its replacement on that site.
- Put allowlists and thresholds in `let` statements at the top, and leave allowlists empty.
- Add the query to the table in `README.md`.
