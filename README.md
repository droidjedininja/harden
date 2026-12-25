# Harden

<img src="assets/harden-logo.png" alt="Harden logo" width="144">

Harden audits HTTP security headers, cookie flags, and the TLS configuration observed when connecting to a web service. Use it on services you own or have permission to assess.

## Setup

Use Python 3.10 or newer.

```sh
python3 -m venv venv
. venv/bin/activate
python -m pip install requests
```

## Run an audit

With your local web app running on port 8000, write a Markdown report using the following command.

```sh
python harden_audit.py http://127.0.0.1:8000/ -o report.md
```

Add `--json` for JSON output or `--no-follow-redirects` to audit only the initial response. Run `python harden_audit.py --help` for all options.

## Restrict requests with a scope CSV

Create a CSV with the approved URLs:

```csv
identifier,asset_type,eligible_for_submission
http://127.0.0.1:8000/,URL,true
```

```sh
python harden_audit.py --scope-csv scope.csv
```

By default the CSV loader accepts eligible `URL` rows. Harden checks each starting URL and redirect destination before sending a request. A root entry covers paths with the same scheme, host, and port. Entries with a specific path or query require an exact path and query match. Blocked redirects are recorded in the report.

## Read the results

The TLS check reports the protocol and cipher negotiated by one connection. It cannot establish which other protocols or ciphers the server accepts. Reports can contain full response headers, including cookie values. Review them before sharing.

Copyright © 2026 digitaldefensehq. All rights reserved.
