# Security policy

## Reporting a vulnerability

Please report security problems privately, through GitHub's **Report a
vulnerability** button on the repository's Security tab (private
advisories). Do not open a public issue. Include the version or commit, the
steps to reproduce, and what an attacker gains. If a capture file is needed
to reproduce the problem, send a minimal synthetic one, never real traffic.

## Threat model

The analyzer is a single-user tool that runs on the analyst's own machine and
listens only on `127.0.0.1`. It has no login. Its defences are aimed at:

- **Hostile capture files.** The PCAP/PCAPNG reader and the protocol parsers
  must never crash or exhaust memory on malformed input. They are fuzzed in
  CI (`tests/test_fuzz.py`).
- **Hostile web pages in the analyst's browser.** Requests whose Host is not
  a local name (DNS rebinding) and cross-site POST/DELETE requests are
  refused (`src/webapp/request_guard.py`).
- **Evidence integrity.** Uploads are hashed with SHA-256. Every deletion is
  written to an append-only ledger. Network lookups that would reveal
  investigated IPs are off by default.

The tool does not protect against someone who already controls the analyst's
machine or user account.
