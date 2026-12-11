# WhatsApp Offline Traffic Analyzer

This project performs offline, evidence-backed analysis of PCAP, PCAPNG, CSV,
and JSON captures. It identifies WhatsApp-associated encrypted traffic using
deterministic network evidence; it does not decrypt message content or infer a
person's identity from an IP address.

## What it does

- Registers source evidence with hashes and capture metadata.
- Parses PCAP and PCAPNG without sending captures to an external service.
- Reconstructs transport flows and conservatively classifies WhatsApp traffic.
- Stores packet, flow, party, session, geolocation, and crypto observations in
  SQLite with source-file provenance.
- Provides packet inspection, flow analysis, reports, JSON export, evidence
  download, comparison, and explicit deletion workflows.
- Optionally runs TShark-assisted crypto inspection when TShark is installed.

The processing path is:

```text
Source evidence -> packet parser -> flow reconstruction -> classification
                -> derived SQLite records -> Flask UI and reports
```

See [Architecture](docs/ARCHITECTURE.md) for subsystem boundaries and
[Validation](docs/VALIDATION.md) for evidence and testing limitations.

## Setup and run

Use Python 3.12 or newer on Windows. From the project root:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m src.webapp.app
```

Open `http://127.0.0.1:5000`. Runtime operation is offline after dependencies
are installed: reverse-DNS lookups, which would send investigated IPs to your
DNS resolver, run only if `WA_ALLOW_NETWORK_LOOKUPS=1` is set. The app accepts
requests only for `localhost`, `127.0.0.1` and `::1`; set `WA_ALLOWED_HOSTS` to
allow other host names. Evidence deletions are recorded in an append-only
ledger (`GET /api/evidence/deletions`). The checked-in GeoLite2 and browser assets are used locally.
TShark is optional and is discovered from `PATH` or a standard Wireshark
installation.

For a disconnected target, build the Windows/Python 3.12 x64 archive on a
connected computer, transfer it, extract it, and run the root `INSTALL.bat`:

```powershell
.\scripts\build_submission.ps1 -Output whatsapp-offline-win64.zip
```

On the disconnected computer, extract that archive and run `INSTALL.bat` from
the extracted bundle root.

The archive contains Python and Wireshark installers, fully pinned hashed
locks, and a local wheelhouse for both isolated applications. See
[Pure offline Windows bundle](docs/OFFLINE_BUNDLE.md).

The command-line analyzer writes its results to a folder:

```powershell
.venv\Scripts\python -m src.main capture.pcap --output-dir results
```

After `pip install -e .` the same command is available as `wa-pcap`. The
output folder holds three files:
- `summary.json`: the capture's SHA-256, packet and flow counts, and bytes per
  label and confidence;
- `flows.csv`: one row per flow, with its endpoints, label, confidence and the
  evidence it rests on;
- `crypto.csv`: the TLS, QUIC and Noise handshake findings, including the
  post-quantum state.

Add `--all-traffic` to keep flows that are not WhatsApp as well.

Frontend CSS is precompiled and checked in. Rebuild it only after changing UI
classes:

```powershell
npm install
npm run build:css
```

## Optional AI companion

`whatsapp_ai_harness/` is a separate, optional read-only investigation UI. It
queries only analysis rows marked ready, uses allowlisted deterministic
operators for evidence access, and records append-only investigation audits.
It does not parse PCAP files or replace the primary classifier. Follow its own
[setup instructions](whatsapp_ai_harness/README.md); Ollama is optional for
deterministic Route A queries and required for model-planned Route B queries.

## Tests

```powershell
python -m pytest -q
python -m unittest discover -s tests -v
python -m compileall -q src whatsapp_ai_harness tests
```

Harness tests that require `langgraph` and `reportlab` must be run in the
companion environment created from `whatsapp_ai_harness/requirements.txt`.

## Evidence boundaries

- STUN is connectivity evidence, not proof of a completed call.
- Encrypted transport cannot provide message content or reliable message counts.
- Relay, CDN, VPN, CGNAT, private, and unresolved endpoints remain distinct.
- Geolocation describes an observed public IP allocation, not a person's
  physical location.
- Missing handshake packets are reported as incomplete evidence, not as proof
  that a protocol or algorithm was absent.

Runtime databases, job state, captures, filtered evidence, caches, and virtual
environments are intentionally excluded from version control. After committing
the reviewed source, build the source plus its verified dependency wheelhouse:

```powershell
.\scripts\build_submission.ps1
```

## Lawful and ethical use

Network captures contain personal data about everyone whose traffic they
hold. Analyse only captures you are legally allowed to process: traffic from
your own devices, captures taken with the consent of everyone in them, or
evidence you are authorised to examine. Do not publish real captures or the
IP addresses of call peers. The tool reports technical evidence. It does not
identify people, and a location from GeoIP is where an IP address is
allocated, not where a person is.

## License and citation

The project's own code is licensed under Apache-2.0 (see `LICENSE` at the
repository root). The bundled Python and Wireshark installers, wheels,
fonts and GeoLite2 databases keep their own licenses; they are listed in
`THIRD_PARTY_NOTICES.md`. To cite the software, use `CITATION.cff`.

