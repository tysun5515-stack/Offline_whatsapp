# Robustness review and roadmap

Review date: 2026-12-11. Scope: the whole repository (about 12,300 lines of
Python, JS and HTML in `project/`, plus the offline bundle at the root).

Each finding below marked **[verified]** was reproduced by running a script
against the current code. Unmarked findings come from reading the code.

---

## 1. Verdict in one paragraph

The architecture is sound. It keeps provenance and hashes, uses a
deterministic evidence-first classifier, separates filtered evidence, and gives
the AI companion read-only access behind an SQLite authorizer. The README is
honest about what encrypted traffic cannot prove. The weak layer is the bottom
one. The PCAP/PCAPNG reader cannot read standard PCAPNG files. The classifier
labels Google and Apple push traffic as WhatsApp with high confidence. The
post-quantum (PQ) detector misses the exact handshakes it exists to find,
because TCP segments and QUIC CRYPTO frames are never reassembled. Nothing is
benchmarked against ground truth. Fix the parsing and classification core
before adding any features.

---

## 2. Critical defects (P0: wrong results today)

| # | Defect | Where | Effect |
|---|--------|-------|--------|
| 1 | **[verified]** PCAPNG block type is always read big-endian. A spec-correct little-endian file (Wireshark's default `.pcapng` on x86) yields **0 packets**. | `src/pcap_reader.py:117` | Most real `.pcapng` uploads are rejected with "no readable packet records". |
| 2 | **[verified]** The filtered PCAPNG writer emits the block type big-endian inside a little-endian section. Wireshark `capinfos` reports **0 packets**. The app's own validation passes only because it shares the reader bug. | `src/capture_evidence.py:45` | The exported "filtered evidence" cannot be opened in Wireshark. This breaks the chain of custody. |
| 3 | **[verified]** A truncated last record (tcpdump killed, disk full) raises `TruncatedCaptureError`, so the whole upload fails. | `src/pcap_reader.py:97` | Analysis of everything before the cut is lost. |
| 4 | **[verified]** Block lengths are never validated (`< 12`, not a multiple of 4, or larger than the file). A corrupt length makes the reader try to allocate about 1.4 GB. | `src/pcap_reader.py:142` | Memory exhaustion or a crash on a malformed or hostile file. |
| 5 | **[verified]** Port alone gives **high** confidence: TCP 5228 (Google FCM, on every Android phone), 5223 (Apple APNs, on every iPhone) and 5222 (any XMPP). A capture of one SYN to `142.250.x.x:5228` is reported as a high-confidence WhatsApp flow. The IP is then seeded into the "confirmed server" registry, which spreads the error to other flows. | `src/whatsapp_filter.py:269`, `src/pipeline.py` (registry seed) | Systematic false positives in every phone capture. |
| 6 | Any Meta CIDR match gives **high** confidence. Facebook, Instagram, Messenger and WhatsApp share edge IPs such as `157.240.0.0/16`. | `whatsapp_filter.check_cidr_matching` | Instagram or Facebook traffic is counted as WhatsApp. |
| 7 | The OS hint is passed to `rebuild_flows_stream` *before* any packet is read, so it is always `'unknown'`. It is computed only at exactly packet 50,000, so smaller captures never get one. | `src/pipeline.py:173,185` | The OS-aware timeouts from the Fiadino paper never take effect. |
| 8 | The server-to-client Noise stream is built with `dst_ip != client_ip`, which selects **client-to-server** packets. | `src/tls_crypto_analyzer.py:304` | `wa_max_opaque_len` and `pqc_state` for WhatsApp Noise flows are computed from the wrong direction. |
| 9 | Crypto rows take client and server from the *canonically sorted* endpoints (`endpoint_a`/`endpoint_b`), not the inferred roles. | `src/tls_crypto_analyzer.py:468` | Roughly half of the crypto rows swap client and server. |
| 10 | After a HelloRetryRequest, the HRR is preferred over the real ServerHello (the comment says the opposite), and the second ClientHello, which carries the PQ key share, is ignored. | `src/tls_crypto_analyzer.py:372,487` | HRR handshakes are classified from the wrong messages. |

## 3. High-priority weaknesses (P1)

### 3.1 Parsing coverage
- **No TCP stream reassembly.** An X25519MLKEM768 ClientHello is about
  1.3 to 1.9 KB, which is more than one MSS. The extension walker hits the
  truncated `key_share` and stops, so PQ handshakes come out as
  `incomplete_capture` or `capability_advertised` instead of
  `key_share_offered` or `server_selected`. This is the core research claim,
  and it currently fails on the common case.
- **QUIC CRYPTO frames are concatenated in arrival order, ignoring `offset`**
  (`quic_decrypt.py:123`). Chrome deliberately splits and reorders the
  ClientHello across CRYPTO frames and Initial packets. Other issues: no QUIC
  v2 (`0x6b3343cf`), no ACK_ECN (`0x03`), no Retry or Version Negotiation, and
  `QUIC_SECRETS` is a module-global dict. It is never cleared, it is shared
  across uploads and threads, and it can pair a flow with another capture's
  secret.
- WhatsApp Noise (`WA`/`ED` prologue) is detected **only on TCP/443**. Port
  5222, WhatsApp's main chat port, is never inspected. The prologue is
  searched with `find()` anywhere in the stream, which allows false matches.
- IPv4 fragments are not handled: non-first fragments are parsed as TCP/UDP
  headers. The IPv4 total-length field is ignored, so Ethernet padding is
  counted as payload. `length` is the captured length, not `orig_len`, which
  undercounts bytes when snaplen truncates packets.
- Missing link and encapsulation types that real investigations need: PPPoE
  (0x8864), PPP (9), 802.11 and radiotap (105, 127), GRE, VXLAN, and
  **GTP-U (UDP 2152)**. GTP-U matters most, because it is how mobile-operator
  captures arrive.
- PCAPNG: Simple Packet Blocks (type 3) are skipped silently.
  `if_tsresol` base-2 is ignored. `if_tsoffset` is ignored. An unknown
  interface ID aborts the whole file.
- DNS over TCP is not parsed. DoH/DoT and ECH hide names; this should be
  documented as a limitation, and `has_ech` should be surfaced in reports.

### 3.2 Classification
- Thresholds have no measured basis. For example: 100 KB to 1 MB is called
  "audio" and more than 1 MB "video"; a burst above 30 kB/s is called "photo";
  `detect_voip_by_bitrate` uses 12, 50 and 8 kbps. `docs/VALIDATION.md` admits
  there is no accuracy score. Until one exists, every label is a guess.
- Confidence is a three-level string. It should be evidence-weighted: record
  *which* signals fired and how strong each one is, and let "high" require
  at least two independent anchors (for example SNI and CIDR, or a DNS answer
  and CIDR).
- `extract_crypto_flows` failures in the pipeline are swallowed by a bare
  `except: pass` (`pipeline.py:266`), so crypto results can vanish with no
  trace.

### 3.3 Scalability
- `rebuild_flows_stream` closes a flow only when a later packet *with the
  same key* arrives. Idle flows are never evicted, and every packet record,
  including `_raw_tcp_payload` bytes, stays in memory until EOF. The design is
  streaming in name only, and memory grows with capture size.
- `detect_voip_by_bitrate` rescans every packet for each 1-second window step,
  which is O(packets × windows). A one-hour call is far too slow.
- `/api/analyze` loads **every packet row** into Python just to count them.
  `get_packets` is unbounded `fetchall()`.
- `check_cidr_matching` loops over the ranges once per endpoint per flow.
  Replace it with sorted integer intervals and `bisect`.
- `rebuild_flows` and `rebuild_flows_stream` duplicate about 120 lines of the
  same logic.

### 3.4 Security and forensic integrity
- **CSRF / drive-by evidence destruction.** There is no CSRF token, no
  `Origin` or `Host` check, and no authentication. While the tool runs, any
  web page the analyst visits can `POST` to
  `http://127.0.0.1:5000/api/reset/all` and wipe all evidence. A DNS
  rebinding attack could also read it. Add Host/Origin checks, a per-session
  CSRF token, and a typed confirmation for destructive endpoints.
- Deletions and resets leave **no audit record**. A forensic tool should
  append to a deletion ledger with user, time, hash and reason.
- The job ID is used directly in a file path (`job_queue.py:23`). On Windows
  the Flask `string` converter accepts `\`. Validate it as a UUID.
- **OPSEC leak:** `socket.gethostbyaddr` (`geolocation.py:132`) sends
  investigated IPs to the system DNS resolver unless `WA_OFFLINE=1` is set,
  and it is set only by `run_offline.cmd`. Running `python -m src.webapp.app`
  leaks them. Make offline mode the default.
- The production server is Flask's development server (`app.run`).
  `waitress` is already bundled; use it, as the harness does.
- Uploads are filtered with an extension **blocklist**. Use an allowlist
  based on magic bytes.

### 3.5 Jobs and reliability
- Jobs live in an in-process `ThreadPoolExecutor`. A restart leaves job files
  stuck at `running` forever, with no recovery or resume.
- In-file progress never updates. The pipeline only reports progress when
  `job_id` is passed, and `job_queue` never passes it. A 2 GB file sits at
  0% until it finishes.

### 3.6 Open-source hygiene
- **There is no `LICENSE` file.** Legally, the project is not open source yet.
- About 220 MB of installers and databases are committed to git
  (`Wireshark-x64.exe` 95 MB, close to GitHub's 100 MB hard limit;
  `GeoLite2-City.mmdb` 63 MB; the Python installer; `wheels/`). Clones are
  very slow. Ship the offline bundle as a **GitHub Release asset**.
- **GeoLite2 redistribution:** MaxMind's GeoLite2 EULA restricts
  redistributing the databases. Check the current terms. The safer path is to
  have users fetch them with their own free key (`download_assets.py` already
  exists).
- There is no CI, no `pyproject.toml`, and imports rely on `sys.path` hacks.
  The CLI's `--output-dir` writes nothing.
- 6 of 52 tests fail in a normal environment. The global `langgraph` is
  0.2.38 while the harness locks 1.2.15, and the harness tests do not skip
  when the wrong version is installed. Gate them with `pytest.importorskip`
  or move them to a separate test job.
- Tests use the app's own writer to make PCAPNG input. That is why bug #1
  went unnoticed. Add real Wireshark-written fixtures.
- The README links sample captures on Google Drive. Make sure they contain no
  third-party personal data, or anonymize them (for example with
  `TraceWrangler` or `tcprewrite --seed`).

---

## 4. Fix plan (in order)

Each phase ends with a test that would have caught the bug.

### Phase 0: stop wrong output (1 to 2 days)

Status: done, except keeping `orig_len`. Changing the reader's 3-tuple would
touch every caller, so that moves to Phase 2 with the flow-table rework.
Regression tests: `tests/test_capture_robustness.py`.
1. Reader: read the PCAPNG block type in the section's byte order. Validate
   block lengths (at least 12, a multiple of 4, no larger than the remaining
   file). On a truncated final record, stop cleanly and set
   `stats['truncated'] = True`. Support SPB, base-2 `if_tsresol` and
   `if_tsoffset`. Keep `orig_len`.
2. Writer: write every PCAPNG field little-endian. Validate the output with
   `capinfos` or `tshark` in tests when available.
3. Fixtures: commit three or four tiny real captures written by
   Wireshark/dumpcap (LE pcapng, nanosecond pcap, SLL2, truncated) under
   `tests/fixtures/`.
4. Classifier: port-only matches can give at most `low`. `high` needs SNI or
   a DNS answer for a WhatsApp domain, or a Meta CIDR match **plus** one more
   anchor. Do not seed the registry from port or CIDR evidence alone. Add
   regression tests for FCM:5228, APNs:5223 and an Instagram flow on
   `157.240.x`.
5. Crypto: fix the direction filter (#8), take roles from
   `client_ip`/`server_ip` (#9), and fix HRR handling: keep both
   ClientHellos and use the second ServerHello (#10).

### Phase 1: reassembly, the basis for the crypto and PQ claims (about 1 week)

Status: done. Handshakes are now parsed once per flow from reassembled
streams (`tls_crypto_analyzer.analyze_flow_handshakes`), and the result also
feeds the classifier's SNI. Also fixed along the way:
- the ServerHello key-share length was 2 bytes too long, which flagged a size
  mismatch on every ServerHello;
- IP length fields are now honoured, so Ethernet padding is no longer payload;
- IPv4 non-first fragments are skipped;
- ClientHello `supported_versions` is parsed, so `flag_offers_tls12` now works;
- crypto rows no longer lose columns that the first row lacked.

Still open:
- only the first 64 KiB of each TCP direction is reassembled;
- QUIC is detected on UDP/443 only;
- IPv6 fragments and QUIC Version Negotiation are not handled;
- all of this is checked against synthetic captures only, not yet against real
  Chrome or WhatsApp traffic.
6. Add a small per-flow TCP reassembler for the **first N KB of each
   direction only** (enough for handshakes). Order by sequence number, drop
   retransmissions, and cap the buffer. Feed TLS and Noise parsing from it
   instead of from single packets.
7. QUIC: buffer CRYPTO frames by offset across Initial packets, then parse
   the contiguous prefix. Add v2 salt and labels and ACK_ECN. Move
   `QUIC_SECRETS` into per-pipeline state.
8. Run Noise detection on 5222 and 443. Anchor the `WA` prologue at stream
   offset 0. Parse the documented prologue (`WA` + version bytes, or `ED` +
   routing header).
9. Tests: a ClientHello with X25519MLKEM768 split over two segments, and a
   Chrome-style scrambled QUIC Initial. Both must give `key_share_offered`
   or `server_selected`.

### Phase 2: scale and reliability (about 1 week)

Status: done, with these changes to the original plan:
- **No packet sampling.** Every WhatsApp packet is evidence: it is written
  to the database and to the filtered PCAP. Instead, idle flows are released
  as soon as they time out, and TCP payload bytes beyond the 128 KiB
  handshake window are dropped.
- **Measured result:** on a synthetic 160,000-packet, 2-hour capture, peak
  memory was 56 MiB with the sweep versus 179 MiB without it, and the old
  figure grows with capture length. The 56 MiB is mostly the fixed
  50,000-packet OS-detection sample, which is freed after detection.

Also done:
- The OS hint now reaches flow timeouts (defect #7).
- Original packet length is kept from the reader through to the filtered
  output.
- A `POST /api/jobs/<id>/resume` API was added; it has no UI button yet.

Still open:
- Throughput is about 5,400 packets/s.
- Dashboard pages and `complete_upload_analysis` still load all packets for
  a scope.
10. Flow table with a periodic idle sweep driven by capture time (each N
    packets, evict flows idle longer than their timeout). Store per-flow
    *aggregates* plus a bounded packet sample instead of every packet. Remove
    the `rebuild_flows` duplicate.
11. Make `detect_voip_by_bitrate` O(n) with a two-pointer window.
12. Pass `job_id` into the pipeline. On startup, mark orphaned `running` jobs
    as `interrupted` and allow resume.
13. Run with waitress. Paginate or aggregate in SQL instead of
    `fetchall()`.

### Phase 3: security and integrity (2 to 3 days)

Status: done, with these changes to the original plan:
- **Origin/Referer checks instead of CSRF tokens.** Browsers always send an
  Origin header on cross-site POST and DELETE requests, so refusing a foreign
  or `null` Origin (or Referer) blocks cross-site attacks without editing
  every JavaScript call. Tools like curl, which send neither header, keep
  working.
- **Host allowlist.** Requests whose Host is not `localhost`, `127.0.0.1` or
  `::1` are refused, which blocks DNS rebinding. Extra names can be allowed
  with `WA_ALLOWED_HOSTS`.
- **Both apps guarded.** The main app and the AI companion share
  `src/webapp/request_guard.py`.
- **Typed confirmation for reset only.** Per-file deletion already asked the
  analyst to type DELETE.
- **The append-only ledger lives in the registry database.** Every deletion
  path writes to it, including reset. Each entry records the time, the OS
  user, the action, which copy was deleted, its SHA-256, its size, its path
  and an optional reason. It can be read at `GET /api/evidence/deletions`.

Tests: `tests/test_security.py`.

Still open:
- No UI page shows the ledger yet.
- Filtered evidence that a re-run regenerates is not ledgered, because it is
  derived output that the job recreates.
14. Add a Host/Origin allowlist, CSRF tokens, typed confirmation for
    reset/delete, and an append-only deletion ledger.
15. Validate job IDs as UUIDs. Make offline mode the default. Accept uploads
    by magic-byte allowlist.

### Phase 4: open-source readiness (2 to 3 days)

Status: done, with these choices:
- **License and metadata.** Apache-2.0 `LICENSE`, `CITATION.cff` (author
  Shubhamm5515), `CONTRIBUTING.md` and `SECURITY.md` at the repository root,
  plus a lawful-use section in the README.
- **Packaging.** `pyproject.toml` provides the `wa-pcap` command. The CLI now
  writes `summary.json`, `flows.csv` and `crypto.csv`. Only editable installs
  work for now, because the package is named `src`; rename it before
  publishing to PyPI.
- **Fuzzing.** `tests/test_fuzz.py` is a seeded fuzzer with no new
  dependency. It covers the reader, the full pipeline, `parse_packet`, the
  TLS/QUIC parsers and flow-level handshake analysis. It found one real
  bug: an index error on 4-byte BSD-loopback frames, now fixed.
- **CI.** `.github/workflows/ci.yml` runs on Ubuntu and Windows: compile
  check, tests, and a 2,000-iteration fuzz run. A ruff lint step is
  non-blocking until its first green run. The workflow has not run on GitHub
  yet.
- **Binaries.** They stay in the repository, at your choice. Release assets
  and a history rewrite were not done.
16. Add `LICENSE` (Apache-2.0 or GPL-3.0; GPL matches Wireshark's ecosystem),
    `CITATION.cff`, `CONTRIBUTING.md`, `SECURITY.md` and an ethics/lawful-use
    statement.
17. Add `pyproject.toml` with console script `wa-pcap`, and make the CLI
    write JSON or CSV results.
18. Add GitHub Actions: lint, pytest and a parser fuzz smoke test.
19. Move installers, wheels and GeoLite2 to Release assets. Rewriting history
    (`git filter-repo`) is optional but makes clones fast.
20. Fuzz the reader and parsers with Hypothesis or Atheris. The bugs in §2
    are exactly what a fuzzer finds in minutes.

---

## 5. Making it research-grade: proof of work

Ranked by credibility per unit of effort.

1. **A labeled ground-truth dataset and benchmark.** This matters most.
   Use two or three phones you control (Android and iOS) and script
   reproducible actions: text, image, voice note, document, voice call, video
   call, group call, and idle. Capture with dumpcap and keep a timestamped
   action log. Publish anonymized PCAPs, the manifest, and
   `scripts/evaluate.py`, which prints a confusion matrix and precision/recall
   for each class. Without this, no classifier claim is defensible. With it,
   the project becomes a citable artifact (Zenodo DOI).
2. **A PQ-readiness observatory for messaging traffic.** Once reassembly
   works, measure for each capture and over time which Meta/WhatsApp
   endpoints negotiate `X25519MLKEM768` over TLS and QUIC, compared with
   classical groups. Report a per-flow "harvest-now-decrypt-later exposure"
   label: classical KEX means recorded traffic is quantum-vulnerable later.
   Track Noise frame sizes in the WhatsApp channel to detect whether a hybrid
   PQ handshake ever ships. ML-KEM-768 encapsulation keys are 1,184 bytes,
   which is far larger than the current 32-byte ephemerals, so a deployment
   would be visible. A dated longitudinal series is publishable on its own.
3. **Fingerprinting:** JA4 / JA4S (and JA4X for certificates) per flow, to
   tell client builds apart and spot TLS-stack changes between app versions.
   This is cheap once the ClientHello is reassembled.
4. **Encrypted-traffic side-channel study.** Measure what activity leaks
   through sizes and timing despite E2EE, and evaluate padding or shaping
   countermeasures. Frame it as privacy research: it shows the limits of
   E2EE metadata protection.
5. **Operator-grade inputs:** GTP-U and PPPoE decapsulation, plus importers
   for Zeek `conn.log` and NetFlow/IPFIX. This lets researchers who only have
   flow records or carrier captures use the tool.
6. **Interoperable output:** export to the CASE/UCO forensic ontology, Zeek-
   style logs, and STIX, so other tools can consume the results.
7. **A learned classifier, compared against the heuristics** on the same
   benchmark, with feature attributions. Report both. A negative result
   ("heuristics are as good as the learned model") is also publishable.
8. **Publish:** a JOSS paper for the software, plus a workshop paper (DFRWS,
   TMA, or a PQC-migration venue) for the PQ-observatory results. Add a
   preprint on arXiv.

What makes this proof of work: a reproducible benchmark, a fuzzed and CI-
tested parser, and a dated PQ-adoption dataset. Each of the three can be
verified independently by a reviewer.
