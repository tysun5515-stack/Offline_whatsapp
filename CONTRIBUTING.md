# Contributing

Thanks for helping. This is a research tool: every contribution should make
its results more correct, better explained or easier to reproduce.

## Set up and test

```powershell
cd project
py -3.12 -m venv .venv
.venv\Scripts\pip install -r requirements.txt pytest
.venv\Scripts\pip install -e . --no-deps
.venv\Scripts\python -m pytest -q
```

The AI companion's tests need its own environment
(`whatsapp_ai_harness/requirements.txt`); without that environment they are
skipped.

## Rules for changes

- **A bug fix comes with a test that fails without it.** Parser and
  classifier fixes go in `tests/test_capture_robustness.py`.
- **Classifier changes need evidence.** Say which capture shows the problem
  and what the analyzer reported before and after the change
  (see `project/docs/REAL_CAPTURE_FINDINGS.md`). A new threshold or
  heuristic needs a source or a measurement.
- **Never commit real traffic.** Real captures contain other people's
  addresses and metadata. Test fixtures are synthetic, made by
  `tests/fixtures/make_fixtures.py`. A real capture shared for a bug report
  must be anonymised first (for example with `tcprewrite`), and only with
  the consent of everyone in it.
- **Keep claims honest.** Encrypted traffic cannot prove message content,
  identity or exact activity. Labels and reports must say what is inferred
  and how.

## Large files

The repository root holds the offline bundle's installers, wheels and
GeoLite2 databases (about 220 MB). Do not add more binaries. GitHub refuses
any single file over 100 MB, and `Wireshark-x64.exe` is already close to that
limit.
