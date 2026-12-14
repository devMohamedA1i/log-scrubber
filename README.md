# sec-log-scrubber

Structured JSON log scrubber stripping bearer tokens, cookies, sensitive keys, and Luhn-valid card numbers before shipping logs.
Built with Python for application security and software supply-chain safety, it is designed to run locally and be exercised entirely offline in tests.

## Problem

Logs routinely capture credentials in headers and payloads. This scrubber redacts by key and by pattern while preserving log structure and non-secret card-like numbers.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Scrub a log stream:

```bash
cat app.jsonl | sec-log-scrubber --extra-key session > clean.jsonl
```

3. Python API:

```python
from sec_log_scrubber import scrub_value

print(scrub_value({"authorization": "Bearer abcdefghij"}))
```

## Architecture

Sensitive keys (password/secret/token/authorization/cookies/API keys, plus extras) are replaced wholesale. Strings additionally scrub bearer tokens, cookie pairs, and card numbers that pass Luhn validation.

## Usage

CLI flags: positional `input`, `--output/-o`, and repeated `--extra-key`.

## License

Apache-2.0. See [LICENSE](LICENSE).
