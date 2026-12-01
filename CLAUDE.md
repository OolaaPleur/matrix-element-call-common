# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A minimal shared Python package (`matrix_bot_common`) extracted from the Matrix bot ecosystem — currently just `cross_signing.py`. Used by musicbot and scrobbler (and other bots of the author) as an **editable install of this sibling checkout**: `-e ../matrix-element-call-common` in `requirements.txt`, or `[tool.uv.sources] matrix-bot-common = { path = "../matrix-element-call-common", editable = true }` in uv projects. Docker images and CI install it from GitHub instead. **A change here goes live in each bot on its next restart** — nothing to reinstall or pin, so restart them one at a time and check the log ("already validly signed"). Other code imports `_query_server`, `_sign_device`, `_verify_device_sig` and `load_local_keys` — keep those names. Deployment-specific notes (which bots, where their keys live) are in `CLAUDE.local.md`, which is not committed.

## Package structure

```
matrix_bot_common/
├── __init__.py          (applies nio_hardening on import)
├── cross_signing.py     (Matrix cross-signing bootstrap)
└── nio_hardening.py     (patches nio's Olm, see below)
tests/test_nio_hardening.py   (unittest, run with a bot's venv; each case shows unpatched nio failing first)
matrix_bot_common/restore_keys.py      (`python3 -m matrix_bot_common.restore_keys` in a bot dir: write the keys file from secret storage; needs the recovery key; ships in the bots' images)
pyproject.toml
```

## Install for development

```bash
pip install -e .
# or from a sibling bot directory:
pip install -e ../matrix-element-call-common
```

[matrix-element-call-musicbot](https://github.com/OolaaPleur/matrix-element-call-musicbot) and [matrix-element-call-scrobbler](https://github.com/OolaaPleur/matrix-element-call-scrobbler) reference this package via `-e ../matrix-element-call-common` in their `requirements.txt`; uv-based bots via a `[tool.uv.sources]` path entry.

## cross_signing.py

Pure functions — no bot-specific state. Dependencies: `aiohttp`, `PyNaCl` (both already pulled in by the bots' `matrix-nio[e2e]` dependency).

**Public API** (one function):
```python
async def ensure_cross_signing(
    homeserver: str,
    token: str,
    user_id: str,
    device_id: str,
    data_dir: Path,
) -> None
```

Called once after `keys_upload` during bot startup. **Never raises** (errors are logged as a warning; some callers don't wrap it in a try). Order of checks:
1. A pending approval (`data/cross_signing_pending.json`, from an earlier UIA 401) → retry the upload with the saved session; on success save the keys and sign the device. Pending files older than a day or unreadable (no `session_id`/payload/keys) are moved to `.expired` and ignored. A non-401 answer to the retry (5xx, 429) keeps the file and retries next start instead of asking for approval again.
2. `keys/query` must return HTTP 200, otherwise skip. (Before 2026-11-25 an error response — 429, 401 — read as "no keys on the server" and started a key reset.)
3. No keys at all on the server (fresh account) → generate, upload (UIA → pending + approval URL from the server's response), sign the device.
4. Device already validly signed by the server's self-signing key → nothing to do; if the local keys file is missing (info) or stale (warning), say so — a new device couldn't be signed.
5. Local keys match the server → sign the device.
6. Otherwise (local file missing or stale, or the server has only part of the key set) → **warn and point to `python3 -m matrix_bot_common.restore_keys`; never replace the account's keys** unless the bot runs with `CROSS_SIGNING_ALLOW_RESET=1` (replacing them un-verifies the bot everywhere, for every user who verified it).

Private keys are written atomically with mode 600 from the start and fsync'ed before the rename (`_write_private`), to `data/cross_signing_keys.json`; the JSON format is unchanged and also read by other tools (e.g. musicbot's `scripts/show_cross_signing_fingerprint.py`).

## Adding new shared code

Only extract code that is already identical in the bots with a realistic risk of diverging. Do not add abstractions here that don't exist yet in the bots.

## nio_hardening.py

Added 2026-12-01 after an E2EE audit. matrix-nio 0.26.0 + vodozemac-python 0.10.0 let other users' devices stop a bot: a device ed25519 key of 31/33 bytes makes vodozemac panic in `Olm.verify_json` (GHSA-pqp6-f7wc-6498, fixed in vodozemac 0.11.2, no Python release yet), and pyo3's `PanicException` is a `BaseException` that no `except Exception` catches; `SessionCreationException` (inbound pre-key with an unknown one-time key, outbound non-contributory key) and `DecodeException` (malformed Olm body) escape nio and drop the rest of the sync batch, whose `next_batch` is already stored. `apply()` wraps `verify_json`, `_handle_key_claiming` (one device per call), `_create_inbound_session` (creation errors re-raised as `OlmDecryptionException`, so nio's own handler logs and unwedges) and `decrypt_event` (Olm events only). It checks the methods exist and logs a warning instead of patching if nio changed. Drop each guard once fixed upstream: the length check with vodozemac-python ≥ 0.11.2, the rest with a matrix-nio release that catches these errors.
