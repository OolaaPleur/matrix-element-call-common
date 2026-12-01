# Matrix Element Call Common

Shared Python utilities for the Matrix Element Call bot ecosystem.

> [!TIP]
> Issues and pull requests are welcome; changes here affect both bots. [Open an issue](https://github.com/OolaaPleur/matrix-element-call-common/issues) · [pull requests](https://github.com/OolaaPleur/matrix-element-call-common/pulls)

## What's in here

### `matrix_bot_common.cross_signing`

Matrix cross-signing bootstrap logic shared between the music bot, the scrobbler and other bots. Handles:

- Generating Ed25519 master / self-signing / user-signing keypairs
- Uploading them via `/_matrix/client/v3/keys/device_signing/upload`
- Signing the current device key via `/_matrix/client/v3/keys/signatures/upload`
- UIA (User-Interactive Auth) pending-approval flow for `org.matrix.cross_signing_reset`
- Persisting private keys to `data/cross_signing_keys.json` (mode 600, atomic write)
- Never replacing existing keys on the server unless `CROSS_SIGNING_ALLOW_RESET=1` is set (a missing or stale local file only logs how to restore the keys with `python3 -m matrix_bot_common.restore_keys`, which asks for the account's recovery key)

**Entry point**: `ensure_cross_signing(homeserver, token, user_id, device_id, data_dir)`

### `matrix_bot_common.nio_hardening`

Runtime guards for matrix-nio 0.26 + vodozemac-python 0.10, applied automatically when `matrix_bot_common` is imported. Other users' devices could otherwise stop a bot's sync:

- a device key that is not 32 bytes makes vodozemac < 0.11.2 panic ([GHSA-pqp6-f7wc-6498](https://github.com/matrix-org/vodozemac/security/advisories/GHSA-pqp6-f7wc-6498)); the `PanicException` is not an `Exception` and kills the process. The device is now ignored;
- an inbound pre-key message with an unknown one-time key, or a malformed Olm body, raised out of nio and dropped the rest of the sync batch. It is now logged and dropped (the device is marked for unwedging, as for other Olm decryption errors);
- a one-time key that cannot start an Olm session no longer stops sessions with the other devices in the same `/keys/claim` response.

Tests: `<bot venv>/bin/python -m unittest discover -s tests -v` (needs `matrix-nio[e2e]`).

## Install

Clone alongside the bot repos (they reference it via `../matrix-element-call-common`):

```bash
git clone https://github.com/OolaaPleur/matrix-element-call-common
# then from any bot directory:
pip install -r requirements.txt
```

Or install directly:

```bash
pip install ../matrix-element-call-common
# or from GitHub:
pip install git+https://github.com/OolaaPleur/matrix-element-call-common
```

## Used by

- [matrix-element-call-musicbot](https://github.com/OolaaPleur/matrix-element-call-musicbot)
- [matrix-element-call-scrobbler](https://github.com/OolaaPleur/matrix-element-call-scrobbler)
- other bots of the author

## License

MIT — see [LICENSE](LICENSE).
