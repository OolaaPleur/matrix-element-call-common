"""Runtime guards for matrix-nio's Olm machine (matrix-nio 0.26 + vodozemac-python 0.10).

Untrusted input from other users' devices can stop a nio bot's sync:

1. ``Olm.verify_json`` parses every remote device's ed25519 key with
   ``vodozemac.Ed25519PublicKey.from_base64``. vodozemac < 0.11.2 panics on a key
   that decodes to 31 or 33 bytes (GHSA-pqp6-f7wc-6498), and pyo3 raises
   ``PanicException``, which is a ``BaseException``: no ``except Exception``
   catches it, so the process dies. Any member of a shared encrypted room (or
   their homeserver) can publish such a device key, and the bot then crashes on
   every start while it queries keys.
2. An inbound pre-key message whose session cannot be created (unknown or reused
   one-time key) raises ``vodozemac.SessionCreationException``, which nio does not
   catch. A malformed ciphertext body raises ``DecodeException`` outside nio's
   try. Both abort the whole sync response after nio has already stored its
   ``next_batch``: the remaining to-device events (room keys from others), room
   events and key uploads of that batch are lost. Anyone can send such a
   to-device message.
3. ``Olm.create_session`` ("TODO this can fail") raises ``SessionCreationException``
   for a non-contributory one-time key and ``KeyException`` for a malformed one;
   this aborts ``_handle_key_claiming`` for every device after the bad one.

``apply()`` wraps the affected methods so that these cases are logged and
skipped. It is idempotent and called when ``matrix_bot_common`` is imported.
Remove a guard once the fix ships upstream: (1) vodozemac-python >= 0.11.2,
(2)/(3) matrix-nio.
"""

from __future__ import annotations

import base64
import binascii
import functools
import logging
from types import SimpleNamespace

logger = logging.getLogger(__name__)

_MARKER = "_matrix_bot_common_hardened"


def _is_panic(exc: BaseException) -> bool:
    # pyo3_runtime.PanicException is not importable by a stable name.
    return type(exc).__name__ == "PanicException"


def _ed25519_key_len_ok(key) -> bool:
    """False only when the key is clearly not 32 bytes; otherwise let vodozemac decide."""
    if not isinstance(key, str):
        return False
    try:
        raw = base64.b64decode(key + "=" * (-len(key) % 4), validate=True)
    except (binascii.Error, ValueError):
        return True  # not standard base64: vodozemac rejects it with KeyException
    return len(raw) == 32


def apply() -> bool:
    """Patch nio's Olm class. Returns True if the guards are active."""
    try:
        import vodozemac
        from nio.crypto import olm_machine
        from nio.events import OlmEvent
    except ImportError:
        return False  # no nio/vodozemac (e.g. a tool that only restores keys)

    Olm = olm_machine.Olm
    if getattr(Olm, _MARKER, False):
        return True
    needed = ("verify_json", "_handle_key_claiming", "_create_inbound_session", "decrypt_event")
    missing = [name for name in needed if not hasattr(Olm, name)]
    if missing:
        logger.warning("nio hardening not applied: Olm lacks %s (nio changed?)", ", ".join(missing))
        return False

    orig_verify_json = Olm.verify_json
    orig_key_claiming = Olm._handle_key_claiming
    orig_create_inbound = Olm._create_inbound_session
    orig_decrypt_event = Olm.decrypt_event
    session_errors = (vodozemac.SessionCreationException, vodozemac.KeyException)

    @functools.wraps(orig_verify_json)
    def verify_json(self, json, user_key, user_id, device_id):
        if not _ed25519_key_len_ok(user_key):
            logger.warning(
                "Ignoring device %s of %s: its ed25519 key is not 32 bytes", device_id, user_id
            )
            return False
        # A shallow copy: if vodozemac panics half way, the caller's dict keeps
        # its "signatures"/"unsigned" (the original pops and restores them).
        try:
            return orig_verify_json(self, dict(json), user_key, user_id, device_id)
        except BaseException as exc:
            if not _is_panic(exc):
                raise
            logger.warning(
                "Ignoring device %s of %s: vodozemac panicked on its keys (%s)", device_id, user_id, exc
            )
            return False

    @functools.wraps(orig_key_claiming)
    def _handle_key_claiming(self, response):
        # One device per call, so a bad one-time key only skips its own device.
        for user_id, devices in response.one_time_keys.items():
            for device_id, one_time_key in devices.items():
                single = SimpleNamespace(one_time_keys={user_id: {device_id: one_time_key}})
                try:
                    orig_key_claiming(self, single)
                except (ValueError, KeyError, TypeError, AttributeError, StopIteration) as exc:
                    # vodozemac's exceptions are ValueErrors; the rest is a
                    # malformed key object from the server.
                    logger.warning(
                        "Could not start an Olm session with device %s of %s: %s: %s",
                        device_id, user_id, type(exc).__name__, exc,
                    )

    @functools.wraps(orig_create_inbound)
    def _create_inbound_session(self, sender, sender_key, message):
        session = orig_create_inbound(self, sender, sender_key, message)
        first_decrypt = getattr(session, "first_decrypt", None)
        if first_decrypt is None:
            return session

        # nio creates the vodozemac session lazily, in the first decrypt(), and
        # only catches OlmDecryptionException/DecodeException there. Re-raise a
        # creation error as one of those, so nio logs it and unwedges the device.
        def guarded_first_decrypt(msg):
            try:
                return first_decrypt(msg)
            except session_errors as exc:
                raise vodozemac.OlmDecryptionException(
                    f"cannot create inbound Olm session: {exc}"
                ) from exc

        session.first_decrypt = guarded_first_decrypt
        return session

    @functools.wraps(orig_decrypt_event)
    def decrypt_event(self, event, room_id=None):
        if not isinstance(event, OlmEvent):
            return orig_decrypt_event(self, event, room_id)
        try:
            return orig_decrypt_event(self, event, room_id)
        except ValueError as exc:
            # Malformed ciphertext body (DecodeException, binascii.Error) or an
            # Olm error nio does not handle: drop this event, keep the sync.
            logger.warning(
                "Dropping undecryptable Olm event from %s (sender key %s): %s: %s",
                event.sender, getattr(event, "sender_key", "?"), type(exc).__name__, exc,
            )
            return None

    Olm.verify_json = verify_json
    Olm._handle_key_claiming = _handle_key_claiming
    Olm._create_inbound_session = _create_inbound_session
    Olm.decrypt_event = decrypt_event
    setattr(Olm, _MARKER, True)
    logger.debug("nio hardening applied")
    return True
