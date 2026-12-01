"""Tests for matrix_bot_common.nio_hardening.

Run from a bot's venv (needs matrix-nio[e2e]):
    <venv>/bin/python -m unittest discover -s tests -v

Each case first shows that unpatched nio fails, then that the guard handles it.
"""

import base64
import unittest
from types import SimpleNamespace
from unittest import mock

import vodozemac
from nio.api import Api
from nio.crypto import OlmDevice
from nio.crypto import olm_machine
from nio.events import DummyEvent, OlmEvent
from nio.store import SqliteMemoryStore

Olm = olm_machine.Olm
# Unpatched methods, saved before importing matrix_bot_common (which patches on import).
ORIG = {
    name: Olm.__dict__[name]
    for name in ("verify_json", "_handle_key_claiming", "_create_inbound_session", "decrypt_event")
}

import matrix_bot_common  # noqa: E402,F401  (applies the guards)
from matrix_bot_common import nio_hardening  # noqa: E402

BOT, BOT_DEV = "@bot:example.org", "BOTDEVICE"
EVIL = "@evil:example.org"


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode().rstrip("=")


def make_olm() -> Olm:
    return Olm(BOT, BOT_DEV, SqliteMemoryStore(BOT, BOT_DEV))


def unpatched(*names):
    return mock.patch.multiple(Olm, **{n: ORIG[n] for n in names})


def signed(account: vodozemac.Account, user_id: str, device_id: str, obj: dict) -> dict:
    sig = account.sign(Api.to_canonical_json(obj).encode()).to_base64()
    return {**obj, "signatures": {user_id: {f"ed25519:{device_id}": sig}}}


def add_device(olm: Olm, user_id: str, device_id: str, account: vodozemac.Account) -> None:
    olm.device_store.add(
        OlmDevice(
            user_id,
            device_id,
            {
                "ed25519": account.ed25519_key.to_base64(),
                "curve25519": account.curve25519_key.to_base64(),
            },
        )
    )


def fresh_otk(account: vodozemac.Account) -> str:
    account.generate_one_time_keys(1)
    key = list(account.one_time_keys.values())[-1]
    account.mark_keys_as_published()
    return key.to_base64()


class HardeningTest(unittest.TestCase):
    def test_applied_and_idempotent(self):
        self.assertTrue(getattr(Olm, "_matrix_bot_common_hardened", False))
        before = Olm.verify_json
        self.assertTrue(nio_hardening.apply())
        self.assertIs(Olm.verify_json, before)

    def test_verify_json_bad_ed25519_key_length(self):
        olm = make_olm()
        # vodozemac 0.10 panics when the base64 string has 44 characters but
        # decodes to 31 bytes (padded) or 33 bytes.
        padded31 = base64.b64encode(b"\x01" * 31).decode()
        for key in (b64(b"\x01" * 33), padded31):
            obj = {"keys": {"x": "y"}, "signatures": {EVIL: {"ed25519:EVILDEV": b64(b"\x00" * 64)}}}
            with unpatched("verify_json"):
                with self.assertRaises(BaseException) as ctx:
                    olm.verify_json(dict(obj), key, EVIL, "EVILDEV")
                self.assertEqual(type(ctx.exception).__name__, "PanicException")
                self.assertNotIsInstance(ctx.exception, Exception)
            self.assertFalse(olm.verify_json(obj, key, EVIL, "EVILDEV"))
            self.assertIn("signatures", obj)

    def test_verify_json_valid_signature_still_passes(self):
        olm = make_olm()
        acc = vodozemac.Account()
        obj = signed(acc, EVIL, "DEV", {"keys": {"a": "b"}})
        obj["unsigned"] = {"x": 1}  # not covered by the signature
        self.assertTrue(olm.verify_json(obj, acc.ed25519_key.to_base64(), EVIL, "DEV"))
        self.assertIn("signatures", obj)
        self.assertIn("unsigned", obj)
        other = vodozemac.Account().ed25519_key.to_base64()
        self.assertFalse(olm.verify_json(obj, other, EVIL, "DEV"))

    def _claim_response(self, olm):
        bad, good = vodozemac.Account(), vodozemac.Account()
        add_device(olm, EVIL, "BAD", bad)
        add_device(olm, EVIL, "GOOD", good)
        zero_otk = b64(bytes(32))  # non-contributory: session creation must fail
        response = SimpleNamespace(
            one_time_keys={
                EVIL: {
                    "BAD": {"signed_curve25519:A": signed(bad, EVIL, "BAD", {"key": zero_otk})},
                    "GOOD": {"signed_curve25519:B": signed(good, EVIL, "GOOD", {"key": fresh_otk(good)})},
                }
            }
        )
        return response, good.curve25519_key.to_base64()

    def test_key_claiming_bad_otk_does_not_block_other_devices(self):
        olm = make_olm()
        response, good_curve = self._claim_response(olm)
        with unpatched("_handle_key_claiming"):
            with self.assertRaises(vodozemac.SessionCreationException):
                olm._handle_key_claiming(response)
        self.assertIsNone(olm.session_store.get(good_curve))

        olm = make_olm()
        response, good_curve = self._claim_response(olm)
        olm._handle_key_claiming(response)  # must not raise
        self.assertIsNotNone(olm.session_store.get(good_curve))

    def _prekey_with_unknown_otk(self, olm):
        sender = vodozemac.Account()
        stranger = vodozemac.Account()  # its one-time key is unknown to the bot
        bot_curve = vodozemac.Curve25519PublicKey.from_base64(olm.account.identity_keys["curve25519"])
        otk = vodozemac.Curve25519PublicKey.from_base64(fresh_otk(stranger))
        msg = sender.create_outbound_session(bot_curve, otk).encrypt(b"{}")
        return sender.curve25519_key.to_base64(), msg.to_pre_key()

    def test_inbound_session_creation_error_is_handled(self):
        olm = make_olm()
        sender_key, prekey = self._prekey_with_unknown_otk(olm)
        with unpatched("_create_inbound_session"):
            with self.assertRaises(vodozemac.SessionCreationException):
                olm.decrypt(EVIL, sender_key, prekey)
        with self.assertLogs("nio.crypto.log", "ERROR") as logs:
            self.assertIsNone(olm.decrypt(EVIL, sender_key, prekey))
        self.assertIn("Failed to create new session from prekeymessage", "\n".join(logs.output))

    def test_malformed_olm_body_is_dropped(self):
        olm = make_olm()
        own = olm.account.identity_keys["curve25519"]
        event = OlmEvent(
            source={}, sender=EVIL, sender_key=b64(bytes(32)),
            ciphertext={own: {"type": 0, "body": "!!! not base64 !!!"}},
        )
        with unpatched("decrypt_event"):
            with self.assertRaises(ValueError):
                olm.decrypt_event(event)
        with self.assertLogs("matrix_bot_common.nio_hardening", "WARNING"):
            self.assertIsNone(olm.decrypt_event(event))

    def test_valid_prekey_message_still_decrypts(self):
        olm = make_olm()
        sender_acc = vodozemac.Account()
        add_device(olm, EVIL, "SENDER", sender_acc)
        olm.account.generate_one_time_keys(1)
        bot_otk = list(olm.account._account.one_time_keys.values())[-1]
        bot_curve = vodozemac.Curve25519PublicKey.from_base64(olm.account.identity_keys["curve25519"])
        payload = {
            "type": "m.dummy",
            "content": {},
            "sender": EVIL,
            "sender_device": "SENDER",
            "recipient": BOT,
            "recipient_keys": {"ed25519": olm.account.identity_keys["ed25519"]},
            "keys": {"ed25519": sender_acc.ed25519_key.to_base64()},
        }
        session = sender_acc.create_outbound_session(bot_curve, bot_otk)
        msg_type, body = session.encrypt(Api.to_json(payload).encode()).to_parts()
        self.assertEqual(msg_type, 0)
        event = OlmEvent(
            source={}, sender=EVIL, sender_key=sender_acc.curve25519_key.to_base64(),
            ciphertext={bot_curve.to_base64(): {"type": 0, "body": b64(body)}},
        )
        self.assertIsInstance(olm.decrypt_event(event), DummyEvent)


if __name__ == "__main__":
    unittest.main()
