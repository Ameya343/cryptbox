"""
Hardware binding (TPM) and tamper-evidence.

These touch the real TPM and DPAPI, so the machine-dependent cases skip where
the hardware is absent. Each test that creates a TPM key deletes it again;
nothing is left in the chip.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import tempfile
import unittest

import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptbox import hardware, integrity, vault
from cryptbox.vault import AccountStore, AuthenticationError, VaultError

PASSWORD = "a long enough test passphrase"
_REPORT = hardware.hardware_report()
_HAS_TPM = _REPORT["tpm"]
_HAS_DPAPI = _REPORT["dpapi"]


@unittest.skipUnless(_HAS_TPM, "no TPM on this machine")
class TestTpmBinding(unittest.TestCase):

    def test_create_recover_destroy(self):
        binding = hardware.create_binding()
        self.addCleanup(lambda: hardware.destroy(binding.provider, binding.name))
        self.assertEqual(binding.provider, hardware.PROVIDER_TPM)
        secret = bytes(binding.secret)
        recovered = hardware.unprotect(binding.provider, binding.name, binding.sealed)
        self.assertEqual(bytes(recovered), secret)

    def test_sealed_secret_is_not_the_plaintext(self):
        binding = hardware.create_binding()
        self.addCleanup(lambda: hardware.destroy(binding.provider, binding.name))
        self.assertNotIn(bytes(binding.secret), binding.sealed)
        self.assertEqual(len(binding.sealed), 256)      # RSA-2048 block

    def test_destroyed_key_cannot_recover(self):
        """A destroyed TPM key is exactly what another machine would present."""
        binding = hardware.create_binding()
        sealed, provider, name = binding.sealed, binding.provider, binding.name
        hardware.destroy(provider, name)
        with self.assertRaises(hardware.HardwareUnavailable):
            hardware.unprotect(provider, name, sealed)

    def test_each_binding_is_independent(self):
        a = hardware.create_binding()
        self.addCleanup(lambda: hardware.destroy(a.provider, a.name))
        b = hardware.create_binding()
        self.addCleanup(lambda: hardware.destroy(b.provider, b.name))
        self.assertNotEqual(a.name, b.name)
        # a's sealed secret must not come back under b's key
        with self.assertRaises(hardware.HardwareError):
            got = hardware.unprotect(b.provider, b.name, a.sealed)
            self.assertNotEqual(bytes(got), bytes(a.secret))


@unittest.skipUnless(_HAS_DPAPI, "no DPAPI on this machine")
class TestLocalSealing(unittest.TestCase):

    def test_round_trip(self):
        blob = hardware.seal_local(b"a value to bind to this machine")
        self.assertEqual(bytes(hardware.unseal_local(blob)),
                         b"a value to bind to this machine")

    def test_tampered_blob_is_rejected(self):
        blob = bytearray(hardware.seal_local(b"authentic"))
        blob[len(blob) // 2] ^= 0xFF
        with self.assertRaises(hardware.HardwareUnavailable):
            hardware.unseal_local(bytes(blob))


@unittest.skipUnless(_HAS_TPM, "no TPM on this machine")
class TestVaultHardwareBinding(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="cbx-hw-")
        self._profile = vault.LOGIN_PROFILE
        vault.LOGIN_PROFILE = "fast"
        vault.reset_attempt_throttle()
        self.store = AccountStore(self.directory)
        self._to_destroy = []

    def tearDown(self):
        for provider, name in self._to_destroy:
            hardware.destroy(provider, name)
        vault.LOGIN_PROFILE = self._profile
        shutil.rmtree(self.directory, ignore_errors=True)

    def _bind(self, session):
        session.enable_hardware_binding(PASSWORD)
        info = session.hardware_info
        self._to_destroy.append((info["provider"], info["name"]))
        return info

    def test_enable_requires_a_recovery_key(self):
        session, _ = self.store.create("norecov", PASSWORD,
                                       with_recovery_key=False)
        with self.assertRaises(VaultError):
            session.enable_hardware_binding(PASSWORD)
        self.assertFalse(session.is_hardware_bound)

    def test_bound_account_opens_on_this_machine(self):
        session, _ = self.store.create("bound", PASSWORD)
        self._bind(session)
        session.lock()
        reopened = self.store.get("bound").unlock(PASSWORD)
        self.assertTrue(reopened.is_hardware_bound)
        reopened.lock()

    def test_stolen_file_will_not_open_elsewhere(self):
        """
        THE POINT. Destroying the TPM key reproduces, exactly, what a copy of
        the account file meets on any other computer: the right password is no
        longer enough.
        """
        session, recovery = self.store.create("victim", PASSWORD)
        info = self._bind(session)
        session.lock()
        hardware.destroy(info["provider"], info["name"])   # = another machine

        with self.assertRaises(AuthenticationError) as caught:
            self.store.get("victim").unlock(PASSWORD)
        self.assertIn("different machine", str(caught.exception).lower())

        # The recovery key is the portable way back in, by design.
        recovered = self.store.get("victim").unlock_with_recovery_key(recovery)
        recovered.lock()

    def test_wrong_machine_does_not_trip_the_lockout(self):
        """A right password on the wrong machine is not a failed attempt."""
        session, _ = self.store.create("nolock", PASSWORD)
        info = self._bind(session)
        session.lock()
        hardware.destroy(info["provider"], info["name"])
        for _ in range(8):
            with self.assertRaises(AuthenticationError):
                self.store.get("nolock").unlock(PASSWORD)
        account = self.store.get("nolock")
        self.assertEqual(account.lockout_remaining(), 0.0)

    def test_disable_restores_portability(self):
        session, _ = self.store.create("tofree", PASSWORD)
        info = self._bind(session)
        self.assertTrue(session.is_hardware_bound)
        session.disable_hardware_binding(PASSWORD)
        self.assertFalse(session.is_hardware_bound)
        # the TPM key is gone, but the account still opens by password
        with self.assertRaises(hardware.HardwareUnavailable):
            hardware.unprotect(info["provider"], info["name"], b"x" * 256)
        session.lock()
        self.store.get("tofree").unlock(PASSWORD).lock()

    def test_wrong_password_enable_changes_nothing(self):
        session, _ = self.store.create("safe", PASSWORD)
        with self.assertRaises(AuthenticationError):
            session.enable_hardware_binding("the wrong password")
        self.assertFalse(session.is_hardware_bound)
        session.lock()
        # still opens with the real password, unbound
        self.store.get("safe").unlock(PASSWORD).lock()

    def test_the_vault_contents_survive_binding(self):
        session, _ = self.store.create("data", PASSWORD)
        session.add_key("important")
        self._bind(session)
        session.lock()
        reopened = self.store.get("data").unlock(PASSWORD)
        self.assertIn("important", reopened.key_labels())
        reopened.lock()


class TestIntegrityManifest(unittest.TestCase):

    def test_manifest_covers_the_package_and_is_stable(self):
        first = integrity.compute_manifest()
        self.assertIn("core.py", first)
        self.assertIn("hardware.py", first)
        self.assertEqual(first, integrity.compute_manifest())      # deterministic
        self.assertEqual(integrity.manifest_digest(first),
                         integrity.manifest_digest(first))

    def test_a_single_changed_byte_shows_up(self):
        base = integrity.compute_manifest()
        tampered = dict(base)
        victim = next(iter(tampered))
        tampered[victim] = "0" * 64
        self.assertNotEqual(integrity.manifest_digest(base),
                            integrity.manifest_digest(tampered))
        diff = integrity.diff_manifests(tampered, base)
        self.assertEqual(diff["status"], "modified")
        self.assertEqual(diff["changed"], [victim])

    def test_added_and_removed_files_are_reported(self):
        base = integrity.compute_manifest()
        with_extra = dict(base, **{"planted.py": "a" * 64})
        self.assertEqual(integrity.diff_manifests(with_extra, base)["added"],
                         ["planted.py"])
        fewer = dict(base)
        gone = fewer.pop(next(iter(fewer)))
        self.assertTrue(integrity.diff_manifests(fewer, base)["removed"])

    def test_bless_then_check_round_trips(self):
        """
        Blessing the current files and immediately checking must report "ok".
        Done with the real reference backed up and restored, so the test does
        not depend on — or disturb — whatever reference is shipped.
        """
        path = os.path.join(os.path.dirname(integrity.__file__),
                            integrity.REFERENCE_NAME)
        backup = None
        if os.path.exists(path):
            with open(path, "rb") as handle:
                backup = handle.read()
        try:
            integrity.write_reference()
            result = integrity.check_against_reference()
            self.assertEqual(result["status"], "ok",
                             f"changed={result['changed']} added={result['added']} "
                             f"removed={result['removed']}")
        finally:
            if backup is not None:
                with open(path, "wb") as handle:
                    handle.write(backup)
            elif os.path.exists(path):
                os.remove(path)


@unittest.skipUnless(_HAS_DPAPI, "no DPAPI for the hardware pin")
class TestIntegrityHardwarePin(unittest.TestCase):

    def setUp(self):
        self.store_dir = tempfile.mkdtemp(prefix="cbx-pin-")

    def tearDown(self):
        shutil.rmtree(self.store_dir, ignore_errors=True)

    def test_pin_then_verify_ok(self):
        integrity.pin_to_hardware(self.store_dir)
        self.assertEqual(integrity.verify_against_hardware(self.store_dir)["status"],
                         "ok")

    def test_no_pin_is_reported(self):
        self.assertEqual(integrity.verify_against_hardware(self.store_dir)["status"],
                         "no-pin")

    def test_a_pin_for_a_different_digest_is_modified(self):
        sealed = hardware.seal_local(b"f" * 64)        # not the real digest
        with open(os.path.join(self.store_dir, integrity.PIN_NAME),
                  "w", encoding="utf-8") as handle:
            json.dump({"sealed": base64.b64encode(sealed).decode("ascii")}, handle)
        self.assertEqual(integrity.verify_against_hardware(self.store_dir)["status"],
                         "modified")


if __name__ == "__main__":
    unittest.main(verbosity=2)
