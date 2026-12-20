"""
Adversarial tests: concurrent access, fault tolerance, login bypass.

These are deliberately hostile. Each one states the property it is defending,
so a failure says what broke rather than just that something did.

Run with:  python -m unittest tests.test_robustness -v
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptbox import core, vault
from cryptbox.vault import (
    AccountStore, AuthenticationError, BackupAvailable, VaultError)

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASSWORD = "a long enough test passphrase"


def _read_account(directory: str) -> tuple[str, dict]:
    name = [f for f in os.listdir(directory) if f.endswith(".account")][0]
    path = os.path.join(directory, name)
    with open(path, encoding="utf-8") as fh:
        return path, json.load(fh)


def _write_account(path: str, document: dict) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(document, fh)


class VaultTestCase(unittest.TestCase):
    """Shared setup: a temp store with scrypt turned down so tests are quick."""

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="cbx-robust-")
        self._saved_profile = vault.LOGIN_PROFILE
        vault.LOGIN_PROFILE = "fast"
        # The in-memory attempt counter is keyed by path and outlives any one
        # store, so tests that guess passwords on purpose would otherwise lock
        # each other out.
        vault.reset_attempt_throttle()
        self.store = AccountStore(self.directory)

    def tearDown(self):
        vault.LOGIN_PROFILE = self._saved_profile
        shutil.rmtree(self.directory, ignore_errors=True)

    def make(self, name="tester", password=PASSWORD):
        return self.store.create(name, password)


# ==========================================================================
# 1. Can the login be bypassed?
# ==========================================================================

class TestLoginBypass(VaultTestCase):
    """
    The claim under test: the vault cannot be opened without the password or
    the recovery key, even by someone who can freely rewrite the account file.
    """

    def test_rewriting_the_wrapped_key_does_not_open_the_vault(self):
        """
        The strongest attack on this design: an attacker replaces the wrapped
        vault key with one they wrapped themselves, under a password they know.
        They then "log in" successfully — but with a vault key of their own
        choosing, which must not decrypt the real vault.
        """
        session, _ = self.make()
        session.add_key("the secret key")
        session.lock()

        path, document = _read_account(self.directory)
        account = self.store.get("tester")

        attacker_key = core.generate_key()          # a key the attacker knows
        forged = account._wrap("password", attacker_key, b"attacker password")
        document["wrapped_keys"] = [forged]
        _write_account(path, document)

        with self.assertRaises(VaultError) as caught:
            self.store.get("tester").unlock("attacker password")
        self.assertNotIsInstance(caught.exception, AuthenticationError)
        self.assertIn("vault", str(caught.exception).lower())

    def test_deleting_the_wrapping_does_not_help(self):
        session, _ = self.make()
        session.lock()
        path, document = _read_account(self.directory)
        document["wrapped_keys"] = []
        _write_account(path, document)
        with self.assertRaises(VaultError):
            self.store.get("tester").unlock(PASSWORD)

    def test_scrypt_parameter_downgrade_breaks_decryption(self):
        """
        Lowering the stored scrypt cost must not make guessing cheaper: the
        parameters are bound to the wrapping, so changing them changes the
        derived key and the blob simply stops decrypting.
        """
        session, _ = self.make()
        session.lock()
        path, document = _read_account(self.directory)
        for entry in document["wrapped_keys"]:
            entry["log_n"] = 1
        _write_account(path, document)
        with self.assertRaises(VaultError):
            self.store.get("tester").unlock(PASSWORD)

    def test_empty_and_null_passwords_rejected(self):
        self.make()
        for attempt in ("", " ", "\x00"):
            with self.subTest(password=repr(attempt)):
                with self.assertRaises(VaultError):
                    self.store.get("tester").unlock(attempt)

    def test_clearing_the_vault_field_is_detected(self):
        session, _ = self.make()
        session.lock()
        path, document = _read_account(self.directory)
        document["vault"] = ""
        _write_account(path, document)
        with self.assertRaises(VaultError):
            self.store.get("tester").unlock(PASSWORD)

    def test_swapping_another_accounts_vault_is_detected(self):
        """Grafting a vault you *can* open onto an account you cannot."""
        first, _ = self.make("alice", "alice's long passphrase")
        first.add_key("alice key")
        first.lock()
        second, _ = self.make("bob", "bob's long passphrase")
        second.add_key("bob key")
        second.lock()

        alice_path = self.store._path_for("alice")
        bob_path = self.store._path_for("bob")
        with open(alice_path, encoding="utf-8") as fh:
            alice_doc = json.load(fh)
        with open(bob_path, encoding="utf-8") as fh:
            bob_doc = json.load(fh)

        alice_doc["vault"] = bob_doc["vault"]       # Bob's vault, Alice's wrapping
        _write_account(alice_path, alice_doc)
        with self.assertRaises(VaultError):
            self.store.get("alice").unlock("alice's long passphrase")

    def test_renaming_the_account_does_not_grant_access(self):
        session, _ = self.make("alice", "alice's long passphrase")
        session.lock()
        path, document = _read_account(self.directory)
        document["username"] = "root"
        _write_account(path, document)
        # Still needs Alice's password, whatever it now calls itself.
        with self.assertRaises(VaultError):
            self.store.get("alice").unlock("wrong password entirely")

    def test_lockout_is_documented_as_advisory_only(self):
        """
        The counter throttles the UI and nothing more. This test records that
        honestly: an attacker with file access resets it. scrypt is the real
        defence, so this is not a finding — it is the documented boundary.
        """
        self.make()
        for _ in range(6):
            with self.assertRaises(AuthenticationError):
                self.store.get("tester").unlock("wrong")
        self.assertGreater(self.store.get("tester").lockout_remaining(), 0)

        path, document = _read_account(self.directory)
        document["failed_attempts"] = 0
        document["lockout_until"] = 0
        _write_account(path, document)
        self.assertEqual(self.store.get("tester").lockout_remaining(), 0)
        # But the password is still required.
        with self.assertRaises(AuthenticationError):
            self.store.get("tester").unlock("still wrong")

    def test_forged_recovery_wrapping_does_not_open_the_vault(self):
        """
        An attacker replaces the recovery wrapping with one they control. The
        unwrap step then succeeds — it is their own key coming back out — but
        that key does not decrypt the vault, so they learn nothing. Note the
        attack is destructive: it overwrites the genuine wrapping, which is
        vandalism anyone with write access could do anyway, not a bypass.
        """
        session, _ = self.make()
        session.add_key("the secret key")
        session.lock()

        path, document = _read_account(self.directory)
        account = self.store.get("tester")
        document["wrapped_keys"] = [
            w for w in document["wrapped_keys"] if w["method"] != "recovery"
        ] + [account._wrap("recovery", core.generate_key(), b"\x00" * 20)]
        _write_account(path, document)

        with self.assertRaises(VaultError) as caught:
            self.store.get("tester").unlock_with_recovery_key(
                vault.format_recovery_key(b"\x00" * 20))
        # Not an auth failure: the wrapping opened, the vault did not.
        self.assertNotIsInstance(caught.exception, AuthenticationError)

    def test_genuine_recovery_key_still_works_after_failed_attempts(self):
        session, recovery = self.make()
        session.add_key("kept")
        session.lock()
        for _ in range(3):
            with self.assertRaises(VaultError):
                self.store.get("tester").unlock_with_recovery_key("AAAA-BBBB")
        recovered = self.store.get("tester").unlock_with_recovery_key(recovery)
        self.assertEqual(recovered.key_labels(), ["kept"])


    def test_resetting_the_counter_in_the_file_does_not_clear_the_lockout(self):
        """
        THE ATTACK: guess until locked out, then zero `failed_attempts` in the
        account file to get another free run at it.

        The on-disk counter cannot stop this — it is the thing being edited.
        The in-memory counter can, for as long as the program keeps running,
        which is why both exist. Neither is the real defence; scrypt's cost is.
        """
        session, _ = self.make("guessed", PASSWORD)
        session.lock()
        path = self.store._path_for("guessed")

        for _ in range(6):
            with self.assertRaises(AuthenticationError):
                self.store.get("guessed").unlock("wrong guess entirely")

        # Locked out, as expected.
        with self.assertRaises(AuthenticationError) as caught:
            self.store.get("guessed").unlock(PASSWORD)
        self.assertIn("Try again in", str(caught.exception))

        # Now wipe the counter in the file, the way an attacker would.
        with open(path, encoding="utf-8") as fh:
            document = json.load(fh)
        document["failed_attempts"] = 0
        document["lockout_until"] = 0
        _write_account(path, document)

        with self.assertRaises(AuthenticationError) as caught:
            self.store.get("guessed").unlock(PASSWORD)
        self.assertIn("Try again in", str(caught.exception),
                      "zeroing the file cleared the lockout")

    def test_a_correct_password_clears_both_counters(self):
        """A lockout that outlived a successful sign-in would lock the user out."""
        session, _ = self.make("recovers", PASSWORD)
        session.lock()
        for _ in range(3):
            with self.assertRaises(AuthenticationError):
                self.store.get("recovers").unlock("not it")

        session = self.store.get("recovers").unlock(PASSWORD)
        self.assertEqual(session.account.failed_attempts, 0)
        self.assertEqual(session.account.lockout_remaining(), 0.0)
        session.lock()
        # And the in-memory half is clear too: more wrong guesses than the
        # free allowance would have tripped it had it not been reset.
        for _ in range(3):
            with self.assertRaises(AuthenticationError):
                self.store.get("recovers").unlock("not it")
        self.store.get("recovers").unlock(PASSWORD).lock()


# ==========================================================================
# 2. Concurrent access
# ==========================================================================

class TestConcurrency(VaultTestCase):
    """
    The property under test: two sessions on one account must not silently
    lose each other's writes.
    """

    def test_two_sessions_do_not_lose_each_others_keys(self):
        self.make()
        first = self.store.get("tester").unlock(PASSWORD)
        second = self.store.get("tester").unlock(PASSWORD)

        first.add_key("from first")
        second.add_key("from second")

        final = self.store.get("tester").unlock(PASSWORD)
        labels = set(final.key_labels())
        self.assertIn("from first", labels)
        self.assertIn("from second", labels)

    def test_threaded_writes_all_survive(self):
        session, _ = self.make()
        errors = []

        def worker(index: int) -> None:
            try:
                own = self.store.get("tester").unlock(PASSWORD)
                own.add_key(f"key-{index}")
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [], f"workers raised: {errors}")
        final = self.store.get("tester").unlock(PASSWORD)
        labels = set(final.key_labels())
        missing = {f"key-{i}" for i in range(5)} - labels
        self.assertEqual(missing, set(), f"lost writes: {missing}")

    def test_a_session_sees_another_sessions_writes_after_reload(self):
        """
        A session caches the decrypted vault, so a long-lived window would
        never notice a second instance's changes without an explicit reload.
        This is what the GUI calls when switching tabs.
        """
        self.make()
        first = self.store.get("tester").unlock(PASSWORD)
        second = self.store.get("tester").unlock(PASSWORD)

        second.add_key("added elsewhere")
        self.assertNotIn("added elsewhere", first.key_labels())   # cached view
        first.reload()
        self.assertIn("added elsewhere", first.key_labels())

    def test_a_deletion_elsewhere_is_not_resurrected(self):
        """The stale snapshot must not write a deleted key back."""
        session, _ = self.make()
        session.add_key("doomed")
        other = self.store.get("tester").unlock(PASSWORD)
        other.remove_key("doomed")

        # The first session still has it cached; any write must not revive it.
        session.add_key("unrelated")
        final = self.store.get("tester").unlock(PASSWORD)
        self.assertNotIn("doomed", final.key_labels())
        self.assertIn("unrelated", final.key_labels())

    def test_concurrent_processes_do_not_corrupt_the_account(self):
        """Two app instances writing at once must not produce invalid JSON."""
        self.make()
        script = (
            "import sys, time;"
            f"sys.path.insert(0, {PROJECT!r});"
            "from cryptbox import vault;"
            "vault.LOGIN_PROFILE='fast';"
            f"s=vault.AccountStore({self.directory!r}).get('tester').unlock({PASSWORD!r});"
            "[s.add_key('proc-%s-%d' % (sys.argv[1], i)) for i in range(3)]"
        )
        processes = [
            subprocess.Popen([sys.executable, "-c", script, str(n)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for n in range(3)
        ]
        for process in processes:
            process.communicate(timeout=120)

        # Whatever interleaving happened, the file must still be loadable.
        final = self.store.get("tester").unlock(PASSWORD)
        self.assertIsNotNone(final.key_labels())

    def test_duplicate_account_creation_races_to_one_winner(self):
        """Two processes creating the same username: exactly one must win."""
        script = (
            "import sys;"
            f"sys.path.insert(0, {PROJECT!r});"
            "from cryptbox import vault;"
            "vault.LOGIN_PROFILE='fast';"
            f"st=vault.AccountStore({self.directory!r});"
            "import sys as s2\n"
            "try:\n"
            f"    st.create('racer', {PASSWORD!r})\n"
            "    print('CREATED')\n"
            "except Exception as e:\n"
            "    print('REFUSED')\n"
        )
        processes = [
            subprocess.Popen([sys.executable, "-c", script],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True)
            for _ in range(4)
        ]
        results = [p.communicate(timeout=120)[0].strip() for p in processes]
        created = results.count("CREATED")
        self.assertEqual(created, 1,
                         f"expected exactly one winner, got {created}: {results}")
        # And the survivor must be usable.
        self.assertTrue(self.store.get("racer").unlock(PASSWORD))

    def test_concurrent_file_encryption_to_one_directory(self):
        """Parallel encrypts must not collide over temporary files."""
        key = core.generate_key()
        sources = []
        for index in range(6):
            path = os.path.join(self.directory, f"src{index}.bin")
            with open(path, "wb") as fh:
                fh.write(os.urandom(300_000))
            sources.append(path)

        errors = []

        def encrypt(path: str) -> None:
            try:
                core.encrypt_file(path, path + ".cbx", key=key)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=encrypt, args=(p,)) for p in sources]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        for path in sources:
            with open(path, "rb") as fh:
                original = fh.read()
            with open(path + ".cbx", "rb") as fh:
                encrypted = fh.read()
            self.assertEqual(core.decrypt_bytes(encrypted, key=key), original)


    def test_logins_to_one_account_run_in_parallel(self):
        """
        Every mutation serialises on the account lock, which is correct — but
        scrypt must not run inside it. Holding the lock across a deliberately
        slow derivation made concurrent sign-ins queue, so four users signing
        in took four times as long as one, for no benefit: the derivation
        touches nothing shared.

        Measured, not assumed. With a profile slow enough to see, N parallel
        logins should cost roughly one derivation, not N.
        """
        vault.LOGIN_PROFILE = "balanced"       # ~0.4s, slow enough to time
        self.addCleanup(setattr, vault, "LOGIN_PROFILE", "fast")
        session, _ = self.make("timed", PASSWORD)
        session.lock()

        def login():
            self.store.get("timed").unlock(PASSWORD).lock()

        start = time.perf_counter()
        login()
        one = time.perf_counter() - start

        workers = 4
        threads = [threading.Thread(target=login) for _ in range(workers)]
        start = time.perf_counter()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        many = time.perf_counter() - start

        # Serialised, `many` would be about workers * one. Allow generous
        # slack for scheduling and the lock's own short critical sections,
        # but it must be clearly below the serial cost.
        self.assertLess(
            many, one * workers * 0.75,
            f"{workers} logins took {many:.2f}s against {one:.2f}s for one — "
            f"they are still serialising on the account lock")

    def test_a_wrong_password_is_still_reported_if_the_file_vanishes(self):
        """
        Recording a failure is now a separate, locked write that happens after
        the derivation, so the file can disappear in between. The user must
        still be told the password was wrong rather than handed a file error
        that reads like a bug.

        The deletion is injected into the derivation itself, because that is
        the only moment the lock is not held.
        """
        session, _ = self.make("fragile", PASSWORD)
        session.lock()
        path = self.store._path_for("fragile")
        account = self.store.get("fragile")

        genuine = vault.derive_key_from_secret

        def delete_then_derive(secret, salt, params):
            try:
                os.remove(path)
            except OSError:
                pass
            return genuine(secret, salt, params)

        vault.derive_key_from_secret = delete_then_derive
        self.addCleanup(setattr, vault, "derive_key_from_secret", genuine)

        with self.assertRaises(AuthenticationError) as caught:
            account.unlock("definitely not the password")
        self.assertIn("Incorrect password", str(caught.exception))

    def test_a_password_change_during_a_login_does_not_break_it(self):
        """
        Phase 1 reads the wrapping, then the lock is released for the slow
        derivation, then phase 3 re-reads. A password change landing in that
        window rewraps the *same* vault key, so a sign-in already under way
        with the old password must still complete — it is not a stale read.
        """
        session, _ = self.make("mid-change", "the first password")
        session.add_key("before the change")
        session.lock()
        path = self.store._path_for("mid-change")
        account = self.store.get("mid-change")

        genuine = vault.derive_key_from_secret

        def change_then_derive(secret, salt, params):
            vault.derive_key_from_secret = genuine   # once only
            other = self.store.get("mid-change").unlock("the first password")
            other.change_password("a different password entirely")
            other.lock()
            return genuine(secret, salt, params)

        vault.derive_key_from_secret = change_then_derive
        self.addCleanup(setattr, vault, "derive_key_from_secret", genuine)

        session = account.unlock("the first password")
        self.assertIn("before the change", session.key_labels())
        session.lock()
        self.assertTrue(os.path.exists(path))

        # The injection must actually have fired, or this test proves nothing.
        self.assertIs(vault.derive_key_from_secret, genuine)
        self.store.get("mid-change").unlock("a different password entirely").lock()
        with self.assertRaises(AuthenticationError):
            self.store.get("mid-change").unlock("the first password")


# ==========================================================================
# 3. Fault tolerance
# ==========================================================================

class TestFaultTolerance(VaultTestCase):
    """What happens when writes fail, files are damaged, or junk is left behind."""

    def test_truncated_account_file_reports_clearly(self):
        session, _ = self.make()
        session.lock()
        path, _ = _read_account(self.directory)
        with open(path, encoding="utf-8") as fh:
            content = fh.read()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content[:len(content) // 2])
        with self.assertRaises(VaultError) as caught:
            self.store.get("tester")
        self.assertNotIsInstance(caught.exception, AuthenticationError)

    def test_garbage_file_reports_clearly(self):
        session, _ = self.make()
        session.lock()
        path, _ = _read_account(self.directory)
        with open(path, "wb") as fh:
            fh.write(os.urandom(400))
        with self.assertRaises(VaultError):
            self.store.get("tester")

    def test_missing_fields_report_clearly(self):
        session, _ = self.make()
        session.lock()
        path, document = _read_account(self.directory)
        for field in ("wrapped_keys", "vault", "username"):
            with self.subTest(missing=field):
                damaged = dict(document)
                damaged.pop(field, None)
                _write_account(path, damaged)
                try:
                    self.store.get("tester").unlock(PASSWORD)
                except VaultError:
                    pass
                except KeyError as exc:
                    self.fail(f"raised raw KeyError instead of VaultError: {exc}")

    def _stage_rollback(self, user="victim"):
        """
        Set up the rollback: an old copy as the backup, a damaged live file,
        and a password that was changed in between. Returns the old password,
        which must not work unless the rollback is accepted.
        """
        session, _ = self.make(user, "the original password")
        session.add_key("seed")
        session.lock()

        path = self.store._path_for(user)
        stolen = path + ".stolen"
        shutil.copy2(path, stolen)

        changed = self.store.get(user).unlock("the original password")
        changed.change_password("the new password after a leak")
        changed.lock()

        shutil.copy2(stolen, path + ".bak")
        with open(path, "wb") as fh:
            fh.write(b"\xff\xfe corrupted")
        return "the original password"

    def test_backup_rollback_does_not_happen_without_consent(self):
        """
        THE ATTACK: damage the live account file so the program falls back to
        a backup taken before a password change, reinstating the old password.

        Anyone able to write the backup could overwrite the live file with the
        same old copy anyway, so this is not a new capability — but it must
        not happen because a program decided to be helpful. Opening the
        account must fail and say what is on offer.
        """
        old_password = self._stage_rollback()

        with self.assertRaises(BackupAvailable) as caught:
            self.store.get("victim")

        message = str(caught.exception)
        self.assertIn("older state", message)
        self.assertIn("password", message)
        self.assertIn("Nothing has been loaded", message)

        # And the revoked password still gets nowhere.
        with self.assertRaises(VaultError):
            self.store.get("victim").unlock(old_password)

    def test_backup_is_used_when_the_user_explicitly_asks(self):
        """
        The other half: refusing silently must not mean refusing forever.
        An explicit yes loads the backup — and is still flagged afterwards.
        """
        old_password = self._stage_rollback()

        account = self.store.get("victim", allow_backup=True)
        self.assertTrue(account.loaded_from_backup)
        self.assertIn("older copy", account.backup_warning)
        self.assertIn("password", account.backup_warning)

        # Consented to, the rollback is real: the old password works again.
        session = account.unlock(old_password)
        self.assertIn("seed", session.key_labels())
        session.lock()

    def test_a_session_on_a_backup_keeps_working(self):
        """
        Once the user has agreed to run on the backup, reloading inside that
        session must not start refusing it again — every mutation re-reads,
        so a refusal there would break the session on its first write.
        """
        old_password = self._stage_rollback()
        session = self.store.get("victim", allow_backup=True).unlock(old_password)
        session.add_key("added while on the backup")
        session.reload()
        self.assertIn("added while on the backup", session.key_labels())
        session.lock()

    def test_a_healthy_account_is_not_flagged(self):
        session, _ = self.make()
        session.lock()
        self.assertFalse(self.store.get("tester").loaded_from_backup)
        self.assertEqual(self.store.get("tester").backup_warning, "")

    def test_listing_survives_a_corrupt_account_file(self):
        """One broken file must not hide every other account."""
        self.make("good", PASSWORD)
        broken = os.path.join(self.directory, "broken.account")
        with open(broken, "w", encoding="utf-8") as fh:
            fh.write("{not json at all")
        self.assertIn("good", self.store.list_accounts())

    def test_failed_vault_write_leaves_the_old_vault_readable(self):
        """A crash mid-save must not destroy what was already stored."""
        session, _ = self.make()
        session.add_key("precious")

        original_replace = os.replace

        def exploding_replace(src, dst):
            raise OSError(28, "No space left on device")

        os.replace = exploding_replace
        try:
            with self.assertRaises(OSError):
                session.add_key("will fail")
        finally:
            os.replace = original_replace

        reopened = self.store.get("tester").unlock(PASSWORD)
        self.assertIn("precious", reopened.key_labels())

    def test_leftover_part_files_are_not_mistaken_for_accounts(self):
        self.make()
        with open(os.path.join(self.directory, "stale.account.part"), "w",
                  encoding="utf-8") as fh:
            fh.write("{}")
        self.assertEqual(self.store.list_accounts(), ["tester"])

    def test_stale_scratch_files_are_swept_but_fresh_ones_are_kept(self):
        """A killed process orphans a .part file; a running one must not lose its."""
        self.make()
        stale = os.path.join(self.directory, "old.account.part")
        fresh = os.path.join(self.directory, "live.account.part")
        for path in (stale, fresh):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("partial")
        old_time = time.time() - 7200
        os.utime(stale, (old_time, old_time))

        removed = self.store.sweep_stale_temp_files()
        self.assertEqual(removed, 1)
        self.assertFalse(os.path.exists(stale))
        self.assertTrue(os.path.exists(fresh))

    def test_temp_names_are_unique_per_writer(self):
        """
        A shared '<target>.part' is itself a concurrency bug: two writers would
        interleave into one scratch file and publish the result.
        """
        names = {core._temp_name("/tmp/target") for _ in range(200)}
        self.assertEqual(len(names), 200)

    def test_replace_retries_while_the_destination_is_held_open(self):
        """
        On Windows a rename fails outright if anything holds the destination
        open. The retry turns that hard failure into a short wait.
        """
        from cryptbox import locking

        source = os.path.join(self.directory, "src.txt")
        target = os.path.join(self.directory, "dst.txt")
        with open(source, "w", encoding="utf-8") as fh:
            fh.write("new")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("old")

        attempts = {"count": 0}
        real_replace = os.replace

        def flaky(src, dst):
            attempts["count"] += 1
            if attempts["count"] < 3:
                raise PermissionError(13, "being used by another process")
            return real_replace(src, dst)

        os.replace = flaky
        try:
            locking.replace_atomic(source, target, attempts=10, delay=0.001)
        finally:
            os.replace = real_replace

        self.assertEqual(attempts["count"], 3)
        with open(target, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "new")

    def test_replace_gives_up_eventually(self):
        from cryptbox import locking

        real_replace = os.replace
        os.replace = lambda src, dst: (_ for _ in ()).throw(
            PermissionError(13, "always locked"))
        try:
            with self.assertRaises(PermissionError):
                locking.replace_atomic("a", "b", attempts=3, delay=0.001)
        finally:
            os.replace = real_replace

    def test_interrupted_file_encryption_leaves_no_usable_output(self):
        key = core.generate_key()
        source = os.path.join(self.directory, "data.bin")
        with open(source, "wb") as fh:
            fh.write(os.urandom(core.CHUNK_SIZE * 3))
        target = os.path.join(self.directory, "out.cbx")

        stop = {"count": 0}

        def cancelled() -> bool:
            stop["count"] += 1
            return stop["count"] > 2

        with self.assertRaises(core.CryptBoxError):
            core.encrypt_file(source, target, key=key, cancelled=cancelled)
        self.assertFalse(os.path.exists(target))
        self.assertFalse(os.path.exists(target + ".part"))

    def test_vault_key_is_destroyed_on_lock(self):
        """
        The key lives in a SecretBytes, which is zeroed in place on lock().
        Whether it is really gone from the process's memory is checked by
        scanning for it in tests/test_memory.py; this only checks the
        bookkeeping, which a scan cannot distinguish from a renamed attribute.
        """
        session, _ = self.make()
        secret = session._vault_key
        self.assertEqual(len(secret), 32)
        self.assertFalse(secret.closed)
        session.lock()
        self.assertTrue(secret.closed)
        with self.assertRaises(ValueError):
            with secret.exposed():
                pass


if __name__ == "__main__":
    unittest.main(verbosity=2)
