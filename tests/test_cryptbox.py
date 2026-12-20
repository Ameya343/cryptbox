"""
Test suite for CryptBox.

Run with:  python -m unittest discover -s tests -v
       or: python tests/test_cryptbox.py

The emphasis is on the properties that matter rather than on line coverage:
that wrong keys fail, that tampering is caught, that truncation and chunk
reordering are caught, that accounts cannot read each other's vaults, and that
a container never silently decrypts to the wrong thing.
"""

from __future__ import annotations

import io
import os
import shutil
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptbox import certs, core, keyfile, passwords, pqc, shred, vault

FAST = "fast"  # keep scrypt cheap in tests


# --------------------------------------------------------------------------
# Container round-trips
# --------------------------------------------------------------------------

class TestRoundTrip(unittest.TestCase):
    def setUp(self):
        self.key = core.generate_key()

    def test_every_suite_round_trips(self):
        for name in core.SUITES:
            with self.subTest(suite=name):
                blob = core.encrypt_bytes(b"hello world", key=self.key, suite=name)
                self.assertEqual(core.decrypt_bytes(blob, key=self.key), b"hello world")

    def test_sizes_across_chunk_boundaries(self):
        chunk = core.CHUNK_SIZE
        for size in (0, 1, chunk - 1, chunk, chunk + 1, chunk * 2 + 7):
            with self.subTest(size=size):
                data = os.urandom(size)
                blob = core.encrypt_bytes(data, key=self.key)
                self.assertEqual(core.decrypt_bytes(blob, key=self.key), data)

    def test_unicode_text(self):
        message = "Attack at dawn — éàü 🔐 日本語"
        armoured = core.encrypt_text(message, passphrase="pw", profile=FAST)
        self.assertIn("BEGIN CRYPTBOX MESSAGE", armoured)
        self.assertEqual(core.decrypt_text(armoured, passphrase="pw"), message)

    def test_bare_base64_accepted(self):
        armoured = core.encrypt_text("hi", key=self.key)
        body = "".join(line for line in armoured.splitlines()
                       if not line.startswith("-----"))
        self.assertEqual(core.decrypt_text(body, key=self.key), "hi")

    def test_ciphertext_differs_each_time(self):
        """Fresh salt and nonce seed per container: no deterministic output."""
        first = core.encrypt_bytes(b"same", key=self.key)
        second = core.encrypt_bytes(b"same", key=self.key)
        self.assertNotEqual(first, second)

    def test_binary_in_text_decrypt_is_reported(self):
        blob = core.encrypt_bytes(bytes([0xFF, 0xFE, 0x00]), key=self.key)
        with self.assertRaises(core.CryptBoxError):
            core.decrypt_text(core.armor(blob), key=self.key)


# --------------------------------------------------------------------------
# Things that must fail
# --------------------------------------------------------------------------

class TestRejection(unittest.TestCase):
    def setUp(self):
        self.key = core.generate_key()
        self.blob = core.encrypt_bytes(b"x" * 100, key=self.key)

    def test_wrong_key(self):
        with self.assertRaises(core.DecryptionFailed):
            core.decrypt_bytes(self.blob, key=core.generate_key())

    def test_wrong_passphrase(self):
        blob = core.encrypt_bytes(b"secret", passphrase="right", profile=FAST)
        with self.assertRaises(core.DecryptionFailed):
            core.decrypt_bytes(blob, passphrase="wrong")

    def test_every_single_byte_flip_is_caught(self):
        """No byte of the container may be modified without detection."""
        for index in range(len(self.blob)):
            damaged = bytearray(self.blob)
            damaged[index] ^= 0x01
            with self.subTest(byte=index):
                with self.assertRaises(core.CryptBoxError):
                    core.decrypt_bytes(bytes(damaged), key=self.key)

    def test_truncation_is_caught(self):
        big = core.encrypt_bytes(os.urandom(core.CHUNK_SIZE * 2 + 50), key=self.key)
        for cut in (1, 40, len(big) // 2, len(big) - 4, len(big) - 1):
            with self.subTest(cut=cut):
                with self.assertRaises(core.CryptBoxError):
                    core.decrypt_bytes(big[:cut], key=self.key)

    def test_dropping_the_last_chunk_is_caught(self):
        """The final-chunk flag is what makes a clean truncation detectable."""
        data = os.urandom(core.CHUNK_SIZE * 2 + 10)
        blob = core.encrypt_bytes(data, key=self.key)
        offsets = self._chunk_offsets(blob)
        self.assertGreaterEqual(len(offsets), 3)
        # Rebuild without the last chunk, terminator still in place.
        truncated = blob[:offsets[-1]] + b"\x00\x00\x00\x00"
        with self.assertRaises(core.CryptBoxError):
            core.decrypt_bytes(truncated, key=self.key)

    def test_swapping_two_chunks_is_caught(self):
        """Each chunk is bound to its counter, so order cannot be changed."""
        data = os.urandom(core.CHUNK_SIZE * 2 + 10)
        blob = core.encrypt_bytes(data, key=self.key)
        offsets = self._chunk_offsets(blob)
        start = offsets[0]
        (len0,) = struct.unpack(">I", blob[start:start + 4])
        (len1,) = struct.unpack(">I", blob[start + 4 + len0:start + 8 + len0])
        first = blob[start:start + 4 + len0]
        second = blob[start + 4 + len0:start + 8 + len0 + len1]
        swapped = blob[:start] + second + first + blob[start + 8 + len0 + len1:]
        with self.assertRaises(core.CryptBoxError):
            core.decrypt_bytes(swapped, key=self.key)

    def test_not_a_container(self):
        with self.assertRaises(core.InvalidContainer):
            core.decrypt_bytes(b"this is just some text at all", key=self.key)

    def test_key_mode_mismatch_is_explained(self):
        passphrase_blob = core.encrypt_bytes(b"x", passphrase="pw", profile=FAST)
        with self.assertRaises(core.CryptBoxError) as caught:
            core.decrypt_bytes(passphrase_blob, key=self.key)
        self.assertIn("passphrase", str(caught.exception).lower())

    def test_needs_exactly_one_credential(self):
        with self.assertRaises(core.CryptBoxError):
            core.encrypt_bytes(b"x", key=self.key, passphrase="pw")
        with self.assertRaises(core.CryptBoxError):
            core.encrypt_bytes(b"x")

    def test_bad_key_length_refused(self):
        for bad in (b"", b"short", os.urandom(31), os.urandom(33)):
            with self.subTest(length=len(bad)):
                with self.assertRaises(core.CryptBoxError):
                    core.encrypt_bytes(b"x", key=bad)

    @staticmethod
    def _chunk_offsets(blob: bytes) -> list[int]:
        header = core._parse_header(io.BytesIO(blob))
        position = len(header.raw)
        offsets = []
        while position < len(blob):
            (length,) = struct.unpack(">I", blob[position:position + 4])
            if length == 0:
                break
            offsets.append(position)
            position += 4 + length
        return offsets


# --------------------------------------------------------------------------
# Post-quantum
# --------------------------------------------------------------------------

class TestPostQuantum(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = pqc.generate_identity("Alice")
        cls.bob = pqc.generate_identity("Bob", kem="ml-kem-1024", sig="ml-dsa-87")

    def test_hybrid_round_trip(self):
        blob = core.encrypt_bytes(b"for alice only", recipient=self.alice.public())
        self.assertEqual(core.decrypt_bytes(blob, identity=self.alice),
                         b"for alice only")

    def test_wrong_recipient_rejected(self):
        blob = core.encrypt_bytes(b"x", recipient=self.alice.public())
        with self.assertRaises(core.CryptBoxError):
            core.decrypt_bytes(blob, identity=self.bob)

    def test_public_identity_survives_export_import(self):
        text = self.alice.public().to_text()
        restored = pqc.PublicIdentity.from_text(text)
        self.assertEqual(restored.fingerprint, self.alice.fingerprint)
        blob = core.encrypt_bytes(b"ok", recipient=restored)
        self.assertEqual(core.decrypt_bytes(blob, identity=self.alice), b"ok")

    def test_private_identity_survives_export_import(self):
        restored = pqc.Identity.from_dict(self.alice.to_dict())
        self.assertEqual(restored.fingerprint, self.alice.fingerprint)
        blob = core.encrypt_bytes(b"ok", recipient=self.alice.public())
        self.assertEqual(core.decrypt_bytes(blob, identity=restored), b"ok")

    def test_renaming_a_public_key_is_rejected(self):
        """
        The fingerprint covers only the keys, so the self-signature is what
        makes the *name* tamper-evident. Without it, an attacker could relabel
        someone's exported key and the fingerprint would still check out.
        """
        data = self.alice.public().to_dict()
        data["name"] = "Mallory"
        with self.assertRaises(core.CryptBoxError):
            pqc.PublicIdentity.from_dict(data)

    def test_extending_expiry_is_rejected(self):
        data = self.alice.public().to_dict()
        data["expires"] = "2099-01-01T00:00:00Z"
        with self.assertRaises(core.CryptBoxError):
            pqc.PublicIdentity.from_dict(data)

    def test_unsigned_public_key_is_rejected(self):
        data = self.alice.public().to_dict()
        data["self_sig"] = ""
        with self.assertRaises(core.CryptBoxError):
            pqc.PublicIdentity.from_dict(data)

    def test_self_signature_survives_a_clean_export(self):
        restored = pqc.PublicIdentity.from_text(self.alice.public().to_text())
        restored.verify_self_signature()   # must not raise
        self.assertEqual(restored.name, "Alice")

    def test_signature_verifies_and_names_signer(self):
        blob = core.encrypt_bytes(b"signed data", recipient=self.alice.public(),
                                  signer=self.bob)
        out = io.BytesIO()
        header = core.decrypt_stream(io.BytesIO(blob), out, identity=self.alice)
        self.assertEqual(out.getvalue(), b"signed data")
        self.assertTrue(header.is_signed)
        self.assertEqual(header.signer.name, "Bob")
        self.assertTrue(header.signer.matches(self.bob.public()))
        self.assertFalse(header.signer.matches(self.alice.public()))

    def test_tampered_signed_container_rejected(self):
        blob = bytearray(core.encrypt_bytes(b"y" * 500,
                                            recipient=self.alice.public(),
                                            signer=self.bob))
        blob[len(blob) // 2] ^= 0x01
        with self.assertRaises(core.CryptBoxError):
            core.decrypt_bytes(bytes(blob), identity=self.alice)

    def test_transplanted_signature_rejected(self):
        one = core.encrypt_bytes(b"first", recipient=self.alice.public(),
                                 signer=self.bob)
        two = core.encrypt_bytes(b"second", recipient=self.alice.public(),
                                 signer=self.bob)
        forged = one[:one.find(pqc.SIG_MAGIC)] + two[two.find(pqc.SIG_MAGIC):]
        with self.assertRaises(core.CryptBoxError):
            core.decrypt_bytes(forged, identity=self.alice)

    def test_expired_key_cannot_encrypt_but_can_decrypt(self):
        short = pqc.generate_identity("Short", valid_days=1)
        blob = core.encrypt_bytes(b"old data", recipient=short.public())
        short.expires = "2000-01-01T00:00:00Z"
        self.assertTrue(short.public().is_expired)
        with self.assertRaises(core.CryptBoxError):
            core.encrypt_bytes(b"new", recipient=short.public())
        # Old data must still be readable, or expiry would destroy archives.
        self.assertEqual(core.decrypt_bytes(blob, identity=short), b"old data")

    def test_expiry_zero_days_means_expired(self):
        self.assertTrue(pqc.generate_identity("X", valid_days=0).public().is_expired)
        self.assertFalse(pqc.generate_identity("Y", valid_days=None).public().is_expired)


# --------------------------------------------------------------------------
# Certificates
# --------------------------------------------------------------------------

class TestCertificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca = pqc.generate_identity("Root")
        cls.alice = pqc.generate_identity("Alice")
        cls.mallory = pqc.generate_identity("Mallory")

    def test_valid_certificate(self):
        certificate = certs.issue_certificate(self.ca, self.alice.public())
        self.assertIn("vouches for", certs.verify_certificate(certificate))

    def test_survives_serialisation(self):
        certificate = certs.issue_certificate(self.ca, self.alice.public())
        restored = certs.Certificate.from_text(certificate.to_text())
        self.assertIn("vouches for", certs.verify_certificate(restored))

    def test_self_certification_refused(self):
        with self.assertRaises(core.CryptBoxError):
            certs.issue_certificate(self.ca, self.ca.public())

    def test_key_substitution_refused(self):
        """Swapping the embedded key while keeping the claimed fingerprint."""
        certificate = certs.issue_certificate(self.ca, self.alice.public())
        data = certificate.to_dict()
        data["payload"]["subject"] = self.mallory.public().to_dict()
        with self.assertRaises(core.CryptBoxError):
            certs.verify_certificate(certs.Certificate.from_dict(data))

    def test_payload_tampering_refused(self):
        certificate = certs.issue_certificate(self.ca, self.alice.public())
        data = certificate.to_dict()
        data["payload"]["note"] = "fully trusted"
        with self.assertRaises(core.CryptBoxError):
            certs.verify_certificate(certs.Certificate.from_dict(data))

    def test_wrong_pinned_issuer_refused(self):
        certificate = certs.issue_certificate(self.ca, self.alice.public())
        with self.assertRaises(core.CryptBoxError):
            certs.verify_certificate(certificate,
                                     trusted_issuer=self.mallory.public())

    def test_expired_certificate_is_reported_not_raised(self):
        certificate = certs.issue_certificate(self.ca, self.alice.public(),
                                              valid_days=0)
        self.assertIn("expired", certs.verify_certificate(certificate).lower())


# --------------------------------------------------------------------------
# Accounts and vaults
# --------------------------------------------------------------------------

class TestVault(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.store = vault.AccountStore(self.directory)
        # Keep the tests quick: the real login profile is deliberately slow.
        self._saved = vault.LOGIN_PROFILE
        vault.LOGIN_PROFILE = FAST

    def tearDown(self):
        vault.LOGIN_PROFILE = self._saved
        shutil.rmtree(self.directory, ignore_errors=True)

    def _account(self, name="tester", password="a long test passphrase"):
        return self.store.create(name, password)

    def test_create_and_sign_in(self):
        session, recovery = self._account()
        self.assertIsNotNone(recovery)
        session.lock()
        reopened = self.store.get("tester").unlock("a long test passphrase")
        self.assertEqual(reopened.username, "tester")

    def test_wrong_password_rejected(self):
        self._account()
        with self.assertRaises(vault.AuthenticationError):
            self.store.get("tester").unlock("not the password")

    def test_accounts_are_isolated(self):
        first, _ = self._account("alice", "alice's long passphrase")
        second, _ = self._account("bob", "bob's long passphrase")
        first.add_key("alice key")
        second.add_key("bob key")
        self.assertEqual(first.key_labels(), ["alice key"])
        self.assertEqual(second.key_labels(), ["bob key"])
        # One account's password must be useless against another's vault.
        with self.assertRaises(vault.AuthenticationError):
            self.store.get("alice").unlock("bob's long passphrase")

    def test_no_plaintext_on_disk(self):
        session, _ = self._account()
        session.add_key("very secret label", notes="confidential note")
        path = os.path.join(self.directory, os.listdir(self.directory)[0])
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
        self.assertNotIn("very secret label", raw)
        self.assertNotIn("confidential note", raw)

    def test_recovery_key_opens_vault(self):
        session, recovery = self._account()
        session.add_key("kept")
        session.lock()
        recovered = self.store.get("tester").unlock_with_recovery_key(recovery)
        self.assertEqual(recovered.key_labels(), ["kept"])

    def test_bad_recovery_key_rejected(self):
        self._account()
        with self.assertRaises(vault.VaultError):
            self.store.get("tester").unlock_with_recovery_key("AAAA-BBBB-CCCC-DDDD")

    def test_password_change_revokes_the_old_one(self):
        session, _ = self._account()
        session.change_password("a different long passphrase")
        with self.assertRaises(vault.AuthenticationError):
            self.store.get("tester").unlock("a long test passphrase")
        self.assertTrue(self.store.get("tester").unlock("a different long passphrase"))

    def test_weak_password_refused(self):
        with self.assertRaises(vault.VaultError):
            self.store.create("weak", "short")

    def test_duplicate_username_refused_case_insensitively(self):
        self._account("Tester")
        with self.assertRaises(vault.AccountExists):
            self.store.create("tester", "another long passphrase")

    def test_key_rotation_keeps_the_old_key(self):
        session, _ = self._account()
        original = session.add_key("signing", valid_days=30)
        fresh = session.rotate_key("signing")
        self.assertNotEqual(original.key, fresh.key)
        labels = session.key_labels()
        self.assertIn("signing", labels)
        self.assertEqual(len(labels), 2)  # the retired one is kept
        retired = [l for l in labels if l != "signing"][0]
        self.assertEqual(session.get_key(retired).key, original.key)

    def test_contact_name_and_fingerprint_collisions_refused(self):
        session, _ = self._account()
        alice = pqc.generate_identity("Alice").public()
        session.add_contact(alice)
        with self.assertRaises(vault.VaultError):
            session.add_contact(alice)                       # same key
        impostor = pqc.generate_identity("Alice").public()
        with self.assertRaises(vault.VaultError):
            session.add_contact(impostor)                    # same name, other key

    def test_locked_session_refuses_access(self):
        session, _ = self._account()
        session.lock()
        with self.assertRaises(vault.VaultError):
            session.keys()

    def test_vault_contents_survive_a_reopen(self):
        session, _ = self._account()
        session.add_key("persisted")
        session.add_identity("my identity")
        session.add_contact(pqc.generate_identity("Friend").public())
        session.lock()
        reopened = self.store.get("tester").unlock("a long test passphrase")
        self.assertEqual(reopened.key_labels(), ["persisted"])
        self.assertEqual(reopened.identity_names(), ["my identity"])
        self.assertEqual(reopened.contact_names(), ["Friend"])


# --------------------------------------------------------------------------
# Key files
# --------------------------------------------------------------------------

class TestKeyFiles(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.key = core.generate_key()

    def tearDown(self):
        shutil.rmtree(self.directory, ignore_errors=True)

    def _path(self, name="k.cbxkey"):
        return os.path.join(self.directory, name)

    def test_plain_round_trip(self):
        keyfile.save_key(self._path(), self.key, label="test")
        self.assertEqual(keyfile.load_key(self._path()), self.key)
        self.assertEqual(keyfile.inspect_key_file(self._path())["label"], "test")

    def test_protected_round_trip(self):
        keyfile.save_key(self._path(), self.key, passphrase="file passphrase",
                         profile=FAST)
        self.assertTrue(keyfile.is_protected(self._path()))
        with self.assertRaises(core.CryptBoxError):
            keyfile.load_key(self._path())
        with self.assertRaises(core.CryptBoxError):
            keyfile.load_key(self._path(), passphrase="wrong")
        self.assertEqual(keyfile.load_key(self._path(),
                                          passphrase="file passphrase"), self.key)

    def test_corrupted_file_detected(self):
        keyfile.save_key(self._path(), self.key)
        with open(self._path(), encoding="utf-8") as fh:
            document = fh.read()
        damaged = document.replace('"fingerprint": "', '"fingerprint": "X')
        with open(self._path(), "w", encoding="utf-8") as fh:
            fh.write(damaged)
        with self.assertRaises(core.CryptBoxError):
            keyfile.load_key(self._path())

    def test_rejects_other_json(self):
        with open(self._path(), "w", encoding="utf-8") as fh:
            fh.write('{"hello": "world"}')
        with self.assertRaises(core.CryptBoxError):
            keyfile.load_key(self._path())


# --------------------------------------------------------------------------
# Files on disk
# --------------------------------------------------------------------------

class TestFiles(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.key = core.generate_key()
        self.source = os.path.join(self.directory, "data.bin")
        self.payload = os.urandom(core.CHUNK_SIZE + 2048)
        with open(self.source, "wb") as fh:
            fh.write(self.payload)

    def tearDown(self):
        shutil.rmtree(self.directory, ignore_errors=True)

    def test_file_round_trip(self):
        encrypted = self.source + core.ENCRYPTED_SUFFIX
        decrypted = os.path.join(self.directory, "out.bin")
        core.encrypt_file(self.source, encrypted, key=self.key)
        core.decrypt_file(encrypted, decrypted, key=self.key)
        with open(decrypted, "rb") as fh:
            self.assertEqual(fh.read(), self.payload)

    def test_verify_writes_nothing(self):
        encrypted = self.source + core.ENCRYPTED_SUFFIX
        core.encrypt_file(self.source, encrypted, key=self.key)
        before = set(os.listdir(self.directory))
        header = core.verify_file(encrypted, key=self.key)
        self.assertEqual(set(os.listdir(self.directory)), before)
        self.assertFalse(header.is_signed)

    def test_failed_decrypt_leaves_no_partial_file(self):
        encrypted = self.source + core.ENCRYPTED_SUFFIX
        target = os.path.join(self.directory, "out.bin")
        core.encrypt_file(self.source, encrypted, key=self.key)
        with self.assertRaises(core.CryptBoxError):
            core.decrypt_file(encrypted, target, key=core.generate_key())
        self.assertFalse(os.path.exists(target))
        self.assertFalse(os.path.exists(target + ".part"))

    def test_progress_reports_reach_the_end(self):
        seen = []
        core.encrypt_file(self.source, self.source + ".cbx", key=self.key,
                          progress=lambda done, total: seen.append((done, total)))
        self.assertTrue(seen)
        self.assertEqual(seen[-1][0], len(self.payload))

    def test_header_readable_without_secrets(self):
        encrypted = self.source + core.ENCRYPTED_SUFFIX
        core.encrypt_file(self.source, encrypted, passphrase="pw", profile=FAST,
                          suite="cascade")
        self.assertTrue(core.looks_like_container(encrypted))
        header = core.peek_header(encrypted)
        self.assertTrue(header.uses_passphrase)
        self.assertEqual(header.suite.name, "cascade")

    def test_hash_and_shred(self):
        digest = shred.sha256_file(self.source)
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, shred.hash_file(self.source, "sha256"))
        outcome = shred.secure_delete(self.source, passes=2)
        self.assertTrue(outcome.removed)
        self.assertFalse(os.path.exists(self.source))


# --------------------------------------------------------------------------
# Passwords
# --------------------------------------------------------------------------

class TestPasswords(unittest.TestCase):
    def test_common_passwords_score_near_zero(self):
        for weak in ("password", "123456", "qwerty", "P@ssw0rd", "letmein"):
            with self.subTest(password=weak):
                self.assertLess(passwords.estimate(weak).bits, 25)

    def test_long_passphrase_scores_well(self):
        strength = passwords.estimate("correct horse battery staple")
        self.assertGreater(strength.bits, 80)
        self.assertEqual(strength.score, 4)

    def test_repetition_is_penalised(self):
        self.assertLess(passwords.estimate("a" * 20).bits,
                        passwords.estimate(passwords.generate_password(20)).bits)

    def test_empty_password(self):
        self.assertEqual(passwords.estimate("").bits, 0.0)

    def test_generated_passwords_include_every_selected_class(self):
        for _ in range(200):
            value = passwords.generate_password(8)
            self.assertTrue(any(c.islower() for c in value))
            self.assertTrue(any(c.isupper() for c in value))
            self.assertTrue(any(c.isdigit() for c in value))

    def test_generator_rejects_impossible_requests(self):
        with self.assertRaises(ValueError):
            passwords.generate_password(2)
        with self.assertRaises(ValueError):
            passwords.generate_password(10, lower=False, upper=False,
                                        digits=False, symbols=False)

    def test_ambiguous_characters_can_be_excluded(self):
        value = passwords.generate_password(40, avoid_ambiguous=True)
        self.assertFalse(set(value) & set(passwords.AMBIGUOUS))

    def test_passphrase_entropy_matches_the_word_list(self):
        import math
        expected = 6 * math.log2(len(passwords.WORDS))
        self.assertAlmostEqual(passwords.passphrase_entropy(6), expected, places=6)

    def test_passphrases_differ(self):
        generated = {passwords.generate_passphrase(6) for _ in range(50)}
        self.assertGreater(len(generated), 45)


if __name__ == "__main__":
    unittest.main(verbosity=2)
