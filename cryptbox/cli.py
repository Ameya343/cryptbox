"""
Command-line interface, for scripting and for machines without a display.

    python -m cryptbox.cli encrypt secret.pdf --password
    python -m cryptbox.cli encrypt report.docx --recipient alice.cbxpub --sign me.cbxid
    python -m cryptbox.cli decrypt secret.pdf.cbx --identity me.cbxid
    python -m cryptbox.cli info secret.pdf.cbx

Passphrases are never taken from arguments.  Anything on a command line ends
up in shell history and in the process list, where other users on the machine
can read it, so this prompts instead.  ``--password-env VAR`` exists for
automation, which keeps the secret out of both.
"""

from __future__ import annotations

import argparse
import getpass
import os
import shutil
import sys
from typing import Optional

from . import (
    __version__, certs, core, hardware, integrity, keyfile, passwords, pqc,
    secretmem, shred, vault)
from .vault import AccountStore


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def _fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 1


def _progress(label: str):
    """A single-line progress indicator that keeps quiet when not a terminal."""
    if not sys.stderr.isatty():
        return None
    state = {"last": -1}

    def report(done: int, total: int) -> None:
        if total <= 0:
            return
        percent = int(100 * done / total)
        if percent != state["last"]:
            state["last"] = percent
            print(f"\r{label}: {percent}%", end="", file=sys.stderr, flush=True)
            if percent >= 100:
                print(file=sys.stderr)

    return report


def _read_passphrase(args, *, confirm: bool = False) -> str:
    if getattr(args, "password_env", None):
        value = os.environ.get(args.password_env)
        if value is None:
            raise core.CryptBoxError(
                f"Environment variable {args.password_env} is not set.")
        return value
    phrase = getpass.getpass("Passphrase: ")
    if not phrase:
        raise core.CryptBoxError("No passphrase entered.")
    if confirm and getpass.getpass("Confirm passphrase: ") != phrase:
        raise core.CryptBoxError("The two passphrases do not match.")
    return phrase


def _credentials(args, *, for_decrypt: bool) -> dict:
    """Work out how the container is keyed, from the flags given."""
    if getattr(args, "account", None):
        store = AccountStore()
        account = store.get(args.account)
        password = _read_passphrase(args)
        session = account.unlock(password)
        if account.backup_warning:
            print(f"warning: {account.backup_warning}", file=sys.stderr)
        if not getattr(args, "key_label", None):
            raise core.CryptBoxError(
                "--account also needs --key-label, naming a key in that vault.")
        return {"key": session.get_key(args.key_label).key}

    if getattr(args, "key_file", None):
        info = keyfile.inspect_key_file(args.key_file)
        passphrase = None
        if info["protected"]:
            print("That key file is passphrase-protected.", file=sys.stderr)
            passphrase = getpass.getpass("Key file passphrase: ")
        return {"key": keyfile.load_key(args.key_file, passphrase=passphrase)}

    if not for_decrypt and getattr(args, "recipient", None):
        with open(args.recipient, encoding="utf-8") as fh:
            return {"recipient": pqc.PublicIdentity.from_text(fh.read())}

    if for_decrypt and getattr(args, "identity", None):
        with open(args.identity, encoding="utf-8") as fh:
            import json
            return {"identity": pqc.Identity.from_dict(json.load(fh))}

    return {"passphrase": _read_passphrase(args, confirm=not for_decrypt)}


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_encrypt(args) -> int:
    target = args.output or (args.file + core.ENCRYPTED_SUFFIX)
    if os.path.exists(target) and not args.force:
        return _fail(f"{target} already exists. Pass --force to overwrite it.")

    arguments = _credentials(args, for_decrypt=False)
    arguments["suite"] = args.suite
    if "passphrase" in arguments:
        arguments["profile"] = args.profile
    if args.sign:
        import json
        with open(args.sign, encoding="utf-8") as fh:
            arguments["signer"] = pqc.Identity.from_dict(json.load(fh))

    core.encrypt_file(args.file, target, progress=_progress("encrypting"),
                      **arguments)
    size = os.path.getsize(target)
    print(f"{args.file} -> {target} ({shred.format_size(size)}, {args.suite})")

    if args.shred:
        outcome = shred.secure_delete(args.file)
        print(f"original {'shredded' if outcome.removed else 'NOT removed: ' + outcome.note}")
    return 0


def cmd_decrypt(args) -> int:
    name = os.path.basename(args.file)
    default = (name[:-len(core.ENCRYPTED_SUFFIX)]
               if name.endswith(core.ENCRYPTED_SUFFIX) else name + ".decrypted")
    target = args.output or os.path.join(os.path.dirname(args.file) or ".", default)
    if os.path.exists(target) and not args.force:
        return _fail(f"{target} already exists. Pass --force to overwrite it.")

    arguments = _credentials(args, for_decrypt=True)
    result = core.decrypt_file(args.file, target,
                               progress=_progress("decrypting"), **arguments)
    print(f"{args.file} -> {target}")
    if result.is_signed and result.signer is not None:
        print(f"signature valid: '{result.signer.name}' "
              f"({result.signer.algorithm}, key {result.signer.key_id})")
    else:
        print("not signed: the origin of this file is unverified")
    return 0


def cmd_verify(args) -> int:
    arguments = _credentials(args, for_decrypt=True)
    header = core.verify_file(args.file, progress=_progress("verifying"), **arguments)
    print(f"{args.file}: intact")
    print(f"  {header.describe()}")
    if header.is_signed and header.signer is not None:
        print(f"  signed by '{header.signer.name}' ({header.signer.key_id})")
    return 0


def cmd_info(args) -> int:
    """Read a container's header without needing any secret."""
    if not core.looks_like_container(args.file):
        return _fail(f"{args.file} is not a CryptBox container.")
    header = core.peek_header(args.file)
    print(f"{args.file}")
    print(f"  size        {shred.format_size(os.path.getsize(args.file))}")
    print(f"  cipher      {header.suite.name} ({' + '.join(header.suite.layers)})")
    if header.uses_passphrase:
        print(f"  key source  passphrase, {header.params.describe()}")
    elif header.uses_raw_key:
        print("  key source  shared key")
    else:
        print("  key source  hybrid X25519 + ML-KEM public key")
    print(f"  signed      {'yes' if header.is_signed else 'no'}")
    return 0


def cmd_keygen(args) -> int:
    key = core.generate_key()
    if args.output:
        passphrase = None
        if args.protect:
            passphrase = _read_passphrase(args, confirm=True)
        keyfile.save_key(args.output, key, passphrase=passphrase,
                         label=args.label or "")
        print(f"key written to {args.output}", flush=True)
    else:
        print(core.key_to_text(key), flush=True)
    print(f"fingerprint {core.key_fingerprint(key)}", file=sys.stderr)
    return 0


def cmd_identity_new(args) -> int:
    import json
    identity = pqc.generate_identity(args.name, kem=args.kem, sig=args.sig,
                                     valid_days=args.days)
    private_path = args.output or f"{args.name}{pqc.IDENTITY_SUFFIX}"
    public_path = args.public or f"{args.name}{pqc.PUBLIC_SUFFIX}"

    with open(private_path, "w", encoding="utf-8") as fh:
        json.dump(identity.to_dict(), fh, indent=2)
    with open(public_path, "w", encoding="utf-8") as fh:
        fh.write(identity.public().to_text())

    try:  # owner-only, where the platform honours it
        os.chmod(private_path, 0o600)
    except OSError:
        pass

    print(f"private identity -> {private_path}   KEEP THIS SECRET")
    print(f"public key       -> {public_path}   safe to share")
    print(f"fingerprint      {identity.fingerprint}")
    return 0


def cmd_certify(args) -> int:
    import json
    with open(args.issuer, encoding="utf-8") as fh:
        issuer = pqc.Identity.from_dict(json.load(fh))
    with open(args.subject, encoding="utf-8") as fh:
        subject = pqc.PublicIdentity.from_text(fh.read())
    certificate = certs.issue_certificate(issuer, subject, valid_days=args.days,
                                          note=args.note or "")
    target = args.output or f"{subject.name}{certs.CERT_SUFFIX}"
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(certificate.to_text())
    print(f"certificate -> {target}")
    print(f"'{issuer.name}' vouches for '{subject.name}' ({subject.fingerprint})")
    return 0


def cmd_check_cert(args) -> int:
    with open(args.file, encoding="utf-8") as fh:
        certificate = certs.Certificate.from_text(fh.read())
    print(certs.verify_certificate(certificate))
    return 0


def cmd_passwd(args) -> int:
    if args.chars:
        value = passwords.generate_password(args.chars, symbols=not args.no_symbols,
                                            avoid_ambiguous=args.readable)
    else:
        value = passwords.generate_passphrase(args.words, capitalise=args.capitalise)
    print(value, flush=True)   # flush, so the note below never races ahead of it
    strength = passwords.estimate(value)
    print(f"{strength.bits:.0f} bits — {strength.label.lower()}; offline guessing "
          f"{strength.crack_time()}", file=sys.stderr)
    return 0


def cmd_check(args) -> int:
    phrase = getpass.getpass("Password to check: ")
    strength = passwords.estimate(phrase)
    print(f"{strength.label}: {strength.bits:.0f} bits")
    print(f"offline guessing: {strength.crack_time()}")
    print(strength.advice)
    return 0


def cmd_memory(args) -> int:
    """Report what this machine can do to keep keys out of the rest of RAM."""
    report = secretmem.memory_protection_report()
    print("key material protection on this machine:")
    print(f"  pages locked against the pagefile : "
          f"{'yes' if report['page_locking'] else 'NO'}")
    print(f"  idle keys held as                 : {report['idle_protection']}")
    for note in report["notes"]:
        print(f"  ! {note}", file=sys.stderr)
    if report["idle_protection"] == "xor-pad":
        print("\n  The XOR fallback masks keys against a scan for known bytes,")
        print("  but anyone who dumps all of this process's memory gets both")
        print("  the mask and the pad. CryptProtectMemory, where available,")
        print("  keeps its key outside this address space instead.")
    if not report["page_locking"]:
        print("\n  Without page locking a key can be written to the pagefile,")
        print("  where it outlives the program. Nothing done in memory undoes that.")
    print("\n  None of this defends against a debugger, a kernel driver, or a")
    print("  scraper that reads memory while a key is in use. It shrinks the")
    print("  window; it does not close it.")
    return 0


def cmd_hardware(args) -> int:
    report = hardware.hardware_report()
    print("machine binding available here:")
    print(f"  TPM 2.0 (hardware) : {'yes' if report['tpm'] else 'no'}")
    print(f"  DPAPI (software)   : {'yes' if report['dpapi'] else 'no'}")
    print(f"  best               : {report['detail']}")

    store = AccountStore()
    if args.bind or args.unbind:
        username = args.bind or args.unbind
        account = store.get(username)
        password = _read_passphrase(args)
        session = account.unlock(password)
        try:
            if args.bind:
                provider = session.enable_hardware_binding(password)
                print(f"\n{username!r} is now bound to this machine ({provider}).")
                print("It can no longer be opened by password on any other "
                      "machine. Keep its recovery key safe: that is the only "
                      "way in if this machine's TPM is ever cleared.")
            else:
                session.disable_hardware_binding(password)
                print(f"\n{username!r} is no longer bound to this machine.")
        finally:
            session.lock()
        return 0

    print("\naccounts on this machine:")
    for name in store.list_accounts():
        try:
            bound = store.get(name).is_hardware_bound
        except core.CryptBoxError:
            bound = False
        print(f"  {name}  {'[bound to this machine]' if bound else '[portable]'}")
    print("\nbind with:   cryptbox hardware --bind <account>")
    return 0


def cmd_integrity(args) -> int:
    if args.bless:
        digest = integrity.write_reference()
        print(f"blessed this install; reference digest {digest[:16]}...")
        if hardware.local_sealing_available():
            integrity.pin_to_hardware(AccountStore().directory)
            print("and pinned it to this machine.")
        return 0

    reference = integrity.check_against_reference()
    print(f"code vs reference manifest : {reference['status']}")
    for path in reference["changed"]:
        print(f"  changed: {path}")
    for path in reference["added"]:
        print(f"  added:   {path}")
    for path in reference["removed"]:
        print(f"  missing: {path}")
    pinned = integrity.verify_against_hardware(AccountStore().directory)
    print(f"code vs hardware pin       : {pinned['status']}")
    if reference["status"] == "modified" or pinned["status"] == "modified":
        print("\nThe installed code does not match what was trusted. If you "
              "did not just update it, reinstall from a trusted source.",
              file=sys.stderr)
        return 1
    return 0


def cmd_hash(args) -> int:
    for path in args.files:
        print(f"{shred.hash_file(path, args.algorithm)}  {path}")
    return 0


def cmd_shred(args) -> int:
    for path in args.files:
        outcome = shred.secure_delete(path, passes=args.passes)
        print(f"{path}: {'deleted' if outcome.removed else outcome.note}")
    if sys.stderr.isatty():
        print("\nNote: overwriting reliably destroys data only on traditional hard "
              "disks. On SSDs and flash media, wear levelling keeps the original "
              "bytes beyond software's reach.", file=sys.stderr)
    return 0


def cmd_accounts(args) -> int:
    if getattr(args, "use_backup", None):
        args.username = args.use_backup
        return cmd_use_backup(args)
    store = AccountStore()
    names = store.list_accounts()
    if not names:
        print(f"no accounts in {store.directory}")
        return 0
    print(f"accounts in {store.directory}:")
    for name in names:
        try:
            account = store.get(name)
        except vault.BackupAvailable as exc:
            print(f"  {name}  [DAMAGED - backup available]")
            print(f"      {exc}", file=sys.stderr)
            print(f"      run: cryptbox accounts --use-backup {name}",
                  file=sys.stderr)
            continue
        except core.CryptBoxError as exc:
            print(f"  {name}  [UNREADABLE]")
            print(f"      {exc}", file=sys.stderr)
            continue
        recovery = "recovery key set" if account.has_recovery_key else "NO recovery key"
        flag = "  [LOADED FROM BACKUP]" if account.loaded_from_backup else ""
        print(f"  {name}  (created {account.created[:10]}, {recovery}){flag}")

    for filename, reason in store.damaged_accounts():
        print(f"  ! {filename}: {reason}", file=sys.stderr)
    return 0


def cmd_use_backup(args) -> int:
    """
    Deliberately roll an account back to its backup copy.

    Separate from an automatic fallback on purpose: this undoes everything
    done since the backup was taken, including a password change, so it asks
    first and names what it is about to lose.
    """
    store = AccountStore()
    path = os.path.join(store.directory, args.username + ".account")
    if not os.path.exists(path + ".bak"):
        print(f"no backup copy for {args.username!r}", file=sys.stderr)
        return 1

    print(f"The backup for {args.username!r} will replace the live account file.")
    print("Anything changed since the backup was written is undone, including")
    print("a password change: an old password may start working again.")
    if input("Type the account name to confirm: ").strip() != args.username:
        print("cancelled")
        return 1

    account = store.get(args.username, allow_backup=True)
    shutil.copy2(path + ".bak", path)
    print(f"restored {args.username!r} from its backup "
          f"(state as of {account.updated or 'an earlier time'})")
    return 0


# --------------------------------------------------------------------------
# Argument parsing
# --------------------------------------------------------------------------

def _add_credential_flags(parser: argparse.ArgumentParser, *, decrypt: bool) -> None:
    group = parser.add_argument_group("how the data is keyed")
    group.add_argument("--password", action="store_true",
                       help="prompt for a passphrase (the default)")
    group.add_argument("--password-env", metavar="VAR",
                       help="read the passphrase from an environment variable")
    group.add_argument("--key-file", metavar="FILE", help="use a saved key file")
    group.add_argument("--account", metavar="NAME",
                       help="use a key from a vault account")
    group.add_argument("--key-label", metavar="LABEL",
                       help="which key inside that account's vault")
    if decrypt:
        group.add_argument("--identity", metavar="FILE",
                           help="private identity for public-key containers")
    else:
        group.add_argument("--recipient", metavar="FILE",
                           help="encrypt to someone's public key file")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptbox",
        description="Encrypt and decrypt files and messages.",
        epilog="Passphrases are prompted for, never read from arguments.",
    )
    parser.add_argument("--version", action="version",
                        version=f"CryptBox {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # encrypt
    encrypt = sub.add_parser("encrypt", help="encrypt a file")
    encrypt.add_argument("file")
    encrypt.add_argument("-o", "--output")
    encrypt.add_argument("--suite", choices=list(core.SUITES),
                         default=core.DEFAULT_SUITE,
                         help="cipher suite (default: %(default)s)")
    encrypt.add_argument("--profile", choices=list(core.PROFILES),
                         default=core.DEFAULT_PROFILE,
                         help="passphrase stretching cost (default: %(default)s)")
    encrypt.add_argument("--sign", metavar="FILE",
                         help="sign with this private identity")
    encrypt.add_argument("--shred", action="store_true",
                         help="securely delete the original afterwards")
    encrypt.add_argument("--force", action="store_true",
                         help="overwrite the output if it exists")
    _add_credential_flags(encrypt, decrypt=False)
    encrypt.set_defaults(func=cmd_encrypt)

    # decrypt
    decrypt = sub.add_parser("decrypt", help="decrypt a file")
    decrypt.add_argument("file")
    decrypt.add_argument("-o", "--output")
    decrypt.add_argument("--force", action="store_true")
    _add_credential_flags(decrypt, decrypt=True)
    decrypt.set_defaults(func=cmd_decrypt)

    # verify
    verify = sub.add_parser("verify",
                            help="check a container decrypts, writing nothing")
    verify.add_argument("file")
    _add_credential_flags(verify, decrypt=True)
    verify.set_defaults(func=cmd_verify)

    # info
    info = sub.add_parser("info", help="describe a container (no secret needed)")
    info.add_argument("file")
    info.set_defaults(func=cmd_info)

    # keygen
    keygen = sub.add_parser("keygen", help="generate a symmetric key")
    keygen.add_argument("-o", "--output", help="write a key file instead of stdout")
    keygen.add_argument("--protect", action="store_true",
                        help="encrypt the key file with a passphrase")
    keygen.add_argument("--label", help="label recorded in the key file")
    keygen.add_argument("--password-env", metavar="VAR")
    keygen.set_defaults(func=cmd_keygen)

    # identity
    identity = sub.add_parser("identity", help="post-quantum keypairs")
    identity_sub = identity.add_subparsers(dest="identity_command", required=True)

    new = identity_sub.add_parser("new", help="generate an identity")
    new.add_argument("name")
    new.add_argument("-o", "--output", help="private identity path")
    new.add_argument("--public", help="public key path")
    new.add_argument("--kem", choices=list(pqc.KEM_ALGORITHMS),
                     default=pqc.DEFAULT_KEM)
    new.add_argument("--sig", choices=list(pqc.SIG_ALGORITHMS),
                     default=pqc.DEFAULT_SIG)
    new.add_argument("--days", type=int, default=365,
                     help="validity in days (default: %(default)s)")
    new.set_defaults(func=cmd_identity_new)

    certify = identity_sub.add_parser("certify", help="vouch for someone's key")
    certify.add_argument("--issuer", required=True, help="your private identity")
    certify.add_argument("--subject", required=True, help="their public key")
    certify.add_argument("-o", "--output")
    certify.add_argument("--days", type=int, default=365)
    certify.add_argument("--note")
    certify.set_defaults(func=cmd_certify)

    check_cert = identity_sub.add_parser("check", help="verify a certificate")
    check_cert.add_argument("file")
    check_cert.set_defaults(func=cmd_check_cert)

    # passwords
    passwd = sub.add_parser("passwd", help="generate a password or passphrase")
    passwd.add_argument("--words", type=int, default=6,
                        help="words in a passphrase (default: %(default)s)")
    passwd.add_argument("--chars", type=int,
                        help="generate this many random characters instead")
    passwd.add_argument("--no-symbols", action="store_true")
    passwd.add_argument("--readable", action="store_true",
                        help="avoid lookalike characters such as l, 1, O and 0")
    passwd.add_argument("--capitalise", action="store_true")
    passwd.set_defaults(func=cmd_passwd)

    check = sub.add_parser("check", help="rate a password's strength")
    check.set_defaults(func=cmd_check)

    # utilities
    hash_cmd = sub.add_parser("hash", help="checksum files")
    hash_cmd.add_argument("files", nargs="+")
    hash_cmd.add_argument("-a", "--algorithm", choices=list(shred.ALGORITHMS),
                          default="sha256")
    hash_cmd.set_defaults(func=cmd_hash)

    shred_cmd = sub.add_parser("shred", help="overwrite and delete files")
    shred_cmd.add_argument("files", nargs="+")
    shred_cmd.add_argument("-p", "--passes", type=int, default=3)
    shred_cmd.set_defaults(func=cmd_shred)

    memory = sub.add_parser(
        "memory", help="report how well keys can be protected in RAM here")
    memory.set_defaults(func=cmd_memory)

    hw = sub.add_parser(
        "hardware", help="bind an account to this machine's TPM, or report status")
    hw.add_argument("--bind", metavar="USERNAME",
                    help="bind this account to this machine (asks for password)")
    hw.add_argument("--unbind", metavar="USERNAME",
                    help="remove this account's machine binding")
    hw.set_defaults(func=cmd_hardware)

    integ = sub.add_parser(
        "integrity", help="check the installed code has not been modified")
    integ.add_argument("--bless", action="store_true",
                       help="record the current files as trusted (after an "
                            "intended install or update)")
    integ.set_defaults(func=cmd_integrity)

    accounts = sub.add_parser("accounts", help="list vault accounts on this machine")
    accounts.add_argument(
        "--use-backup", metavar="USERNAME", dest="use_backup",
        help="roll an account back to its backup copy after the live file was "
             "damaged; undoes everything since, a password change included")
    accounts.set_defaults(func=cmd_accounts)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # A quiet heads-up on every run if the code looks modified. Cheap (a few
    # small SHA-256s) and the one place a tampered install would be noticed.
    try:
        for warning in integrity.startup_warnings():
            print(f"integrity warning: {warning}", file=sys.stderr)
    except Exception:
        pass
    try:
        return args.func(args)
    except core.CryptBoxError as exc:
        return _fail(str(exc))
    except FileNotFoundError as exc:
        return _fail(f"file not found: {exc.filename}")
    except PermissionError as exc:
        return _fail(f"permission denied: {exc.filename}")
    except KeyboardInterrupt:
        print("\ncancelled", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
