<p align="center">
  <img src="assets/logo-banner.png" alt="CryptBox" width="760">
</p>

A practical encryption tool with a desktop interface, multi-account encrypted
vaults, and post-quantum public-key support.

Built around three independent, separately chosen layers — key establishment,
bulk cipher, and signatures — so any one of them can be swapped by changing a
byte in the container header rather than rewriting the application.

```
pip install -r requirements.txt
python run_cryptbox.py
```

**New here?** The **[Getting Started guide](GETTING_STARTED.md)** walks through
downloading, installing and using CryptBox with screenshots.

![A tour of CryptBox](docs/images/demo.gif)

*Real captures of the app running on Windows 11 — [see all screens and a
step-by-step walkthrough](GETTING_STARTED.md).*

<p align="center">
  <img src="docs/images/01-signup.png" alt="Create an account" width="300">
  <img src="docs/images/07-account.png" alt="Account and hardware binding" width="470">
</p>

---

## Contents

- [What it does](#what-it-does)
- [Quick start](#quick-start)
- [How the cryptography works](#how-the-cryptography-works)
- [A correction worth reading](#a-correction-worth-reading-post-quantum--replacing-aes)
- [Accounts and vaults](#accounts-and-vaults)
- [Keys in memory](#keys-in-memory)
- [Hardware binding (TPM)](#hardware-binding-tpm)
- [Is it hard to reverse engineer?](#is-it-hard-to-reverse-engineer)
- [Container format](#container-format)
- [Command line](#command-line)
- [Performance](#performance)
- [Concurrency and fault tolerance](#concurrency-and-fault-tolerance)
- [Can the login be bypassed?](#can-the-login-be-bypassed)
- [What this does not protect against](#what-this-does-not-protect-against)
- [Testing](#testing)
- [Project layout](#project-layout)
- [Lawful use](#lawful-use)

---

## What it does

**Encryption**
- Text messages, armoured into a block that survives email and chat
- Files of any size, streamed in 1 MiB chunks — a 50 GB file never loads into RAM
- Batch encryption of whole folders, with per-file progress and results
- Three bulk cipher choices, including a genuine two-cipher cascade

**Keys and identities**
- Named symmetric keys stored in your encrypted vault, with expiry dates
- Key rotation that keeps the old key, so existing data stays readable
- Post-quantum identities (X25519 + ML-KEM + ML-DSA) for public-key workflows
- Contacts, and certificates for vouching that a key belongs to who it claims

**Accounts**
- Multiple accounts on one machine, cryptographically isolated from each other
- Sign-up, sign-in, password change, recovery keys, auto-lock on idle
- No admin account, no master key, no backdoor — by design
- Optional TPM 2.0 binding, so a stolen account file is inert on any other machine
- Keys held encrypted in RAM while idle, pinned off the pagefile
- Tamper-evidence: the program checks its own code has not been modified

**Tools**
- Password and passphrase generators (CSPRNG-backed, 1,623-word list)
- Strength meter reporting entropy in bits with an estimated cracking time
- File checksums: SHA-256, SHA-512, SHA3-256, BLAKE2b
- Secure deletion, with honest warnings about when it actually works

---

## Quick start

**Requirements:** Python 3.9+, and `cryptography` 46+ built against OpenSSL
3.5+ (the PyPI wheels qualify). tkinter ships with Python on Windows and macOS;
on Linux install `python3-tk`.

```bash
pip install -r requirements.txt

python run_cryptbox.py              # desktop app
python -m cryptbox                  # same thing
python -m cryptbox.cli --help       # command line
python -m unittest discover -s tests -v
```

On first launch you create an account. Its password derives the key that
encrypts your vault, so **signing in is the act of decrypting it** — not a
check the interface performs and could be made to skip.

---

## How the cryptography works

Three layers, chosen independently.

### 1. Key establishment — where the master secret comes from

| Mode | Construction | Use it when |
|---|---|---|
| **Passphrase** | scrypt (memory-hard) | Sharing a secret you can say out loud |
| **Shared key** | A 256-bit key from your vault | Repeated use, scripts, backups |
| **Public key** | **X25519 + ML-KEM-768/1024**, combined through HKDF | Sending to someone without a shared secret |

Public-key mode is **hybrid on purpose**. Both shared secrets — classical and
post-quantum — are fed into a single HKDF along with the full transcript, so
the result is secure if *either* scheme holds. That hedges in both directions:
X25519 covers a flaw being found in the much younger ML-KEM, and ML-KEM covers
a future quantum computer breaking X25519. This is the same construction TLS
1.3 deploys as `X25519MLKEM768`.

scrypt cost profiles, measured on a 12-core desktop:

| Profile | Parameters | Memory | Time |
|---|---|---|---|
| `fast` | N=2¹⁴, r=8, p=1 | 16 MiB | 0.12 s |
| `balanced` *(default)* | N=2¹⁶, r=8, p=1 | 64 MiB | 0.43 s |
| `paranoid` | N=2¹⁸, r=8, p=1 | 256 MiB | 1.8 s |

### 2. Bulk cipher — what encrypts the bytes

| Suite | Layers | Notes |
|---|---|---|
| `aes256gcm` *(default)* | AES-256-GCM | Hardware accelerated, ~1.1 GB/s raw |
| `chacha20poly1305` | ChaCha20-Poly1305 | Fast without AES-NI, different maths |
| `cascade` | AES-256-GCM **then** ChaCha20-Poly1305 | Independent keys per layer |

On cascading, stated plainly: layering is **as strong as the strongest layer**,
not the sum of both. It is insurance against one cipher suffering a
catastrophic break, at roughly double the CPU cost. Each layer's key and nonce
prefix come from separate HKDF derivations with distinct `info` labels, so
recovering one layer's key reveals nothing about the other's. Stacking AES on
AES is not offered, because a second layer of the same cipher adds nothing.

### 3. Signatures — optional, ML-DSA

ML-DSA-44, ML-DSA-65 (default) or ML-DSA-87 signs the container's running
SHA-256 digest. Encrypt-then-sign, so a signature is checkable before anything
is decrypted. The trade-off is deliberate and worth knowing: **a signed
container reveals the signer's public key to anyone holding the file.**
Authenticity becomes public while the contents stay private.

**SLH-DSA and FN-DSA are deliberately absent.** OpenSSL 4.0.3 exposes no
SLH-DSA through these bindings, and FN-DSA is not standardised yet (expected
~2027). Shipping an unvetted pure-Python implementation of either would be
worse than not offering them.

### Identities are self-signed

A fingerprint covers only the keys. Without more, an attacker could relabel
someone's exported public key and the fingerprint would still check out. So
every identity signs its own name, dates and algorithms with its ML-DSA key,
and that signature is verified on import. Renaming a key file, or extending its
expiry, is rejected.

---

## A correction worth reading: post-quantum ≠ replacing AES

ML-KEM, ML-DSA, SLH-DSA and FN-DSA are frequently described as "quantum-safe
encryption algorithms". They are not bulk encryption algorithms at all:

- **ML-KEM** is a *key encapsulation mechanism*. It replaces RSA/ECDH key
  exchange. It does not encrypt your file.
- **ML-DSA / SLH-DSA / FN-DSA** are *signature* schemes. They prove
  authenticity; they encrypt nothing.

The data itself is still encrypted with AES-256 — and that is correct, not a
compromise. Quantum computers break RSA and elliptic curves via Shor's
algorithm, which is a genuine structural break. Symmetric ciphers only face
Grover's algorithm, which gives a square-root speedup, leaving AES-256 with
roughly a 128-bit security margin. **AES-256 is already quantum-resistant.**

The quantum-vulnerable part of any system is the key exchange, which is exactly
where CryptBox uses ML-KEM. Anything advertising a "post-quantum cipher" to
replace AES is solving a problem that does not exist.

---

## Accounts and vaults

Each account holds a random 256-bit **vault key**, stored only in wrapped form:
encrypted under a key that scrypt derives from the account password.

```
password ──scrypt──> wrapping key ──decrypts──> vault key ──decrypts──> vault
```

The password is never compared against anything. A wrong password does not fail
a comparison — it fails authenticated decryption, and the vault stays
unreadable bytes on disk.

What follows from that:

- **Accounts are isolated cryptographically**, not by a UI check. One user's
  password reveals nothing about another's vault, even with full disk access.
- **There is no admin account and no master key.** Nothing in this program can
  open a vault without its password or recovery key.
- **A lost password plus a lost recovery key means the vault is gone.** That is
  the property that makes it worth using, and it cuts both ways.

A **recovery key** is a second wrapping of the same vault key under a random
160-bit secret, shown once at creation. Generating a new one invalidates the
old.

The failed-attempt counter throttles the interface with exponential backoff and
nothing more — anyone with read access to the file can ignore it. The real
defence against guessing is scrypt's cost, which is why the login profile is
deliberately slow.

Accounts live in `%APPDATA%\CryptBox` (Windows), `~/Library/Application
Support/CryptBox` (macOS) or `~/.config/cryptbox` (Linux).

---

## Container format

Version 2. Every chunk is sealed against the header, its own counter, and a
final-chunk flag — so reordering, duplicating, dropping and truncating chunks
are all detected.

```
offset  size  field
0       6     magic              "CRYPTB"
6       1     format version     0x02
7       1     suite id           1=AES-GCM  2=ChaCha20  3=cascade
8       1     key source         1=passphrase  2=raw key  3=hybrid KEM
9       1     flags              bit0 = signed trailer present
10      2     key-block length   big-endian uint16
12      N     key block          scrypt params + salt, or KEM encapsulation
12+N    8     nonce seed         fresh random; salts the per-layer HKDF
------------- everything above is the AAD prefix -------------
repeated:
        4     ciphertext length  big-endian uint32
        L     ciphertext || tag(s)
        4     0x00000000         end-of-chunks terminator
[optional ML-DSA signature trailer]
```

Per chunk, per layer:

```
key_i, nonce_prefix_i = HKDF-SHA256(master, salt=nonce_seed,
                                    info="cryptbox/v2/layer{i}/{cipher}")
nonce = nonce_prefix_i || counter
AAD   = header || counter || is_final || layer_index
```

Deriving a fresh nonce prefix per container from a random seed means no two
containers ever share a subkey, even under the same master key.

File extensions: `.cbx` encrypted · `.cbxkey` key file · `.cbxid` private
identity · `.cbxpub` public key · `.cbxcert` certificate.

---

## Command line

Passphrases are **never** read from arguments — command lines land in shell
history and the process list, where other users can read them. Use the prompt,
or `--password-env VAR` for automation.

```bash
# files
python -m cryptbox.cli encrypt report.pdf --password
python -m cryptbox.cli encrypt report.pdf --suite cascade --profile paranoid
python -m cryptbox.cli decrypt report.pdf.cbx --password
python -m cryptbox.cli info report.pdf.cbx        # header only, no secret needed
python -m cryptbox.cli verify report.pdf.cbx --key-file my.cbxkey

# post-quantum public key
python -m cryptbox.cli identity new Alice --kem ml-kem-1024 --days 400
python -m cryptbox.cli encrypt notes.txt --recipient Alice.cbxpub --sign Bob.cbxid
python -m cryptbox.cli decrypt notes.txt.cbx --identity Alice.cbxid

# certificates
python -m cryptbox.cli identity certify --issuer Bob.cbxid --subject Alice.cbxpub
python -m cryptbox.cli identity check Alice.cbxcert

# vault keys
python -m cryptbox.cli accounts
python -m cryptbox.cli accounts --use-backup ameya   # only after a damaged file
python -m cryptbox.cli memory                        # key-in-RAM protection here
python -m cryptbox.cli hardware                      # machine binding status
python -m cryptbox.cli hardware --bind ameya         # tie account to this TPM
python -m cryptbox.cli integrity                     # has the code been modified?
python -m cryptbox.cli encrypt data.db --account ameya --key-label "backups"

# utilities
python -m cryptbox.cli passwd --words 6 --capitalise
python -m cryptbox.cli hash *.iso -a sha256
python -m cryptbox.cli shred old-secrets.txt
```

---

## Performance

Measured on a 12-core Windows desktop, 64 MB payloads, `cryptography` 50.0.2 on
OpenSSL 4.0.3.

| Operation | Throughput |
|---|---|
| AES-256-GCM, raw primitive | 1120 MB/s |
| ChaCha20-Poly1305, raw primitive | 233 MB/s |
| CryptBox `aes256gcm`, in memory | 201 MB/s |
| CryptBox `cascade`, in memory | 114 MB/s |
| CryptBox `aes256gcm`, to disk | 101 MB/s |

**On rewriting the hot path in another language:** it was measured, and it is
not where the time goes. The cipher is already compiled — `cryptography` is
Rust over OpenSSL, using AES-NI. The original 64 KiB-chunk loop ran at 58 MB/s
against a 1120 MB/s primitive, and profiling put the gap in Python's buffer and
I/O handling, not the crypto. Moving to 1 MiB chunks and `readinto()` with
reused buffers took it to **201 MB/s — a 3.5x gain with no new dependency.**

A native extension would add a compiler toolchain requirement, break
`pip install` as the only setup step, and contribute a hand-written crypto
binding — in exchange for optimising a part that is already compiled. Threading
was measured too: AES-GCM does release the GIL, but the win peaked at **1.50x
on 4 threads** and went *negative* at 8+ (0.81x), being memory-bandwidth bound.
Batch file work is where parallelism would actually pay, since each file is
independent.

---

## Concurrency and fault tolerance

CryptBox can be open more than once — two windows, a window and the CLI — and
every account file is a read-modify-write. Stress testing found three real
bugs; fixing them introduced a fourth. All four are fixed.

**Lost updates.** Two sessions each wrote back the snapshot they held when
they opened, so the second silently discarded the first one's changes. Every
mutation now runs through `Session._mutate()`, which takes an exclusive lock
and **re-reads the vault from disk** before applying the change. There is
deliberately no public `save()`: writing a whole in-memory snapshot back is
the bug itself.

**Shared temporary filenames.** Writes went to `<target>.part`, so two writers
interleaved into one scratch file and published whichever finished last.
Temp names now carry the process id and random bytes.

**A Windows rename race.** `os.replace` fails outright if *any* process holds
the destination open, so an unlocked reader made a concurrent writer crash
with `PermissionError`. Reads take the lock too, and `replace_atomic()` retries
briefly — which also absorbs antivirus scanners and backup agents touching the
file.

**Sign-ins queueing behind each other.** Taking the lock for the whole of
`unlock()` was the simple fix for the lost updates, and it put scrypt — slow
on purpose, ~0.4 s — inside the critical section, so every sign-in to one
account waited for every other. Sign-in now runs in three phases: read the
wrapping under the lock, derive **unlocked**, then re-read under the lock and
open the session. Nothing in the derivation touches shared state, so it never
belonged there. Measured: four parallel sign-ins went from 0.79 s to 0.24 s,
and eight from a serial 1.68 s to 0.33 s. A password change landing in the
unlocked window is safe, because rewrapping produces the same vault key.

Locking is two-layered: a process-wide re-entrant lock keyed by *path* (two
`Account` objects can point at one file, and the same thread must not deadlock
against itself), plus an OS file lock via `msvcrt` or `fcntl` for other
processes. It is advisory — it coordinates cooperating instances and is not a
security boundary. Encryption is.

Measured under load (`python tests/stress_concurrency.py`):

| Scenario | Result |
|---|---|
| 5 processes × 8 writes to one account | 40/40 writes present, 0 lost |
| Process killed abruptly mid-write, ×6 | Account loads every time |
| 3 readers while 3 writers hammer the file | 0 failed reads, 0 lost writes |
| 4 and 8 simultaneous sign-ins to one account | 3.5x and 5.1x faster than serial |

Other fault-tolerance behaviour:

- Writes are atomic (`os.replace`) with the previous copy kept as `.bak`, so a
  crash leaves either the old file or the new one, never a half-written one.
- A damaged account file **does not** fall back to its backup on its own.
  Loading a backup is a rollback: a password you changed comes back, a key you
  revoked returns. That first shipped as an automatic fallback with a warning
  afterwards, which was the wrong way round — so it is now opt-in. The live
  file being unreadable raises `BackupAvailable`, which names what the backup
  would cost; the GUI turns that into a yes/no dialog defaulting to **no**, and
  the CLI into `cryptbox accounts --use-backup <name>`, which asks for the
  account name to confirm. Only an explicit yes loads it, and
  `Account.loaded_from_backup` still flags the session afterwards.
- Corrupt JSON, binary garbage and missing fields raise `AccountCorrupt` with
  a readable message, never a raw `KeyError` or `UnicodeDecodeError`.
- One unreadable account does not hide the others from `list_accounts()`;
  `damaged_accounts()` reports them.
- Scratch files orphaned by a killed process are swept at startup, but only
  once older than an hour, so a write in flight elsewhere is never disturbed.
- Key material is kept out of memory while idle; see
  [Keys in memory](#keys-in-memory).

---

## Keys in memory

An earlier version of this file said the vault key's residue in memory came
from "the `bytes` handed to OpenSSL" and could not be helped in Python. Both
halves of that were wrong, and measuring it is what showed so.

`tests/test_memory.py` scans this process's own committed pages for a known
32-byte key. What it found:

- **`cryptography` is not the problem.** Constructing an `AESGCM` briefly
  multiplies the key across several buffers, but once the object is dropped
  every one of them is gone — the Rust layer zeroizes on drop. The same holds
  for HKDF, scrypt, HMAC and the hashes.
- **The leak was this project's own.** Every `bytes(some_key_buffer)` on the
  way into a cipher left a copy that survived being freed: CPython returns the
  block to its allocator without overwriting it, so the key sat in the heap
  until something happened to reuse the address. `del` and `gc.collect()` make
  no difference.

So it was fixable. `cryptbox/secretmem.py` does three things, in descending
order of how much each actually buys:

**Don't make the copy.** Every primitive used here accepts a buffer, so the
`bytes(key)` conversions were unnecessary. Keys now travel as `memoryview`
from end to end. A copy that is never made cannot leak, and this is most of
the fix.

**Zero what cannot be avoided.** `Scrypt.derive()` and `HKDF.derive()` return
`bytes` and offer no alternative. `zero_bytes()` overwrites such an object in
place through ctypes, refusing when the value is shared or short enough to be
interned.

**Keep the idle key unreadable, and off the disk.** Between uses the key is
encrypted with `CryptProtectMemory`, whose key Windows holds outside this
address space; where that is unavailable the fallback is an XOR mask with a
random pad, which is weaker but still defeats a scan for known bytes. The
pages are pinned with `VirtualLock` (`mlock` on POSIX) so the key cannot reach
the pagefile, where it would outlive the process. `cryptbox memory` reports
what the machine supports.

Measured, on the real login path:

| State | Copies of the vault key in memory |
|---|---|
| Session open but idle | **0** |
| After `add_key`, `add_identity`, `reload` | **0** |
| Immediately after signing in | **0** |
| After `lock()` | **0** |
| Inside a `with secret.exposed()` block | 1 — as it must be |

### What this does not achieve

A key has to become plaintext to be used, so anything that can read this
process's memory at a moment of its choosing — a debugger, a kernel driver,
malware already running as you — will get it. The claim is narrower: for the
hours CryptBox sits open doing nothing, there is no key in memory to find, and
nothing reaches the pagefile for later recovery. That is a real improvement
over leaving 32 known bytes in the heap indefinitely, and it is the whole of
the claim.

Two further limits worth stating. The password arrives as a Python `str`,
which is immutable and, for an ASCII password, holds those very bytes; nothing
can scrub it, and the GUI's entry widgets give no way to avoid a `str` in the
first place. And a key returned to a caller — `get_key()` hands one over
because the caller needs it — is the caller's to look after.

---

## Hardware binding (TPM)

By default an account file is portable: copy it to another computer and,
given the password, it opens there. That is convenient and it is also the
whole attack — a stolen file can be ground against offline, on the thief's own
hardware, for as long as they like.

Binding an account to this machine's **TPM 2.0** removes that. It is opt-in,
per account:

```bash
cryptbox hardware --bind <account>     # or the Account tab in the GUI
```

**How it works.** A 2048-bit RSA key is created *inside* the TPM; its private
half is non-exportable and never enters this program's memory. A fresh 256-bit
secret is sealed under that key and stored in the account file. The password
wrapping is then re-derived as `HKDF(scrypt(password) ‖ TPM-secret)`, so
opening the vault needs both the password *and* the chip that can unseal the
secret.

| Situation | Result |
|---|---|
| Correct password, on this machine | Opens |
| Correct password, file copied to another machine | **Refused** — the TPM secret cannot be recovered there |
| Wrong password, on this machine | Refused (and this *does* count toward lockout) |
| Right password, wrong machine | Refused, but **not** counted as a failed attempt |
| Recovery key, anywhere | Opens — the portable escape hatch, by design |

The honest boundaries:

- It protects the **password path only**. The recovery key stays portable so
  that a dead or reset TPM does not mean lost data — which is also why
  enabling binding requires a recovery key first. An offline attacker therefore
  still faces the recovery wrapping, but that is a 160-bit random secret, not a
  password, so grinding it is infeasible regardless.
- It kills the **offline** attack on a stolen file. It does nothing for a
  machine compromised *while you are signed in* — the TPM hands the secret to
  this process, and malware in this process can take it then. This is not an
  endpoint-security product.
- Where there is no TPM, a software fallback (Windows DPAPI) gives machine +
  user binding but not hardware isolation, and is reported as exactly that.
  `cryptbox hardware` shows what the machine offers.

Verified against the real TPM in `tests/test_hardware.py`, including the
stolen-file case: the test destroys the TPM key — which is precisely what
another computer sees — and confirms the correct password no longer opens the
vault while the recovery key still does.

---

## Is it hard to reverse engineer?

Short answer: the code is not obfuscated, on purpose, and that is the right
call for a tool like this.

The security of CryptBox does not rest on anyone failing to understand it. It
rests on scrypt, AES-256, ML-KEM, your password and the TPM — all public,
standard, and unchanged by an attacker reading the source. This is
[Kerckhoffs's principle](https://en.wikipedia.org/wiki/Kerckhoffs%27s_principle):
a cryptosystem should be secure even when everything about it except the key
is known. A crypto tool that leans on *secret code* is a warning sign, not a
feature — it is the "trust us, it's proprietary" pattern that good practice
tells you to avoid. Python obfuscation would also buy nothing real: it delays
a casual reader by minutes and a serious analyst not at all, while making the
tool harder for *you* to audit.

What genuinely raises the bar against "cracking" is elsewhere and is real:

- **Hardware binding** (above) takes the offline attack off the table.
- **scrypt** makes each password guess memory-hard and slow.
- **AEAD everywhere** means a tampered file or key is rejected, not silently
  mis-decrypted.
- **Tamper-evidence** detects a modified *copy* of the program.

### Tamper-evidence

A modified build — one patched to log your password or weaken a key — would
produce no visibly wrong output. So the installed files are hashed and checked
against a reference recorded when the install was blessed:

```bash
cryptbox integrity            # report: ok / modified
cryptbox integrity --bless    # trust the current files (after an update)
```

The GUI runs this at launch and warns if the code no longer matches. It is
honestly **tamper-evident, not tamper-proof**:

- The plain check catches accidental corruption and any change that edited the
  code but not the manifest. It does not stop an attacker who rewrites the
  manifest too.
- A **hardware pin** (`DPAPI`-sealed digest, stored with your accounts) closes
  most of that gap: a modified install cannot present a matching pin unless the
  attacker can also run as you on this machine and re-pin.
- Genuine tamper-*resistance* — refusing to run modified code at all — needs
  OS code signing (Authenticode) of a packaged executable. That is a
  distribution step, not something source can do to itself, and it is the
  honest recommendation for a hostile environment.

---

## Can the login be bypassed?

Tested directly, by an attacker who can freely rewrite the account file. Every
attack below is in the suite as an executable test.

| Attack | Result |
|---|---|
| Replace the wrapped vault key with one the attacker wrapped themselves | **Rejected.** They "log in" with a vault key of their own choosing, which does not decrypt the vault. |
| Delete the password wrapping entirely | Rejected |
| Downgrade the stored scrypt cost to make guessing cheap | Rejected — the parameters are bound to the wrapping, so changing them just stops it decrypting |
| Graft another account's vault onto this one | Rejected |
| Empty, whitespace or null password | Rejected |
| Clear the `vault` field | Rejected |
| Rename the account inside the file | Rejected |
| Forge the recovery-key wrapping | Rejected — destructive, but yields nothing |
| Damage the live file to force a rollback to a backup with a revoked password | Rejected — the rollback needs an explicit yes |
| Reset the failed-attempt counter in the file | Partly blocked — the in-memory counter survives it. See below. |

The reason this holds is structural: the password is never compared against
anything. It is stretched with scrypt and used to *decrypt* the wrapped vault
key, so there is no check to skip, no flag to flip and no comparison to defeat.
An attacker who rewrites the file can destroy the account — which anyone with
write access could do with `del` — but cannot read it.

### The failed-attempt counters

There are two, because they fail in opposite directions. The counter in the
account file survives a restart but not an attacker who edits that file. The
in-memory one is the reverse: rewriting the file does not reach it, but it
dies with the process. Zeroing `failed_attempts` on disk therefore no longer
clears an active lockout, which is a test in the suite.

A cap on *simultaneous* attempts was written too, and then removed. The
argument for it was that a counter checked and then released lets twenty
guesses run at once before any of them scores. True — but it stops nobody. An
attacker holding the account file guesses offline with their own code and
never calls this; an attacker running code in this process can call
`derive_key_from_secret` directly and skip it as well. The only party the cap
reliably stopped was a user signing in from two windows at once. A defence
that catches no attacker and does catch the user is worse than none.

So: neither counter is a security boundary, and they are not claimed as one.
scrypt's cost is the real defence against guessing — it is the only part an
attacker cannot opt out of — which is why the login profile is deliberately
slow.

---

## What this does not protect against

Being clear about the boundaries is part of the tool working.

| Threat | Reality |
|---|---|
| **Malware on this machine** | A keylogger or memory scraper defeats all of this. Encryption protects data at rest and in transit, not a compromised endpoint. |
| **A weak passphrase** | scrypt makes guessing expensive, not impossible. The meter's estimate is a floor, not a ceiling. |
| **Being handed the wrong public key** | A fingerprint proves two people hold the same key, never *whose* key it is. Confirm fingerprints over a channel the attacker does not control. |
| **Metadata** | File sizes, timestamps, and the fact that you encrypted something stay visible. Signed containers also expose the signer's public key. |
| **Secure deletion on flash storage** | Wear levelling means overwriting usually does *not* destroy the original bytes on SSDs, USB sticks or SD cards. The same goes for copy-on-write filesystems, journals, backups and cloud sync. Encrypt first; then a leftover copy is useless. |
| **A forgotten password** | Unrecoverable. There is no reset, no admin override, no backdoor. |
| **Side channels** | No defence against an attacker who can measure this machine's timing or power draw. |

This is a personal project, not an audited product. The constructions are
standard and the reasoning is documented, but it has not had independent
cryptographic review. For protecting lives, use audited software — Signal, age,
VeraCrypt, GnuPG.

---

## Testing

```bash
python -m unittest discover -s tests -v    # 145 tests
python tests/smoke_gui.py                  # builds every GUI screen
python tests/stress_concurrency.py         # multi-process stress + crash
```

The suite targets security properties rather than line coverage:

- Round-trips across every suite, key source, and chunk boundary (0 bytes to
  multi-chunk)
- **Every single byte flip** in a container is detected — the test flips each
  byte in turn and asserts failure
- Truncation, dropping the final chunk, and swapping two chunks are all caught
- Wrong key, wrong passphrase, wrong recipient, and mode mismatches are refused
  with messages that say which credential is actually needed
- Transplanted signatures and renamed/re-dated public keys are rejected
- Certificate key-substitution and payload tampering are rejected
- Accounts cannot read each other's vaults; no plaintext reaches disk
- Expired keys cannot encrypt but **can still decrypt** — otherwise expiry
  would destroy archives
- Whether a known key can still be found in the process's own memory, by
  scanning for it — idle, in use, and after lock
- Ten login-bypass attacks by an attacker who can rewrite the account file
- Lost updates, temp-file collisions, abrupt process kills, corrupt and
  truncated files, and reads racing writes
- That sign-ins to one account genuinely run in parallel — timed, and the
  threshold rejects the serialised version
- A password change and a file deletion injected *into* a sign-in, in the
  window where the lock is released

The adversarial tests earned their keep. `test_robustness.py` found lost
updates, a shared-temp-file collision, a Windows rename race, a TOCTOU in
account creation, and two places raising raw `KeyError`/`UnicodeDecodeError`
instead of a readable error. `smoke_gui.py` constructs every screen in a real
Tk window and caught two initialization-order bugs that only appear once
tkinter actually lays out the widget tree. `stress_concurrency.py` is kept out
of the main suite because it spawns processes and takes a minute.

`test_memory.py` earned its keep twice over: it caught a leak in
`SecretBytes.random` itself — `os.urandom` returns `bytes`, and that object
was not being scrubbed — and then two more in `encrypt_stream` and
`decrypt_stream`, which each converted the caller's key with `bytes(key)`
despite `_resolve_master` having been fixed not to. Writing it was also an
object lesson in instrument error: the first scanner copied each region with
`ctypes.string_at`, which allocates a fresh `bytes`, so scanning while a key
was legitimately exposed *planted* the copies the next scan then found. It now
reads into one reusable window, zeroes it, and ignores matches inside its own
buffer.

---

## Project layout

```
cryptbox/
  core.py        container format, AEAD layering, chunked streaming
  pqc.py         ML-KEM / ML-DSA, hybrid key establishment, identities
  secretmem.py   keeping keys out of memory: locked pages, idle encryption
  hardware.py    TPM / DPAPI machine binding of an account
  integrity.py   tamper-evidence: hash manifest + hardware pin
  vault.py       accounts, login, encrypted vaults, recovery keys
  certs.py       signed key certificates
  keyfile.py     key file save/load
  passwords.py   strength estimation and generators
  shred.py       hashing and best-effort secure deletion
  locking.py     cross-platform advisory file locking
  cli.py         command line
  gui/
    theme.py       palette, ttk styling, reusable widgets
    common.py      background tasks, credential selection, dialogs
    login.py       sign-in / sign-up
    app.py         main window and screen controller
    tabs_crypto.py Text and Files tabs
    tabs_manage.py Keys, Identities, Tools, Account tabs
tests/
  test_cryptbox.py       crypto, vault, passwords (68)
  test_robustness.py     concurrency, faults, bypass (38)
  test_memory.py         scans RAM for the key (19)
  test_hardware.py       TPM binding + tamper-evidence (20)
  smoke_gui.py           GUI construction smoke test
  stress_concurrency.py  multi-process stress and crash resilience
```

Every slow operation runs on a worker thread that never touches a widget;
results come back through a queue drained on a timer. That is the only
genuinely safe pattern, since calling `after()` from a worker thread merely
*happens* to work on CPython.

---

## Lawful use

Encryption protects people — journalists, abuse survivors, and anyone with an
ordinary private life. Use this for your own data, and for data you are
authorised to handle.

Encrypting other people's data to extort them is a serious crime. Rules on
encrypted data, and on being compelled to disclose keys, differ by country; if
you cross borders with encrypted data, know the local law.
