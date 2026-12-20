<p align="center">
  <img src="assets/logo-banner.png" alt="CryptBox" width="700">
</p>

# Getting started with CryptBox

A step-by-step guide to downloading, installing and using CryptBox — the
encryption tool with a password-protected vault, post-quantum public keys, and
optional binding to your computer's security chip.

> The screenshots and the demo below are **real captures of the app running on a
> Windows 11 machine**, not mock-ups.

![A tour of CryptBox](docs/images/demo.gif)

---

## Contents

1. [What you need](#1-what-you-need)
2. [Download CryptBox](#2-download-cryptbox)
3. [Install it](#3-install-it)
4. [Start it](#4-start-it)
5. [Create your account](#5-create-your-account)
6. [Sign in](#6-sign-in)
7. [Encrypt a message](#7-encrypt-a-message)
8. [Encrypt files](#8-encrypt-files)
9. [Your vault keys](#9-your-vault-keys)
10. [Identities and contacts](#10-identities-and-contacts)
11. [Tools](#11-tools)
12. [Your account, recovery and hardware binding](#12-your-account-recovery-and-hardware-binding)
13. [Using the command line](#13-using-the-command-line)
14. [Video walkthrough](#14-video-walkthrough)
15. [Troubleshooting](#15-troubleshooting)

---

## 1. What you need

- **Python 3.9 or newer** (tested on 3.11). Check with:

  ```bash
  python --version
  ```

  If you don't have it, install it from [python.org](https://www.python.org/downloads/).
  On Windows, tick **"Add Python to PATH"** in the installer.

- **One package**, `cryptography` 46 or newer — installed in step 3.

> **Platform note.** CryptBox runs on Windows, macOS and Linux. The *hardware*
> features — binding an account to a TPM chip, and holding keys encrypted in
> memory — use Windows APIs and are at their full strength on Windows 11. On
> other systems the core encryption is identical; those extra protections fall
> back to a software equivalent or are reported as unavailable.

---

## 2. Download CryptBox

**If you were given a `.zip`,** extract it to a folder you can find again, for
example `Documents\CryptBox`.

**If you use Git:**

```bash
git clone <repository-url> cryptbox
cd cryptbox
```

Either way you should end up in a folder that contains `run_cryptbox.py` and a
`cryptbox` folder next to it.

---

## 3. Install it

Open a terminal **in that folder** and install the one dependency:

```bash
pip install -r requirements.txt
```

That's the whole installation — everything else CryptBox needs already comes
with Python.

> Optional but recommended: do this inside a virtual environment so it doesn't
> touch your system Python.
> ```bash
> python -m venv .venv
> # Windows:
> .venv\Scripts\activate
> # macOS / Linux:
> source .venv/bin/activate
> pip install -r requirements.txt
> ```

---

## 4. Start it

To open the window:

```bash
python run_cryptbox.py
```

(or `python -m cryptbox`). On Windows you can also double-click
`run_cryptbox.py`. If anything is missing, CryptBox tells you in plain language
instead of showing an error dump.

Prefer the terminal? CryptBox has a full command line too — see
[section 13](#13-using-the-command-line).

---

## 5. Create your account

The first time you run CryptBox there are no accounts, so it offers to create
one. Pick a username and a strong password. The strength meter shows, live, how
long your password would take to guess — a few unrelated words beats a short
mangled one.

<img src="docs/images/01-signup.png" alt="Creating an account" width="440">

Leave **"Create a recovery key"** ticked. On the next screen CryptBox shows you
a one-time recovery key — **write it down and keep it somewhere safe.** It is
the only way back into your vault if you forget your password, and it is never
shown again.

> **There is no backdoor.** No admin account, no master key, nobody at CryptBox
> can open your vault. Your password (or your recovery key) is the only way in.

---

## 6. Sign in

After your account exists, CryptBox shows the sign-in screen. Type your
password to unlock the vault. Too many wrong guesses and it briefly slows down
further attempts.

<img src="docs/images/02-signin.png" alt="Signing in" width="440">

---

## 7. Encrypt a message

The **Text** tab turns a message into a block of text you can safely paste into
email or chat. Type your message, choose how it's protected — a **passphrase**,
one of your **vault keys**, or **someone's public key** — and click **Encrypt**.
The result is the `-----BEGIN CRYPTBOX MESSAGE-----` block at the bottom.

![Encrypting a text message](docs/images/03-text.png)

To read one you've received, switch to **Decrypt**, paste the block in, and
supply the same passphrase or key.

---

## 8. Encrypt files

The **Files** tab does the same for files of any size — a 50 GB file is streamed
in chunks and never loaded whole into memory. Add files or a whole folder,
choose where the encrypted copies go, pick a passphrase or key, and run it. You
get per-file progress and a result for each.

---

## 9. Your vault keys

Instead of remembering a passphrase per file, you can keep named **256-bit keys**
inside your encrypted vault and encrypt to those. The **Keys** tab lists them
with a fingerprint and an optional expiry date.

![The vault keys tab](docs/images/04-keys.png)

- **New key** makes a fresh random key.
- **Rotate** replaces a key but keeps the old one, so files you already
  encrypted stay readable.
- **Export / Import** shares a key with someone else — only ever over a channel
  you already trust, because anyone holding the key can read anything encrypted
  with it.

---

## 10. Identities and contacts

For sending encrypted files to other people without sharing a secret first, use
**identities**. An identity is a post-quantum keypair (X25519 + ML-KEM for
receiving, ML-DSA for signing). You share the **public** half; the private half
never leaves your vault.

![Identities and contacts](docs/images/05-identities.png)

- **My identities** — create one, then **Export public** to give others your
  public key so they can encrypt to you.
- **Contacts** — import other people's public keys. Always confirm a new
  contact's **fingerprint** with them over a channel an attacker doesn't
  control (in person, or a call where you recognise the voice).
- **Certify** lets one identity vouch that a key really belongs to who it claims.

---

## 11. Tools

The **Tools** tab collects the extras:

![The tools tab](docs/images/06-tools.png)

- **Generate a password** — strong passphrases or random strings from the
  operating system's secure random source, with a live strength estimate.
- **Check a password** — see how strong a password is; nothing is stored or
  sent.
- **File checksum** — SHA-256, SHA-512, SHA3-256 or BLAKE2b to confirm a file
  arrived intact.
- **Secure delete** — overwrite then remove a file. (Read the on-screen note: on
  SSDs and USB sticks this can't be guaranteed, so encrypt sensitive data in the
  first place.)

---

## 12. Your account, recovery and hardware binding

The **Account** tab is where you manage the account itself and turn on the
stronger protections.

![The account tab](docs/images/07-account.png)

- **Change password**, **New recovery key**, and **auto-lock** (the vault locks
  itself after a period of no activity).
- **Key in memory** shows how your keys are protected in RAM while you're signed
  in — on Windows they're held encrypted and pinned off the pagefile.
- **Bind to this machine** ties the account to this computer's **TPM 2.0**
  security chip. Once bound, a copy of your account file is **useless on any
  other computer** — an attacker who steals it cannot even begin to guess your
  password offline, because part of the key lives in the chip and never leaves
  it. Your recovery key still works anywhere, which is why one is required
  before you can bind.

> **When to bind:** if you want a stolen laptop or a leaked file to be a dead
> end. **The trade-off:** if this machine's TPM is ever cleared or the machine
> dies, only the recovery key gets you back in — so keep it safe.

---

## 13. Using the command line

Everything the window does, the terminal does too. A few examples:

```bash
python -m cryptbox.cli --help                 # all commands
python -m cryptbox.cli encrypt secret.pdf     # encrypt a file (asks for a passphrase)
python -m cryptbox.cli decrypt secret.pdf.cby # decrypt it again
python -m cryptbox.cli passwd                 # generate a strong passphrase
python -m cryptbox.cli accounts               # list accounts on this machine
python -m cryptbox.cli hardware               # what machine binding is available
python -m cryptbox.cli hardware --bind ava    # bind an account to this machine's TPM
python -m cryptbox.cli integrity              # check the program hasn't been modified
```

Passphrases are always typed at a prompt, never passed as arguments (which
would land in your shell history).

---

## 14. Video walkthrough

The **animated demo at the top of this page** is a real capture of the app and
walks through the main screens. The step-by-step sections above cover the same
ground with still screenshots you can read at your own pace.

<!-- ───────────────────────────────────────────────────────────────────── -->
<!-- ADD YOUR OWN RECORDED VIDEO HERE                                        -->
<!--                                                                         -->
<!-- A narrated screen recording can't be generated automatically, so this  -->
<!-- is left for you to record. Two easy ways to add one:                   -->
<!--                                                                         -->
<!-- 1. Upload it to YouTube (unlisted is fine) and paste a thumbnail link: -->
<!--      [![Watch the walkthrough](docs/images/07-account.png)](https://youtu.be/VIDEO_ID) -->
<!--                                                                         -->
<!-- 2. Or drag an .mp4 into a GitHub issue/PR comment, copy the            -->
<!--    user-images URL GitHub gives you, and paste it here — GitHub        -->
<!--    renders that inline. (A relative link to an .mp4 file in the repo   -->
<!--    will NOT auto-play in the README; use one of the two ways above.)   -->
<!-- ───────────────────────────────────────────────────────────────────── -->

*A narrated video walkthrough can be added here — see the comment in this
file's source for the two simplest ways to embed one.*

---

## 15. Troubleshooting

**"The cryptography package is not installed."**
Run `pip install -r requirements.txt` in the CryptBox folder.

**"This build of cryptography has no post-quantum support."**
Upgrade it: `pip install --upgrade "cryptography>=46"`. Everything except
public-key mode and signing works without the upgrade.

**The window won't open / "tkinter is not available."**
tkinter ships with the official Python from python.org. If you installed Python
another way:
- Debian/Ubuntu: `sudo apt install python3-tk`
- Fedora: `sudo dnf install python3-tkinter`
- macOS/Windows: reinstall Python from python.org

The command line works without tkinter: `python -m cryptbox.cli --help`.

**I forgot my password.**
Use your recovery key on the sign-in screen (**"Use a recovery key"**), then set
a new password. If you have neither the password nor the recovery key, the vault
cannot be opened — by anyone. That is the point.

**"integrity warning" at startup.**
CryptBox checks its own files haven't been modified. If you just updated or
reinstalled, run `python -m cryptbox.cli integrity --bless` to trust the new
files. If you didn't change anything, treat it as a warning and reinstall from a
source you trust.
