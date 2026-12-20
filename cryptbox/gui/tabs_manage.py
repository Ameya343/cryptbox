"""The Keys, Identities, Tools and Account tabs."""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .. import certs, core, hardware, keyfile, passwords, pqc, secretmem, shred
from ..vault import Session, VaultError, check_password_policy
from . import theme
from .common import (
    RecoveryKeyDialog, TaskRunner, ask_text, copy_to_clipboard, describe_error,
)


def _status_tag(status: str) -> str:
    return {"expired": "bad", "expiring": "warn"}.get(status, "")


def _tag_tree(tree: ttk.Treeview) -> None:
    tree.tag_configure("bad", foreground=theme.DANGER)
    tree.tag_configure("warn", foreground=theme.WARNING)


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------

class KeysTab(ttk.Frame):
    """Named symmetric keys: create, rotate, export, retire."""

    def __init__(self, master, app):
        super().__init__(master, padding=16)
        self.app = app
        self.session: Session = app.session
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)
        self._build()
        self.refresh()

    def _build(self) -> None:
        ttk.Label(self, text="Vault keys", style="Title.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(
            self,
            text="256-bit keys stored inside your encrypted vault. Share one with "
                 "someone by exporting it over a channel you already trust — "
                 "anyone holding the key can read anything encrypted with it.",
            style="Muted.TLabel", wraplength=720, justify="left",
        ).grid(row=1, column=0, sticky="w", pady=(4, 12))

        columns = ("fingerprint", "created", "expires", "status")
        self.tree = ttk.Treeview(self, columns=columns, show="tree headings", height=10)
        self.tree.heading("#0", text="Label")
        for name, title, width in (("fingerprint", "Fingerprint", 170),
                                   ("created", "Created", 110),
                                   ("expires", "Expires", 110),
                                   ("status", "Status", 90)):
            self.tree.heading(name, text=title)
            self.tree.column(name, width=width, anchor="w")
        self.tree.column("#0", width=240)
        _tag_tree(self.tree)
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.grid(row=2, column=0, sticky="nsew")
        scroll.grid(row=2, column=1, sticky="ns")

        bar = ttk.Frame(self)
        bar.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        for index, (label, command, style) in enumerate((
            ("New key", self._new, "Accent.TButton"),
            ("Rotate", self._rotate, "TButton"),
            ("Copy fingerprint", self._copy_fingerprint, "TButton"),
            ("Export\u2026", self._export, "TButton"),
            ("Import\u2026", self._import, "TButton"),
            ("Delete", self._delete, "Danger.TButton"),
        )):
            ttk.Button(bar, text=label, command=command, style=style).grid(
                row=0, column=index, padx=(0, 6))

        self.note = ttk.Label(self, text="", style="Muted.TLabel", wraplength=720,
                              justify="left")
        self.note.grid(row=4, column=0, sticky="w", pady=(10, 0))

    def refresh(self) -> None:
        self.tree.delete(*self.tree.get_children())
        for stored in self.session.keys():
            status = stored.status()
            self.tree.insert(
                "", "end", iid=stored.label, text=stored.label,
                values=(stored.fingerprint, stored.created[:10],
                        stored.expires[:10] or "never", status),
                tags=(_status_tag(status),))
        if not self.session.keys():
            self.note.configure(
                text="No keys yet. Create one to encrypt files without typing a "
                     "passphrase each time.")
        else:
            self.note.configure(text="")

    def _selected(self) -> str:
        chosen = self.tree.selection()
        if not chosen:
            messagebox.showinfo("Select a key", "Choose a key from the list first.",
                                parent=self)
            return ""
        return chosen[0]

    def _new(self) -> None:
        label = ask_text(self.winfo_toplevel(), "New key",
                         "Give this key a label, so you can tell it apart later.")
        if not label:
            return
        days = ask_text(self.winfo_toplevel(), "Expiry",
                        "Days until this key should be rotated. Leave empty for no "
                        "expiry.", initial="365")
        valid_days = None
        if days and days.strip():
            try:
                valid_days = int(days.strip())
            except ValueError:
                messagebox.showerror("Not a number", "Enter a whole number of days.",
                                     parent=self)
                return
        try:
            stored = self.session.add_key(label, valid_days=valid_days)
        except VaultError as exc:
            messagebox.showerror("Could not add key", str(exc), parent=self)
            return
        self.refresh()
        self.app.refresh_all()
        self.app.set_status(f"Created key '{stored.label}' ({stored.fingerprint}).")

    def _rotate(self) -> None:
        label = self._selected()
        if not label:
            return
        if not messagebox.askyesno(
            "Rotate key",
            f"Create a fresh key for '{label}'?\n\nThe current key is kept and "
            f"renamed, because anything already encrypted with it would otherwise "
            f"become unreadable. New encryption uses the new key.",
            parent=self):
            return
        try:
            fresh = self.session.rotate_key(label)
        except VaultError as exc:
            messagebox.showerror("Could not rotate", str(exc), parent=self)
            return
        self.refresh()
        self.app.refresh_all()
        self.app.set_status(f"Rotated '{label}'. New fingerprint {fresh.fingerprint}.")

    def _copy_fingerprint(self) -> None:
        label = self._selected()
        if not label:
            return
        fingerprint = self.session.get_key(label).fingerprint
        copy_to_clipboard(self, fingerprint)
        self.app.set_status(f"Copied fingerprint {fingerprint}.")

    def _export(self) -> None:
        label = self._selected()
        if not label:
            return
        stored = self.session.get_key(label)
        path = filedialog.asksaveasfilename(
            parent=self, title="Export key", initialfile=f"{label}{keyfile.KEY_SUFFIX}",
            defaultextension=keyfile.KEY_SUFFIX,
            filetypes=[("CryptBox key", f"*{keyfile.KEY_SUFFIX}")])
        if not path:
            return
        protect = messagebox.askyesno(
            "Protect the file?",
            "Encrypt the exported key with a passphrase?\n\nWithout one, anyone "
            "who gets the file can decrypt everything this key protects.",
            parent=self)
        passphrase = None
        if protect:
            passphrase = ask_text(self.winfo_toplevel(), "Passphrase",
                                  "Passphrase to protect the exported key file:",
                                  secret=True)
            if not passphrase:
                return
        try:
            keyfile.save_key(path, stored.key, passphrase=passphrase, label=label)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Export failed", describe_error(exc), parent=self)
            return
        self.app.set_status(f"Exported '{label}' to {os.path.basename(path)}.")

    def _import(self) -> None:
        path = filedialog.askopenfilename(
            parent=self, title="Import key",
            filetypes=[("CryptBox key", f"*{keyfile.KEY_SUFFIX}"),
                       ("All files", "*.*")])
        if not path:
            return
        try:
            info = keyfile.inspect_key_file(path)
            passphrase = None
            if info["protected"]:
                passphrase = ask_text(self.winfo_toplevel(), "Passphrase",
                                      "This key file is protected. Enter its "
                                      "passphrase:", secret=True)
                if not passphrase:
                    return
            key = keyfile.load_key(path, passphrase=passphrase)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Import failed", describe_error(exc), parent=self)
            return

        suggested = info.get("label") or os.path.splitext(os.path.basename(path))[0]
        label = ask_text(self.winfo_toplevel(), "Label",
                         "Store this key under which label?", initial=suggested)
        if not label:
            return
        try:
            self.session.add_key(label, key)
        except VaultError as exc:
            messagebox.showerror("Could not import", str(exc), parent=self)
            return
        self.refresh()
        self.app.refresh_all()
        self.app.set_status(f"Imported '{label}' ({core.key_fingerprint(key)}).")

    def _delete(self) -> None:
        label = self._selected()
        if not label:
            return
        if not messagebox.askyesno(
            "Delete key",
            f"Delete '{label}' permanently?\n\nAnything encrypted with it becomes "
            f"unreadable unless you have exported a copy. This cannot be undone.",
            parent=self, default="no"):
            return
        self.session.remove_key(label)
        self.refresh()
        self.app.refresh_all()
        self.app.set_status(f"Deleted key '{label}'.")


# --------------------------------------------------------------------------
# Identities
# --------------------------------------------------------------------------

class IdentitiesTab(ttk.Frame):
    """Post-quantum keypairs, other people's public keys, and certificates."""

    def __init__(self, master, app):
        super().__init__(master, padding=16)
        self.app = app
        self.session: Session = app.session
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=1)
        self.rowconfigure(1, weight=1)
        self._build()
        self.refresh()

    def _build(self) -> None:
        intro = ttk.Frame(self)
        intro.grid(row=0, column=0, columnspan=2, sticky="ew")
        ttk.Label(intro, text="Identities and contacts", style="Title.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(
            intro,
            text="An identity is an X25519 + ML-KEM keypair for receiving encrypted "
                 "files, plus an ML-DSA keypair for signing them. Share the public "
                 "half freely; the private half never leaves this vault.",
            style="Muted.TLabel", wraplength=760, justify="left",
        ).grid(row=1, column=0, sticky="w", pady=(4, 12))

        # Mine
        mine = theme.Card(self, title="My identities")
        mine.grid(row=1, column=0, sticky="nsew", padx=(0, 8))
        mine.columnconfigure(0, weight=1)
        mine.rowconfigure(mine.body_row, weight=1)

        self.mine = ttk.Treeview(mine, columns=("fp", "algs", "expires"),
                                 show="tree headings", height=8)
        self.mine.heading("#0", text="Name")
        self.mine.heading("fp", text="Fingerprint")
        self.mine.heading("algs", text="Algorithms")
        self.mine.heading("expires", text="Expires")
        self.mine.column("#0", width=130)
        self.mine.column("fp", width=160)
        self.mine.column("algs", width=150)
        self.mine.column("expires", width=90)
        _tag_tree(self.mine)
        self.mine.grid(row=mine.body_row, column=0, sticky="nsew")

        mine_bar = ttk.Frame(mine, style="Card.TFrame")
        mine_bar.grid(row=mine.body_row + 1, column=0, sticky="ew", pady=(10, 0))
        for index, (label, command, style) in enumerate((
            ("New", self._new_identity, "Accent.TButton"),
            ("Export public\u2026", self._export_public, "TButton"),
            ("Delete", self._delete_identity, "Danger.TButton"),
        )):
            ttk.Button(mine_bar, text=label, command=command, style=style).grid(
                row=0, column=index, padx=(0, 6))

        # Contacts
        theirs = theme.Card(self, title="Contacts")
        theirs.grid(row=1, column=1, sticky="nsew", padx=(8, 0))
        theirs.columnconfigure(0, weight=1)
        theirs.rowconfigure(theirs.body_row, weight=1)

        self.theirs = ttk.Treeview(theirs, columns=("fp", "expires", "trust"),
                                   show="tree headings", height=8)
        self.theirs.heading("#0", text="Name")
        self.theirs.heading("fp", text="Fingerprint")
        self.theirs.heading("expires", text="Expires")
        self.theirs.heading("trust", text="Certified by")
        self.theirs.column("#0", width=120)
        self.theirs.column("fp", width=160)
        self.theirs.column("expires", width=90)
        self.theirs.column("trust", width=130)
        _tag_tree(self.theirs)
        self.theirs.grid(row=theirs.body_row, column=0, sticky="nsew")

        theirs_bar = ttk.Frame(theirs, style="Card.TFrame")
        theirs_bar.grid(row=theirs.body_row + 1, column=0, sticky="ew", pady=(10, 0))
        for index, (label, command, style) in enumerate((
            ("Import\u2026", self._import_contact, "Accent.TButton"),
            ("Certify\u2026", self._certify, "TButton"),
            ("Check cert\u2026", self._verify_cert, "TButton"),
            ("Delete", self._delete_contact, "Danger.TButton"),
        )):
            ttk.Button(theirs_bar, text=label, command=command, style=style).grid(
                row=0, column=index, padx=(0, 6))

        ttk.Label(
            self,
            text="A fingerprint proves two people hold the same key, not whose key "
                 "it is. Confirm a new contact's fingerprint with them over a "
                 "channel an attacker does not control — in person, or a call where "
                 "you recognise the voice.",
            style="Muted.TLabel", wraplength=760, justify="left",
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(12, 0))

    def refresh(self) -> None:
        self.mine.delete(*self.mine.get_children())
        for identity in self.session.identities():
            public = identity.public()
            self.mine.insert(
                "", "end", iid=identity.name, text=identity.name,
                values=(public.fingerprint,
                        f"{identity.kem_name} / {identity.sig_name}",
                        public.expires[:10] or "never"),
                tags=(_status_tag(public.status()),))

        certified = {}
        for raw in self.session.certificates():
            try:
                certificate = certs.Certificate.from_dict(raw)
                certified[certificate.subject_fingerprint] = certificate.issuer_name
            except core.CryptBoxError:
                continue

        self.theirs.delete(*self.theirs.get_children())
        for contact in self.session.contacts():
            self.theirs.insert(
                "", "end", iid=contact.name, text=contact.name,
                values=(contact.fingerprint, contact.expires[:10] or "never",
                        certified.get(contact.fingerprint, "\u2014")),
                tags=(_status_tag(contact.status()),))

    # -- identities -------------------------------------------------------
    def _new_identity(self) -> None:
        dialog = NewIdentityDialog(self.winfo_toplevel(), self.session)
        self.wait_window(dialog)
        if dialog.created:
            self.refresh()
            self.app.refresh_all()
            self.app.set_status(f"Created identity '{dialog.created.name}' "
                                f"({dialog.created.fingerprint}).")

    def _export_public(self) -> None:
        chosen = self.mine.selection()
        if not chosen:
            messagebox.showinfo("Select an identity",
                                "Choose one of your identities first.", parent=self)
            return
        identity = self.session.get_identity(chosen[0])
        path = filedialog.asksaveasfilename(
            parent=self, title="Export public key",
            initialfile=f"{identity.name}{pqc.PUBLIC_SUFFIX}",
            defaultextension=pqc.PUBLIC_SUFFIX,
            filetypes=[("CryptBox public key", f"*{pqc.PUBLIC_SUFFIX}")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(identity.public().to_text())
        except OSError as exc:
            messagebox.showerror("Export failed", describe_error(exc), parent=self)
            return
        self.app.set_status(
            f"Exported the public half of '{identity.name}'. Safe to send to anyone.")

    def _delete_identity(self) -> None:
        chosen = self.mine.selection()
        if not chosen:
            return
        name = chosen[0]
        if not messagebox.askyesno(
            "Delete identity",
            f"Delete '{name}' permanently?\n\nAnything encrypted to this identity "
            f"becomes unreadable forever. This cannot be undone.",
            parent=self, default="no"):
            return
        self.session.remove_identity(name)
        self.refresh()
        self.app.refresh_all()
        self.app.set_status(f"Deleted identity '{name}'.")

    # -- contacts ---------------------------------------------------------
    def _import_contact(self) -> None:
        path = filedialog.askopenfilename(
            parent=self, title="Import a public key",
            filetypes=[("CryptBox public key", f"*{pqc.PUBLIC_SUFFIX}"),
                       ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as fh:
                public = pqc.PublicIdentity.from_text(fh.read())
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Import failed", describe_error(exc), parent=self)
            return

        if not messagebox.askyesno(
            "Confirm the fingerprint",
            f"Name: {public.name}\nFingerprint: {public.fingerprint}\n"
            f"Algorithms: {public.kem_name} / {public.sig_name}\n\n"
            f"Check this fingerprint with {public.name} directly before you trust "
            f"it. An attacker who swapped the file would show you their own "
            f"fingerprint and you could not tell from the file alone.\n\nImport?",
            parent=self):
            return
        try:
            self.session.add_contact(public)
        except VaultError as exc:
            messagebox.showerror("Could not import", str(exc), parent=self)
            return
        self.refresh()
        self.app.refresh_all()
        self.app.set_status(f"Added contact '{public.name}'.")

    def _delete_contact(self) -> None:
        chosen = self.theirs.selection()
        if not chosen:
            return
        name = chosen[0]
        if not messagebox.askyesno("Delete contact", f"Remove '{name}'?", parent=self):
            return
        self.session.remove_contact(name)
        self.refresh()
        self.app.refresh_all()

    def _certify(self) -> None:
        chosen = self.theirs.selection()
        if not chosen:
            messagebox.showinfo("Select a contact",
                                "Choose the contact you want to vouch for.",
                                parent=self)
            return
        identities = self.session.identity_names()
        if not identities:
            messagebox.showinfo("No identity",
                                "Create one of your own identities first — a "
                                "certificate has to be signed by someone.",
                                parent=self)
            return

        issuer_name = identities[0]
        if len(identities) > 1:
            issuer_name = ask_text(
                self.winfo_toplevel(), "Issuer",
                f"Sign with which of your identities?\n"
                f"Available: {', '.join(identities)}", initial=identities[0])
            if not issuer_name:
                return

        contact = self.session.get_contact(chosen[0])
        try:
            issuer = self.session.get_identity(issuer_name)
            certificate = certs.issue_certificate(
                issuer, contact, note="Verified by the vault owner.")
        except core.CryptBoxError as exc:
            messagebox.showerror("Could not certify", str(exc), parent=self)
            return

        self.session.store_certificate(certificate.to_dict())
        path = filedialog.asksaveasfilename(
            parent=self, title="Save certificate (optional)",
            initialfile=f"{contact.name}{certs.CERT_SUFFIX}",
            defaultextension=certs.CERT_SUFFIX,
            filetypes=[("CryptBox certificate", f"*{certs.CERT_SUFFIX}")])
        if path:
            try:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(certificate.to_text())
            except OSError as exc:
                messagebox.showerror("Could not save", describe_error(exc), parent=self)
        self.refresh()
        self.app.set_status(
            f"'{issuer_name}' now vouches for '{contact.name}'.")

    def _verify_cert(self) -> None:
        path = filedialog.askopenfilename(
            parent=self, title="Check a certificate",
            filetypes=[("CryptBox certificate", f"*{certs.CERT_SUFFIX}"),
                       ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as fh:
                certificate = certs.Certificate.from_text(fh.read())
            verdict = certs.verify_certificate(certificate)
        except core.CryptBoxError as exc:
            messagebox.showerror("Certificate rejected", str(exc), parent=self)
            return
        messagebox.showinfo(
            "Certificate",
            verdict + "\n\nThis proves the issuer signed it. Whether that issuer "
                      "is someone you trust is your call.", parent=self)


class NewIdentityDialog(tk.Toplevel):
    """Collects the parameters for a new PQC identity."""

    def __init__(self, master, session: Session):
        super().__init__(master)
        self.title("New identity")
        self.configure(background=theme.BG)
        self.resizable(False, False)
        self.transient(master)
        self.grab_set()
        self.session = session
        self.created = None

        self.name = tk.StringVar(value=session.username)
        self.kem = tk.StringVar(value=pqc.DEFAULT_KEM)
        self.sig = tk.StringVar(value=pqc.DEFAULT_SIG)
        self.days = tk.StringVar(value="365")

        wrapper = ttk.Frame(self, padding=20)
        wrapper.grid(row=0, column=0, sticky="nsew")
        wrapper.columnconfigure(0, weight=1)

        ttk.Label(wrapper, text="New identity", style="Title.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(wrapper,
                  text="Generates three keypairs: X25519 and ML-KEM for receiving "
                       "encrypted data, ML-DSA for signing it.",
                  style="Muted.TLabel", wraplength=420, justify="left").grid(
            row=1, column=0, sticky="w", pady=(4, 14))

        ttk.Label(wrapper, text="Name", style="Muted.TLabel").grid(row=2, column=0,
                                                                    sticky="w")
        ttk.Entry(wrapper, textvariable=self.name, width=42).grid(
            row=3, column=0, sticky="ew", pady=(3, 10))

        ttk.Label(wrapper, text="Key encapsulation", style="Muted.TLabel").grid(
            row=4, column=0, sticky="w")
        kem_box = ttk.Combobox(wrapper, textvariable=self.kem, state="readonly",
                               values=list(pqc.KEM_ALGORITHMS), width=40)
        kem_box.grid(row=5, column=0, sticky="ew", pady=(3, 2))
        self._kem_note = ttk.Label(wrapper, text="", style="Muted.TLabel",
                                   wraplength=420, justify="left")
        self._kem_note.grid(row=6, column=0, sticky="w", pady=(0, 10))
        kem_box.bind("<<ComboboxSelected>>", lambda _e: self._describe())

        ttk.Label(wrapper, text="Signatures", style="Muted.TLabel").grid(
            row=7, column=0, sticky="w")
        sig_box = ttk.Combobox(wrapper, textvariable=self.sig, state="readonly",
                               values=list(pqc.SIG_ALGORITHMS), width=40)
        sig_box.grid(row=8, column=0, sticky="ew", pady=(3, 2))
        self._sig_note = ttk.Label(wrapper, text="", style="Muted.TLabel",
                                   wraplength=420, justify="left")
        self._sig_note.grid(row=9, column=0, sticky="w", pady=(0, 10))
        sig_box.bind("<<ComboboxSelected>>", lambda _e: self._describe())

        ttk.Label(wrapper, text="Valid for (days, empty = never expires)",
                  style="Muted.TLabel").grid(row=10, column=0, sticky="w")
        ttk.Entry(wrapper, textvariable=self.days, width=42).grid(
            row=11, column=0, sticky="ew", pady=(3, 0))

        buttons = ttk.Frame(wrapper)
        buttons.grid(row=12, column=0, sticky="e", pady=(18, 0))
        ttk.Button(buttons, text="Cancel", command=self.destroy).grid(row=0, column=0,
                                                                       padx=(0, 8))
        ttk.Button(buttons, text="Generate", style="Accent.TButton",
                   command=self._create).grid(row=0, column=1)

        self._describe()
        self.bind("<Escape>", lambda _e: self.destroy())

    def _describe(self) -> None:
        self._kem_note.configure(text=pqc.KEM_ALGORITHMS[self.kem.get()].summary)
        self._sig_note.configure(text=pqc.SIG_ALGORITHMS[self.sig.get()].summary)

    def _create(self) -> None:
        name = self.name.get().strip()
        if not name:
            messagebox.showerror("Name required", "Give the identity a name.",
                                 parent=self)
            return
        valid_days = None
        raw = self.days.get().strip()
        if raw:
            try:
                valid_days = int(raw)
            except ValueError:
                messagebox.showerror("Not a number",
                                     "Enter a whole number of days, or leave empty.",
                                     parent=self)
                return
        try:
            self.created = self.session.add_identity(
                name, kem=self.kem.get(), sig=self.sig.get(), valid_days=valid_days)
        except VaultError as exc:
            messagebox.showerror("Could not create", str(exc), parent=self)
            return
        self.destroy()


# --------------------------------------------------------------------------
# Tools
# --------------------------------------------------------------------------

class ToolsTab(ttk.Frame):
    """Password generation, strength checking, file hashing, secure deletion."""

    def __init__(self, master, app):
        super().__init__(master, padding=16)
        self.app = app
        self.runner = TaskRunner(self)
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=1)
        self._build()

    def _build(self) -> None:
        self._build_generator()
        self._build_checker()
        self._build_hasher()
        self._build_shredder()

    # -- generator --------------------------------------------------------
    def _build_generator(self) -> None:
        card = theme.Card(self, title="Generate a password",
                          subtitle="Drawn from the operating system's cryptographic "
                                   "random source.")
        card.grid(row=0, column=0, sticky="nsew", padx=(0, 8), pady=(0, 12))
        card.columnconfigure(0, weight=1)
        row = card.body_row

        # Every piece of state _generate() reads is declared up front, before
        # any widget that could fire it exists. The scale's command is attached
        # last, for the same reason.
        self.gen_kind = tk.StringVar(value="passphrase")
        self.gen_length = tk.IntVar(value=5)
        self.use_symbols = tk.BooleanVar(value=True)
        self.avoid_ambiguous = tk.BooleanVar(value=False)

        kinds = ttk.Frame(card, style="Card.TFrame")
        kinds.grid(row=row, column=0, sticky="w")
        ttk.Radiobutton(kinds, text="Passphrase", value="passphrase",
                        variable=self.gen_kind,
                        command=self._generate).grid(row=0, column=0, padx=(0, 14))
        ttk.Radiobutton(kinds, text="Random characters", value="random",
                        variable=self.gen_kind,
                        command=self._generate).grid(row=0, column=1)

        scale_row = ttk.Frame(card, style="Card.TFrame")
        scale_row.grid(row=row + 1, column=0, sticky="ew", pady=(10, 0))
        scale_row.columnconfigure(1, weight=1)
        self.gen_label = ttk.Label(scale_row, text="", style="CardMuted.TLabel",
                                   width=12)
        self.gen_label.grid(row=0, column=0, sticky="w")
        scale = ttk.Scale(scale_row, from_=3, to=40, orient="horizontal")
        self._scale = scale
        scale.set(5)
        scale.grid(row=0, column=1, sticky="ew", padx=(8, 0))

        toggles = ttk.Frame(card, style="Card.TFrame")
        toggles.grid(row=row + 2, column=0, sticky="w", pady=(8, 0))
        ttk.Checkbutton(toggles, text="Symbols", variable=self.use_symbols,
                        command=self._generate).grid(row=0, column=0, padx=(0, 14))
        ttk.Checkbutton(toggles, text="Avoid lookalike characters",
                        variable=self.avoid_ambiguous,
                        command=self._generate).grid(row=0, column=1)

        self.gen_output = theme.text_area(card, height=2)
        self.gen_output.grid(row=row + 3, column=0, sticky="ew", pady=(12, 0))

        self.gen_meter = theme.StrengthMeter(card, width=400)
        self.gen_meter.grid(row=row + 4, column=0, sticky="ew", pady=(8, 0))

        buttons = ttk.Frame(card, style="Card.TFrame")
        buttons.grid(row=row + 5, column=0, sticky="ew", pady=(10, 0))
        ttk.Button(buttons, text="Generate again", style="Accent.TButton",
                   command=self._generate).grid(row=0, column=0, padx=(0, 6))
        ttk.Button(buttons, text="Copy", command=self._copy_generated).grid(
            row=0, column=1)

        # Safe now that every widget _generate() touches exists.
        scale.configure(command=lambda _v: self._generate())
        self._generate()

    def _generate(self) -> None:
        count = int(float(self._scale.get()))
        try:
            if self.gen_kind.get() == "passphrase":
                words = max(3, min(count, 12))
                value = passwords.generate_passphrase(
                    words, capitalise=True, add_number=self.use_symbols.get())
                self.gen_label.configure(text=f"{words} words")
            else:
                length = max(8, min(count * 2, 64))
                value = passwords.generate_password(
                    length, symbols=self.use_symbols.get(),
                    avoid_ambiguous=self.avoid_ambiguous.get())
                self.gen_label.configure(text=f"{length} characters")
        except ValueError as exc:
            value = ""
            self.gen_label.configure(text=str(exc))
        self.gen_output.delete("1.0", "end")
        self.gen_output.insert("1.0", value)
        if value:
            self.gen_meter.show(passwords.estimate(value))

    def _copy_generated(self) -> None:
        value = self.gen_output.get("1.0", "end").strip()
        if value:
            copy_to_clipboard(self, value)
            self.app.set_status("Copied. The clipboard clears in 60 seconds.")

    # -- checker ----------------------------------------------------------
    def _build_checker(self) -> None:
        card = theme.Card(self, title="Check a password",
                          subtitle="Typed here, nothing is stored, sent or logged.")
        card.grid(row=0, column=1, sticky="nsew", padx=(8, 0), pady=(0, 12))
        card.columnconfigure(0, weight=1)
        row = card.body_row

        self.check_var = tk.StringVar()
        theme.PasswordEntry(card, textvariable=self.check_var, width=34).grid(
            row=row, column=0, sticky="ew")
        self.check_meter = theme.StrengthMeter(card, width=400)
        self.check_meter.grid(row=row + 1, column=0, sticky="ew", pady=(10, 0))
        self.check_var.trace_add(
            "write",
            lambda *_: self.check_meter.show(passwords.estimate(self.check_var.get())))

        ttk.Label(
            card,
            text="The estimate assumes an attacker who knows the shape of your "
                 "password and has serious hardware. It is a heuristic, not a "
                 "guarantee — treat it as a floor, not a ceiling.",
            style="CardMuted.TLabel", wraplength=400, justify="left",
        ).grid(row=row + 2, column=0, sticky="w", pady=(10, 0))

    # -- hasher -----------------------------------------------------------
    def _build_hasher(self) -> None:
        card = theme.Card(self, title="File checksum",
                          subtitle="Confirm a file arrived intact, byte for byte.")
        card.grid(row=1, column=0, sticky="nsew", padx=(0, 8))
        card.columnconfigure(0, weight=1)
        row = card.body_row

        self.hash_alg = tk.StringVar(value="sha256")
        top = ttk.Frame(card, style="Card.TFrame")
        top.grid(row=row, column=0, sticky="ew")
        ttk.Combobox(top, textvariable=self.hash_alg, state="readonly",
                     values=list(shred.ALGORITHMS), width=12).grid(row=0, column=0)
        ttk.Button(top, text="Choose a file\u2026", command=self._hash).grid(
            row=0, column=1, padx=(8, 0))

        self.hash_output = theme.text_area(card, height=3)
        self.hash_output.grid(row=row + 1, column=0, sticky="ew", pady=(10, 0))
        ttk.Button(card, text="Copy", command=self._copy_hash).grid(
            row=row + 2, column=0, sticky="w", pady=(8, 0))

    def _hash(self) -> None:
        path = filedialog.askopenfilename(parent=self, title="Checksum a file")
        if not path:
            return
        algorithm = self.hash_alg.get()
        self.hash_output.delete("1.0", "end")
        self.hash_output.insert("1.0", "Reading\u2026")

        def work(progress, **_kwargs):
            return shred.hash_file(path, algorithm, progress)

        def done(digest):
            self.hash_output.delete("1.0", "end")
            self.hash_output.insert(
                "1.0", f"{os.path.basename(path)}\n{algorithm}: {digest}")

        def failed(exc):
            self.hash_output.delete("1.0", "end")
            self.hash_output.insert("1.0", describe_error(exc))

        self.runner.run(work, on_done=done, on_error=failed)

    def _copy_hash(self) -> None:
        text = self.hash_output.get("1.0", "end").strip()
        if text:
            copy_to_clipboard(self, text)
            self.app.set_status("Copied.")

    # -- shredder ---------------------------------------------------------
    def _build_shredder(self) -> None:
        card = theme.Card(self, title="Secure delete",
                          subtitle="Overwrite a file, then remove it.")
        card.grid(row=1, column=1, sticky="nsew", padx=(8, 0))
        card.columnconfigure(0, weight=1)
        row = card.body_row

        ttk.Label(
            card,
            text="This reliably destroys data only on traditional hard disks. On "
                 "SSDs, USB sticks and SD cards, wear levelling keeps the original "
                 "bytes somewhere software cannot reach. The dependable approach is "
                 "to encrypt first, so a leftover copy is useless.",
            style="CardWarning.TLabel", wraplength=400, justify="left",
        ).grid(row=row, column=0, sticky="w")

        ttk.Button(card, text="Choose files\u2026", style="Danger.TButton",
                   command=self._shred).grid(row=row + 1, column=0, sticky="w",
                                             pady=(12, 0))
        self.shred_note = ttk.Label(card, text="", style="CardMuted.TLabel",
                                    wraplength=400, justify="left")
        self.shred_note.grid(row=row + 2, column=0, sticky="w", pady=(10, 0))

    def _shred(self) -> None:
        paths = filedialog.askopenfilenames(parent=self, title="Securely delete")
        if not paths:
            return
        if not messagebox.askyesno(
            "Delete permanently",
            f"Overwrite and delete {len(paths)} file(s)?\n\nThere is no undo and "
            f"they do not go to the Recycle Bin.", parent=self, default="no"):
            return

        def work(progress, **_kwargs):
            results = []
            for path in paths:
                try:
                    results.append(shred.secure_delete(path))
                except OSError as exc:
                    results.append(exc)
            return results

        def done(results):
            good = sum(1 for r in results if isinstance(r, shred.ShredResult) and r)
            self.shred_note.configure(
                text=f"Deleted {good} of {len(paths)} file(s).",
                style="CardSuccess.TLabel" if good == len(paths)
                else "CardWarning.TLabel")
            self.app.set_status(f"Securely deleted {good} file(s).")

        def failed(exc) -> None:
            self.shred_note.configure(text=describe_error(exc),
                                      style="CardDanger.TLabel")

        self.runner.run(work, on_done=done, on_error=failed)


# --------------------------------------------------------------------------
# Account
# --------------------------------------------------------------------------

class AccountTab(ttk.Frame):
    """Account settings, activity history and the honest caveats."""

    def __init__(self, master, app):
        super().__init__(master, padding=16)
        self.app = app
        self.session: Session = app.session
        self.runner = TaskRunner(self)
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=1)
        self.rowconfigure(1, weight=1)
        self._build()
        self.refresh()

    def _build(self) -> None:
        card = theme.Card(self, title="Account")
        card.grid(row=0, column=0, sticky="nsew", padx=(0, 8), pady=(0, 12))
        card.columnconfigure(0, weight=1)
        row = card.body_row

        self.info = ttk.Label(card, text="", style="CardMuted.TLabel",
                              justify="left", wraplength=400)
        self.info.grid(row=row, column=0, sticky="w")

        buttons = ttk.Frame(card, style="Card.TFrame")
        buttons.grid(row=row + 1, column=0, sticky="w", pady=(14, 0))
        ttk.Button(buttons, text="Change password",
                   command=self._change_password).grid(row=0, column=0, padx=(0, 6))
        ttk.Button(buttons, text="New recovery key",
                   command=self._new_recovery).grid(row=0, column=1, padx=(0, 6))
        ttk.Button(buttons, text="Sign out", command=self.app.sign_out).grid(
            row=0, column=2)

        lock = ttk.Frame(card, style="Card.TFrame")
        lock.grid(row=row + 2, column=0, sticky="w", pady=(14, 0))
        ttk.Label(lock, text="Lock automatically after",
                  style="CardMuted.TLabel").grid(row=0, column=0, padx=(0, 8))
        self.idle_minutes = tk.StringVar(
            value=str(self.session.setting("auto_lock_minutes", 15)))
        box = ttk.Combobox(lock, textvariable=self.idle_minutes, state="readonly",
                           width=10, values=("5", "15", "30", "60", "never"))
        box.grid(row=0, column=1)
        box.bind("<<ComboboxSelected>>", lambda _e: self._save_idle())

        hw = ttk.Frame(card, style="Card.TFrame")
        hw.grid(row=row + 3, column=0, sticky="w", pady=(14, 0))
        self.hw_status = ttk.Label(hw, text="", style="CardMuted.TLabel",
                                   justify="left", wraplength=400)
        self.hw_status.grid(row=0, column=0, sticky="w")
        self.hw_button = ttk.Button(hw, text="Bind to this machine",
                                    command=self._toggle_hardware)
        self.hw_button.grid(row=1, column=0, sticky="w", pady=(6, 0))

        # Activity
        history = theme.Card(self, title="Activity",
                             subtitle="Kept inside your encrypted vault.")
        history.grid(row=0, column=1, rowspan=2, sticky="nsew", padx=(8, 0))
        history.columnconfigure(0, weight=1)
        history.rowconfigure(history.body_row, weight=1)
        box, self.history_text = theme.with_scrollbar(
            history, lambda parent: theme.text_area(parent, height=16, mono=False))
        box.grid(row=history.body_row, column=0, sticky="nsew")

        # About
        about = theme.Card(self, title="How this protects you, and how it does not")
        about.grid(row=1, column=0, sticky="nsew", padx=(0, 8))
        about.columnconfigure(0, weight=1)
        text = theme.text_area(about, height=14, mono=False)
        text.grid(row=about.body_row, column=0, sticky="nsew")
        text.insert("1.0", ABOUT_TEXT)
        text.configure(state="disabled")
        about.rowconfigure(about.body_row, weight=1)

    def refresh(self) -> None:
        account = self.session.account
        self.info.configure(
            text=(f"Signed in as {account.username}\n"
                  f"Created {account.created[:10] or 'unknown'}\n"
                  f"Last sign-in {account.last_login[:16].replace('T', ' ') or '—'}\n"
                  f"Recovery key: {'set' if account.has_recovery_key else 'NOT SET'}\n"
                  f"Keys {len(self.session.keys())} · "
                  f"Identities {len(self.session.identities())} · "
                  f"Contacts {len(self.session.contacts())}\n"
                  f"Key in memory: {self._memory_summary()}"))
        self.history_text.configure(state="normal")
        self.history_text.delete("1.0", "end")
        for entry in reversed(self.session.history()):
            stamp = entry.get("at", "")[:16].replace("T", " ")
            self.history_text.insert("end", f"{stamp}  {entry.get('what', '')}\n")
        self.history_text.configure(state="disabled")
        self._refresh_hardware()

    def _refresh_hardware(self) -> None:
        report = hardware.hardware_report()
        if self.session.is_hardware_bound:
            info = self.session.hardware_info or {}
            kind = ("this machine's TPM" if info.get("provider") == "tpm"
                    else "this machine (software)")
            self.hw_status.configure(
                text=(f"Bound to {kind}. A copy of this account's file cannot "
                      f"be opened by password on any other computer. The "
                      f"recovery key still works anywhere."))
            self.hw_button.configure(text="Remove machine binding")
        elif report["best"] == "none":
            self.hw_status.configure(
                text="This machine offers no hardware binding.")
            self.hw_button.configure(text="Bind to this machine",
                                     state="disabled")
            return
        else:
            self.hw_status.configure(
                text=(f"Not bound to this machine. Binding ({report['detail']}) "
                      f"makes a stolen copy of this account useless anywhere "
                      f"else — the password alone would no longer open it off "
                      f"this computer."))
            self.hw_button.configure(text="Bind to this machine")
        self.hw_button.configure(state="normal")

    def _toggle_hardware(self) -> None:
        bound = self.session.is_hardware_bound
        if not bound and not self.session.account.has_recovery_key:
            messagebox.showwarning(
                "Recovery key needed first",
                "Set a recovery key before binding to this machine. If the TPM "
                "is ever cleared or the machine dies, the recovery key is the "
                "only way back into this account.", parent=self)
            return
        if bound and not messagebox.askyesno(
                "Remove binding",
                "The account will open by password on any machine again. "
                "Continue?", parent=self):
            return
        password = ask_text(self.winfo_toplevel(), "Confirm password",
                            "Enter your password to change hardware binding:",
                            secret=True)
        if not password:
            return
        try:
            if bound:
                self.session.disable_hardware_binding(password)
                self.app.set_status("Hardware binding removed.")
            else:
                provider = self.session.enable_hardware_binding(password)
                self.app.set_status(f"Bound to this machine ({provider}).")
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Hardware binding", describe_error(exc),
                                 parent=self)
        self.refresh()

    @staticmethod
    def _memory_summary() -> str:
        """One line on how well the key can be hidden in RAM on this machine."""
        report = secretmem.memory_protection_report()
        protection = ("encrypted while idle"
                      if report["idle_protection"] == "CryptProtectMemory"
                      else "masked while idle")
        paging = "not swappable" if report["page_locking"] else "CAN BE SWAPPED"
        return f"{protection}, {paging}"

    def _save_idle(self) -> None:
        raw = self.idle_minutes.get()
        self.session.set_setting("auto_lock_minutes",
                                 "never" if raw == "never" else int(raw))
        self.app.set_status(f"Auto-lock set to {raw}"
                            f"{'' if raw == 'never' else ' minutes'}.")

    def _change_password(self) -> None:
        current = ask_text(self.winfo_toplevel(), "Current password",
                           "Enter your current password:", secret=True)
        if not current:
            return
        try:
            self.session.account.unlock(current).lock()
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Wrong password", describe_error(exc), parent=self)
            return

        fresh = ask_text(self.winfo_toplevel(), "New password",
                         "Enter the new password:", secret=True)
        if not fresh:
            return
        again = ask_text(self.winfo_toplevel(), "Confirm",
                         "Enter it once more:", secret=True)
        if fresh != again:
            messagebox.showerror("No match", "The two entries differ.", parent=self)
            return
        try:
            check_password_policy(fresh)
            self.session.change_password(fresh)
        except VaultError as exc:
            messagebox.showerror("Could not change", str(exc), parent=self)
            return
        messagebox.showinfo(
            "Password changed",
            "Done. Your existing recovery key still works — generate a new one if "
            "you think the old one was exposed.", parent=self)
        self.refresh()

    def _new_recovery(self) -> None:
        if self.session.account.has_recovery_key and not messagebox.askyesno(
            "Replace recovery key",
            "This account already has a recovery key. Generating a new one makes "
            "the old one stop working.\n\nContinue?", parent=self):
            return
        key = self.session.create_recovery_key()
        dialog = RecoveryKeyDialog(self.winfo_toplevel(), key, self.session.username)
        self.wait_window(dialog)
        self.refresh()


ABOUT_TEXT = """\
WHAT IS USED

Data is encrypted with AES-256-GCM, ChaCha20-Poly1305, or both layered, each \
with its own key derived through HKDF. Passphrases are stretched with scrypt, \
which is memory-hard, so custom cracking hardware gains much less than it \
would against a plain hash.

Public-key mode combines X25519 with ML-KEM — the NIST post-quantum standard \
formerly called CRYSTALS-Kyber — and feeds both shared secrets into one HKDF. \
The result holds if either scheme holds. That is the same hybrid approach TLS \
1.3 deploys, and it hedges in both directions: X25519 covers a flaw in the much \
younger ML-KEM, and ML-KEM covers a future quantum computer breaking X25519. \
Signatures use ML-DSA (formerly CRYSTALS-Dilithium).

AES-256 is not replaced by a post-quantum cipher because it does not need to \
be. Quantum computers break RSA and elliptic curves through Shor's algorithm; \
symmetric ciphers only face Grover's algorithm, which costs a square root, \
leaving AES-256 with roughly a 128-bit margin. The quantum-vulnerable part is \
the key exchange, which is exactly where ML-KEM is used.

KEYS IN MEMORY

While you are signed in, your vault key is held encrypted, under a key \
Windows keeps outside this program's memory, and is decrypted only for the \
moment an operation needs it. Its pages are pinned so it cannot be written to \
the pagefile and recovered from the disk later. Everything derived along the \
way is overwritten rather than merely discarded. Run `cryptbox memory` to see \
what this machine supports.

This shrinks the window; it does not close it. A key must become readable to \
be used at all, so anything able to read this program's memory at a moment of \
its choosing — a debugger, a driver, malware already running as you — will \
get it. What it does mean is that for the hours CryptBox sits open doing \
nothing, there is no key sitting in memory to find.

MACHINE BINDING (OPTIONAL)

You can bind this account to this computer's TPM — a security chip separate \
from the main processor. Once bound, the account file is useless if copied to \
another machine: part of the key lives in the TPM and never leaves it, so an \
attacker who steals the file cannot grind your password against it offline on \
their own hardware. The password alone opens the vault only on this computer. \
The recovery key still works anywhere, which is why one is required before \
binding — if this machine's TPM is cleared, that key is the only way back in.

WHAT THIS DOES NOT PROTECT AGAINST

Malware on this computer. If something is reading your keystrokes or your \
memory, no amount of encryption downstream helps.

A weak passphrase. scrypt makes guessing expensive, not impossible. The \
strength meter's estimate is the honest floor.

Someone handing you the wrong public key. A fingerprint proves two people hold \
the same key, never whose key it is. Confirm fingerprints over a channel an \
attacker does not control.

Metadata. File sizes, timestamps and the fact that you encrypted something at \
all remain visible. Signed containers also reveal the signer's public key.

LOSING YOUR CREDENTIALS

There is no admin account, no master key and no backdoor. If the password and \
the recovery key are both lost, the vault cannot be opened by anyone, this \
program included. That is the property that makes it worth using, and it cuts \
both ways.

USE IT LAWFULLY

Encryption protects people — journalists, abuse survivors, ordinary people \
with private lives. Use it for your own data and data you are authorised to \
handle. Encrypting other people's data to extort them is a serious crime, and \
the rules on encrypted data differ by country.
"""
