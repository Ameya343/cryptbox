"""The Text and Files tabs: the parts that actually encrypt things."""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Optional

from .. import core, pqc, shred
from ..vault import Session
from . import theme
from .common import (
    CredentialPanel, TaskRunner, copy_to_clipboard, describe_error,
    peek_header_bytes,
)

ENCRYPT = "encrypt"
DECRYPT = "decrypt"


class ModeSwitch(ttk.Frame):
    """Two buttons acting as a segmented Encrypt / Decrypt control."""

    def __init__(self, master, variable: tk.StringVar, command):
        super().__init__(master)
        self.variable = variable
        self.command = command
        self._buttons: dict[str, ttk.Button] = {}
        for index, (label, value) in enumerate((("Encrypt", ENCRYPT),
                                                ("Decrypt", DECRYPT))):
            button = ttk.Button(self, text=label, width=12,
                                command=lambda v=value: self._pick(v))
            button.grid(row=0, column=index, padx=(0, 6))
            self._buttons[value] = button
        self._paint()

    def _pick(self, value: str) -> None:
        self.variable.set(value)
        self._paint()
        self.command()

    def _paint(self) -> None:
        for value, button in self._buttons.items():
            button.configure(style="Accent.TButton"
                             if value == self.variable.get() else "TButton")


class OptionsRow(ttk.Frame):
    """Cipher-suite choice and optional signing identity."""

    def __init__(self, master, session: Session):
        super().__init__(master, style="Card.TFrame")
        self.session = session
        self.suite = tk.StringVar(value=core.DEFAULT_SUITE)
        self.signer = tk.StringVar(value="Do not sign")

        ttk.Label(self, text="Cipher", style="CardMuted.TLabel").grid(
            row=0, column=0, sticky="w")
        self._suite_box = ttk.Combobox(
            self, textvariable=self.suite, state="readonly", width=20,
            values=list(core.SUITES))
        self._suite_box.grid(row=1, column=0, sticky="w", padx=(0, 16))
        self._suite_box.bind("<<ComboboxSelected>>", lambda _e: self._describe())

        ttk.Label(self, text="Sign with", style="CardMuted.TLabel").grid(
            row=0, column=1, sticky="w")
        self._signer_box = ttk.Combobox(self, textvariable=self.signer,
                                        state="readonly", width=22)
        self._signer_box.grid(row=1, column=1, sticky="w")

        self._note = ttk.Label(self, text="", style="CardMuted.TLabel",
                               wraplength=620, justify="left")
        self._note.grid(row=2, column=0, columnspan=2, sticky="w", pady=(8, 0))

        self.refresh()
        self._describe()

    def refresh(self) -> None:
        names = ["Do not sign"] + self.session.identity_names()
        self._signer_box.configure(values=names)
        if self.signer.get() not in names:
            self.signer.set("Do not sign")

    def _describe(self) -> None:
        self._note.configure(text=core.SUITES[self.suite.get()].summary)

    def kwargs(self) -> dict:
        result = {"suite": self.suite.get()}
        chosen = self.signer.get()
        if chosen and chosen != "Do not sign":
            result["signer"] = self.session.get_identity(chosen)
        return result


# --------------------------------------------------------------------------
# Text
# --------------------------------------------------------------------------

class TextTab(ttk.Frame):
    """Encrypt and decrypt short messages that can be pasted anywhere."""

    def __init__(self, master, app):
        super().__init__(master, padding=16)
        self.app = app
        self.session: Session = app.session
        self.runner = TaskRunner(self)
        self.mode = tk.StringVar(value=ENCRYPT)

        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)   # message box
        self.rowconfigure(6, weight=1)   # result box
        self._build()
        self._switch()

    def _build(self) -> None:
        header = ttk.Frame(self)
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(1, weight=1)
        ModeSwitch(header, self.mode, self._switch).grid(row=0, column=0, sticky="w")
        self._hint = ttk.Label(header, text="", style="Muted.TLabel")
        self._hint.grid(row=0, column=1, sticky="e")

        ttk.Label(self, text="Message", style="Muted.TLabel").grid(
            row=1, column=0, sticky="w", pady=(14, 4))
        box, self.input = theme.with_scrollbar(
            self, lambda parent: theme.text_area(parent, height=7))
        box.grid(row=2, column=0, sticky="nsew")

        self.options_card = theme.Card(self)
        self.options_card.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        self.options_card.columnconfigure(0, weight=1)

        self.encrypt_panel = CredentialPanel(self.options_card, self.session, "encrypt")
        self.decrypt_panel = CredentialPanel(self.options_card, self.session, "decrypt")
        self.options = OptionsRow(self.options_card, self.session)

        buttons = ttk.Frame(self.options_card, style="Card.TFrame")
        buttons.grid(row=20, column=0, sticky="ew", pady=(14, 0))
        buttons.columnconfigure(0, weight=1)
        self.action = ttk.Button(buttons, text="Encrypt", style="Accent.TButton",
                                 command=self._go)
        self.action.grid(row=0, column=1, padx=(8, 0))
        ttk.Button(buttons, text="Clear", command=self._clear).grid(row=0, column=2,
                                                                     padx=(8, 0))
        self.status = ttk.Label(buttons, text="", style="CardMuted.TLabel",
                                wraplength=430, justify="left")
        self.status.grid(row=0, column=0, sticky="w")

        out_row = ttk.Frame(self)
        out_row.grid(row=5, column=0, sticky="ew", pady=(14, 4))
        out_row.columnconfigure(0, weight=1)
        ttk.Label(out_row, text="Result", style="Muted.TLabel").grid(row=0, column=0,
                                                                     sticky="w")
        ttk.Button(out_row, text="Copy", command=self._copy).grid(row=0, column=1,
                                                                   padx=(0, 6))
        ttk.Button(out_row, text="Save\u2026", command=self._save).grid(row=0, column=2)

        box2, self.output = theme.with_scrollbar(
            self, lambda parent: theme.text_area(parent, height=7))
        box2.grid(row=6, column=0, sticky="nsew")

    def refresh(self) -> None:
        self.encrypt_panel.refresh()
        self.decrypt_panel.refresh()
        self.options.refresh()

    def _switch(self) -> None:
        encrypting = self.mode.get() == ENCRYPT
        self.encrypt_panel.grid_forget()
        self.decrypt_panel.grid_forget()
        self.options.grid_forget()

        panel = self.encrypt_panel if encrypting else self.decrypt_panel
        panel.grid(row=0, column=0, sticky="ew")
        if encrypting:
            self.options.grid(row=10, column=0, sticky="ew", pady=(14, 0))

        self.action.configure(text="Encrypt" if encrypting else "Decrypt")
        self._hint.configure(
            text="Produces a block you can paste into email or chat."
            if encrypting else "Paste a CRYPTBOX MESSAGE block below.")
        self.status.configure(text="", style="CardMuted.TLabel")
        panel.focus_input()

    def _clear(self) -> None:
        self.input.delete("1.0", "end")
        self.output.delete("1.0", "end")
        self.status.configure(text="", style="CardMuted.TLabel")

    def _copy(self) -> None:
        text = self.output.get("1.0", "end").strip()
        if not text:
            return
        copy_to_clipboard(self, text)
        self.status.configure(text="Copied. The clipboard clears in 60 seconds.",
                              style="CardSuccess.TLabel")

    def _save(self) -> None:
        text = self.output.get("1.0", "end").strip()
        if not text:
            return
        path = filedialog.asksaveasfilename(
            parent=self, title="Save result",
            defaultextension=".txt",
            filetypes=[("Text file", "*.txt"), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
            self.status.configure(text=f"Saved to {os.path.basename(path)}",
                                  style="CardSuccess.TLabel")
        except OSError as exc:
            messagebox.showerror("Could not save", describe_error(exc), parent=self)

    def _go(self) -> None:
        if self.runner.busy:
            return
        message = self.input.get("1.0", "end").strip()
        if not message:
            self.status.configure(text="Type or paste something first.",
                                  style="CardWarning.TLabel")
            return

        encrypting = self.mode.get() == ENCRYPT
        panel = self.encrypt_panel if encrypting else self.decrypt_panel

        try:
            arguments = panel.kwargs()
            if encrypting:
                arguments.update(self.options.kwargs())
            else:
                # Check the container really wants what the user selected.
                header = peek_header_bytes(core.dearmor(message))
                self._check_match(header, arguments)
        except core.CryptBoxError as exc:
            self.status.configure(text=str(exc), style="CardDanger.TLabel")
            return

        self.action.configure(state="disabled")
        self.status.configure(text="Working\u2026", style="CardMuted.TLabel")

        def work(**_kwargs):
            if encrypting:
                return core.encrypt_text(message, **arguments), None
            text = core.decrypt_text(message, **arguments)
            header = peek_header_bytes(core.dearmor(message))
            return text, header

        def done(result):
            text, header = result
            self.action.configure(state="normal")
            self.output.delete("1.0", "end")
            self.output.insert("1.0", text)
            if encrypting:
                self.session.note("Encrypted a message")
                self.status.configure(
                    text="Encrypted. Copy the whole block, BEGIN and END lines "
                         "included.", style="CardSuccess.TLabel")
            else:
                note = "Decrypted."
                signer = self._signer_note(message, arguments)
                self.status.configure(text=note + signer,
                                      style="CardSuccess.TLabel")
            self.app.set_status("Done.")

        def failed(exc):
            self.action.configure(state="normal")
            self.status.configure(text=describe_error(exc), style="CardDanger.TLabel")

        self.runner.run(work, on_done=done, on_error=failed)

    def _check_match(self, header: core.Header, arguments: dict) -> None:
        if header.uses_passphrase and "passphrase" not in arguments:
            raise core.CryptBoxError(
                "This message is passphrase-protected. Switch to Passphrase.")
        if header.uses_raw_key and "key" not in arguments:
            raise core.CryptBoxError(
                "This message is protected by a shared key. Switch to Vault key.")
        if header.uses_kem and "identity" not in arguments:
            raise core.CryptBoxError(
                "This message was encrypted to a public key. Switch to My identity.")

    def _signer_note(self, message: str, arguments: dict) -> str:
        """Re-read the container to report who signed it, if anyone."""
        try:
            import io
            blob = core.dearmor(message)
            header = core.decrypt_stream(io.BytesIO(blob), None, **arguments)
        except Exception:  # noqa: BLE001 - the decrypt already succeeded
            return ""
        if not header.is_signed or header.signer is None:
            return " This message is not signed, so its origin is unverified."
        info = header.signer
        for contact in self.session.contacts():
            if info.matches(contact):
                return (f" Signature verified: {contact.name} "
                        f"({contact.fingerprint}).")
        return (f" Signed by '{info.name}' ({info.key_id}), who is not in your "
                f"contacts — the signature is valid but the identity is unverified.")


# --------------------------------------------------------------------------
# Files
# --------------------------------------------------------------------------

class FilesTab(ttk.Frame):
    """Encrypt and decrypt files, one or many, with progress."""

    def __init__(self, master, app):
        super().__init__(master, padding=16)
        self.app = app
        self.session: Session = app.session
        self.runner = TaskRunner(self)
        self.mode = tk.StringVar(value=ENCRYPT)
        self.paths: list[str] = []
        self.output_dir = tk.StringVar(value="")
        self.shred_originals = tk.BooleanVar(value=False)

        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)
        self._build()
        self._switch()

    def _build(self) -> None:
        header = ttk.Frame(self)
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(1, weight=1)
        ModeSwitch(header, self.mode, self._switch).grid(row=0, column=0, sticky="w")

        bar = ttk.Frame(self)
        bar.grid(row=1, column=0, sticky="ew", pady=(14, 6))
        ttk.Button(bar, text="Add files\u2026", command=self._add_files).grid(
            row=0, column=0, padx=(0, 6))
        ttk.Button(bar, text="Add folder\u2026", command=self._add_folder).grid(
            row=0, column=1, padx=(0, 6))
        ttk.Button(bar, text="Remove", command=self._remove).grid(row=0, column=2,
                                                                   padx=(0, 6))
        ttk.Button(bar, text="Clear", command=self._clear_list).grid(row=0, column=3)
        self.count = ttk.Label(bar, text="No files selected", style="Muted.TLabel")
        self.count.grid(row=0, column=4, padx=(14, 0))

        columns = ("size", "state")
        self.tree = ttk.Treeview(self, columns=columns, show="tree headings",
                                 selectmode="extended", height=8)
        self.tree.heading("#0", text="File")
        self.tree.heading("size", text="Size")
        self.tree.heading("state", text="Status")
        self.tree.column("#0", width=380, anchor="w")
        self.tree.column("size", width=90, anchor="e")
        self.tree.column("state", width=200, anchor="w")
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.grid(row=2, column=0, sticky="nsew")
        scroll.grid(row=2, column=1, sticky="ns")
        self.tree.tag_configure("ok", foreground=theme.SUCCESS)
        self.tree.tag_configure("bad", foreground=theme.DANGER)
        self.tree.tag_configure("busy", foreground=theme.ACCENT)

        card = theme.Card(self)
        card.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        card.columnconfigure(0, weight=1)
        self.card = card

        self.encrypt_panel = CredentialPanel(card, self.session, "encrypt")
        self.decrypt_panel = CredentialPanel(card, self.session, "decrypt")
        self.options = OptionsRow(card, self.session)

        dest = ttk.Frame(card, style="Card.TFrame")
        dest.grid(row=12, column=0, sticky="ew", pady=(14, 0))
        dest.columnconfigure(1, weight=1)
        ttk.Label(dest, text="Save to", style="CardMuted.TLabel").grid(row=0, column=0,
                                                                        padx=(0, 8))
        ttk.Entry(dest, textvariable=self.output_dir).grid(row=0, column=1, sticky="ew")
        ttk.Button(dest, text="Browse\u2026", command=self._pick_output).grid(
            row=0, column=2, padx=(6, 0))
        ttk.Label(dest, text="Leave empty to write next to each source file.",
                  style="CardMuted.TLabel").grid(row=1, column=0, columnspan=3,
                                                  sticky="w", pady=(4, 0))

        self.shred_check = ttk.Checkbutton(
            card, text="Securely delete the originals after encrypting",
            variable=self.shred_originals, command=self._warn_shred)
        self.shred_check.grid(row=13, column=0, sticky="w", pady=(10, 0))

        actions = ttk.Frame(card, style="Card.TFrame")
        actions.grid(row=20, column=0, sticky="ew", pady=(14, 0))
        actions.columnconfigure(0, weight=1)
        self.status = ttk.Label(actions, text="", style="CardMuted.TLabel",
                                wraplength=400, justify="left")
        self.status.grid(row=0, column=0, sticky="w")
        self.verify_button = ttk.Button(actions, text="Verify only",
                                        command=lambda: self._go(verify=True))
        self.verify_button.grid(row=0, column=1, padx=(8, 0))
        self.action = ttk.Button(actions, text="Encrypt", style="Accent.TButton",
                                 command=self._go)
        self.action.grid(row=0, column=2, padx=(8, 0))
        self.cancel_button = ttk.Button(actions, text="Stop",
                                        command=self.runner.cancel, state="disabled")
        self.cancel_button.grid(row=0, column=3, padx=(8, 0))

        self.progress = ttk.Progressbar(card, mode="determinate", maximum=1000)
        self.progress.grid(row=21, column=0, sticky="ew", pady=(12, 0))

    def refresh(self) -> None:
        self.encrypt_panel.refresh()
        self.decrypt_panel.refresh()
        self.options.refresh()

    def _switch(self) -> None:
        encrypting = self.mode.get() == ENCRYPT
        for widget in (self.encrypt_panel, self.decrypt_panel, self.options):
            widget.grid_forget()
        (self.encrypt_panel if encrypting else self.decrypt_panel).grid(
            row=0, column=0, sticky="ew")
        if encrypting:
            self.options.grid(row=10, column=0, sticky="ew", pady=(14, 0))
            self.shred_check.grid()
            self.verify_button.grid_remove()
        else:
            self.shred_check.grid_remove()
            self.verify_button.grid()
        self.action.configure(text="Encrypt" if encrypting else "Decrypt")

    # -- file list --------------------------------------------------------
    def _add(self, paths) -> None:
        added = 0
        for path in paths:
            path = os.path.abspath(path)
            if os.path.isfile(path) and path not in self.paths:
                self.paths.append(path)
                added += 1
        self._repopulate()
        if added:
            self.status.configure(text=f"Added {added} file(s).",
                                  style="CardMuted.TLabel")

    def _add_files(self) -> None:
        chosen = filedialog.askopenfilenames(parent=self, title="Select files")
        if chosen:
            self._add(chosen)

    def _add_folder(self) -> None:
        folder = filedialog.askdirectory(parent=self, title="Select a folder")
        if not folder:
            return
        found = []
        for root, _dirs, names in os.walk(folder):
            for name in names:
                found.append(os.path.join(root, name))
        if len(found) > 500 and not messagebox.askyesno(
            "Large folder",
            f"That folder holds {len(found)} files. Add them all?", parent=self):
            return
        self._add(found)

    def _remove(self) -> None:
        for item in self.tree.selection():
            index = int(item)
            if 0 <= index < len(self.paths):
                self.paths[index] = None  # type: ignore[call-overload]
        self.paths = [p for p in self.paths if p]
        self._repopulate()

    def _clear_list(self) -> None:
        self.paths.clear()
        self._repopulate()

    def _repopulate(self) -> None:
        self.tree.delete(*self.tree.get_children())
        total = 0
        for index, path in enumerate(self.paths):
            try:
                size = os.path.getsize(path)
            except OSError:
                size = 0
            total += size
            self.tree.insert("", "end", iid=str(index), text=os.path.basename(path),
                             values=(shred.format_size(size), ""))
        self.count.configure(
            text="No files selected" if not self.paths else
            f"{len(self.paths)} file(s), {shred.format_size(total)}")

    def _pick_output(self) -> None:
        folder = filedialog.askdirectory(parent=self, title="Save results to")
        if folder:
            self.output_dir.set(folder)

    def _warn_shred(self) -> None:
        if not self.shred_originals.get():
            return
        messagebox.showwarning(
            "About secure deletion",
            "Overwriting reliably destroys data only on traditional hard disks.\n\n"
            "On SSDs, USB sticks and SD cards, wear levelling means the original "
            "bytes usually survive somewhere the software cannot reach. The same "
            "goes for copy-on-write filesystems, backups and cloud sync.\n\n"
            "Originals are only deleted after their encrypted copy is written and "
            "verified.",
            parent=self)

    def _target_for(self, path: str, encrypting: bool) -> str:
        folder = self.output_dir.get().strip() or os.path.dirname(path)
        name = os.path.basename(path)
        if encrypting:
            target = os.path.join(folder, name + core.ENCRYPTED_SUFFIX)
        else:
            base = name[:-len(core.ENCRYPTED_SUFFIX)] \
                if name.endswith(core.ENCRYPTED_SUFFIX) else name + ".decrypted"
            target = os.path.join(folder, base)
        # Never silently overwrite: find a free name instead.
        if os.path.exists(target):
            stem, extension = os.path.splitext(target)
            counter = 1
            while os.path.exists(f"{stem} ({counter}){extension}"):
                counter += 1
            target = f"{stem} ({counter}){extension}"
        return target

    # -- the work ---------------------------------------------------------
    def _go(self, verify: bool = False) -> None:
        if self.runner.busy or not self.paths:
            if not self.paths:
                self.status.configure(text="Add some files first.",
                                      style="CardWarning.TLabel")
            return

        encrypting = self.mode.get() == ENCRYPT and not verify
        panel = self.encrypt_panel if self.mode.get() == ENCRYPT else self.decrypt_panel
        try:
            arguments = panel.kwargs()
            if encrypting:
                arguments.update(self.options.kwargs())
        except core.CryptBoxError as exc:
            self.status.configure(text=str(exc), style="CardDanger.TLabel")
            return

        paths = list(self.paths)
        destroy_originals = encrypting and self.shred_originals.get()
        if destroy_originals and not messagebox.askyesno(
            "Delete originals?",
            f"{len(paths)} original file(s) will be overwritten and deleted after "
            f"encryption.\n\nIf you lose the passphrase or key, the data is gone "
            f"permanently. Continue?", parent=self, default="no"):
            return

        self.action.configure(state="disabled")
        self.verify_button.configure(state="disabled")
        self.cancel_button.configure(state="normal")
        self.progress.configure(value=0)
        total_bytes = sum(os.path.getsize(p) for p in paths if os.path.exists(p))

        def work(progress, status, cancelled, **_kwargs):
            results = []
            done_bytes = 0
            for index, path in enumerate(paths):
                if cancelled():
                    break
                status(f"{index}:busy:")
                size = os.path.getsize(path) if os.path.exists(path) else 0

                def report(done, _total, base=done_bytes):
                    progress(base + done, total_bytes or 1)

                try:
                    if verify:
                        header = core.verify_file(path, progress=report, **arguments)
                        note = "Verified \u2014 " + header.describe()
                        if header.is_signed and header.signer is not None:
                            note += f"; signed by '{header.signer.name}'"
                        results.append((index, True, note))
                    elif encrypting:
                        target = self._target_for(path, True)
                        core.encrypt_file(path, target, progress=report,
                                          cancelled=cancelled, **arguments)
                        note = f"\u2192 {os.path.basename(target)}"
                        if destroy_originals:
                            outcome = shred.secure_delete(path)
                            note += "; original shredded" if outcome.removed \
                                else f"; {outcome.note}"
                        results.append((index, True, note))
                    else:
                        target = self._target_for(path, False)
                        header = core.decrypt_file(path, target, progress=report,
                                                   cancelled=cancelled, **arguments)
                        note = f"\u2192 {os.path.basename(target)}"
                        if header.is_signed and header.signer is not None:
                            note += f"; signed by '{header.signer.name}'"
                        results.append((index, True, note))
                except BaseException as exc:  # noqa: BLE001 - reported per file
                    results.append((index, False, describe_error(exc)))
                done_bytes += size
                progress(done_bytes, total_bytes or 1)
            return results

        def on_status(message: str) -> None:
            index, state, _ = message.split(":", 2)
            self.tree.set(index, "state", "Working\u2026")
            self.tree.item(index, tags=("busy",))

        def on_progress(done: int, total: int) -> None:
            self.progress.configure(value=int(1000 * done / max(total, 1)))

        def on_done(results) -> None:
            self._finish()
            good = sum(1 for _, ok, _ in results if ok)
            for index, ok, note in results:
                self.tree.set(str(index), "state", note)
                self.tree.item(str(index), tags=("ok" if ok else "bad",))
            verb = "Verified" if verify else ("Encrypted" if encrypting else "Decrypted")
            failed = len(results) - good
            summary = f"{verb} {good} of {len(paths)} file(s)."
            if failed:
                summary += f" {failed} failed \u2014 see the list."
            if len(results) < len(paths):
                summary += " Stopped early."
            self.status.configure(
                text=summary,
                style="CardSuccess.TLabel" if not failed else "CardWarning.TLabel")
            self.session.note(f"{verb} {good} file(s)")
            self.app.set_status(summary)

        def on_error(exc) -> None:
            self._finish()
            self.status.configure(text=describe_error(exc), style="CardDanger.TLabel")

        self.runner.run(work, on_done=on_done, on_error=on_error,
                        on_progress=on_progress, on_status=on_status)

    def _finish(self) -> None:
        self.action.configure(state="normal")
        self.verify_button.configure(state="normal")
        self.cancel_button.configure(state="disabled")
        self.progress.configure(value=0)
