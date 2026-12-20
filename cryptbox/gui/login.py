"""The sign-in and sign-up screen."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk
from typing import Callable, Optional

from .. import passwords
from ..vault import (
    AccountExists, AccountStore, AuthenticationError, BackupAvailable,
    NoSuchAccount,
    Session, VaultError, check_password_policy,
)
from . import theme
from .common import RecoveryKeyDialog, TaskRunner, describe_error

SIGN_IN = "sign-in"
SIGN_UP = "sign-up"
RECOVER = "recover"


class LoginFrame(ttk.Frame):
    """
    Sign in to an account, create one, or get back in with a recovery key.

    Authentication happens by decrypting the account's wrapped vault key, which
    takes scrypt a measurable fraction of a second.  That runs on a worker
    thread so the window keeps repainting instead of appearing to hang.
    """

    def __init__(self, master, store: AccountStore,
                 on_success: Callable[[Session], None]):
        super().__init__(master, padding=0)
        self.store = store
        self.on_success = on_success
        self.runner = TaskRunner(master)
        self.mode = SIGN_UP if not store.list_accounts() else SIGN_IN

        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self.confirm = tk.StringVar()
        self.recovery = tk.StringVar()
        self.make_recovery = tk.BooleanVar(value=True)

        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        self._build()
        self._render()

    # -- layout -----------------------------------------------------------
    def _build(self) -> None:
        centre = ttk.Frame(self)
        centre.grid(row=0, column=0)

        ttk.Label(centre, text="CryptBox", style="Title.TLabel").grid(
            row=0, column=0, sticky="w")
        self._tagline = ttk.Label(
            centre,
            text="Post-quantum encryption with a vault that only you can open.",
            style="Muted.TLabel")
        self._tagline.grid(row=1, column=0, sticky="w", pady=(2, 16))

        self.card = theme.Card(centre, title="")
        self.card.grid(row=2, column=0, sticky="ew")
        self.card.columnconfigure(0, weight=1)

        self._heading = ttk.Label(self.card, text="", style="CardTitle.TLabel")
        self._heading.grid(row=0, column=0, sticky="w")
        self._sub = ttk.Label(self.card, text="", style="CardMuted.TLabel",
                              wraplength=380, justify="left")
        self._sub.grid(row=1, column=0, sticky="w", pady=(3, 14))

        self._fields = ttk.Frame(self.card, style="Card.TFrame")
        self._fields.grid(row=2, column=0, sticky="ew")
        self._fields.columnconfigure(0, weight=1)

        self._status = ttk.Label(self.card, text="", style="CardDanger.TLabel",
                                 wraplength=380, justify="left")
        self._status.grid(row=3, column=0, sticky="w", pady=(10, 0))

        self._submit = ttk.Button(self.card, text="", style="Accent.TButton",
                                  command=self._submit_action)
        self._submit.grid(row=4, column=0, sticky="ew", pady=(14, 0))

        self._switch = ttk.Button(self.card, text="", style="Link.TButton",
                                  command=self._toggle_mode)
        self._switch.grid(row=5, column=0, pady=(10, 0))

        self._recover_link = ttk.Button(self.card, text="Use a recovery key instead",
                                        style="Link.TButton",
                                        command=lambda: self._set_mode(RECOVER))
        self._recover_link.grid(row=6, column=0)

        ttk.Label(
            centre,
            text="Accounts are stored on this computer only. There is no admin "
                 "account and no way to reset a forgotten password.",
            style="Muted.TLabel", wraplength=420, justify="center",
        ).grid(row=3, column=0, pady=(16, 0))

        # bind_all is global, so it must be undone when this frame goes away —
        # otherwise Enter keeps firing into a destroyed widget after sign-in.
        self.bind_all("<Return>", self._on_return)
        self.bind("<Destroy>", self._on_destroy)

    def _on_return(self, _event=None) -> None:
        if self.winfo_exists():
            self._submit_action()

    def _on_destroy(self, event) -> None:
        if event.widget is self:
            try:
                self.unbind_all("<Return>")
            except tk.TclError:
                pass

    def _clear_fields(self) -> None:
        for child in self._fields.winfo_children():
            child.destroy()

    def _render(self) -> None:
        self._clear_fields()
        self._status.configure(text="")
        accounts = self.store.list_accounts()

        if self.mode == SIGN_IN:
            self._heading.configure(text="Sign in")
            self._sub.configure(text="Your password decrypts this account's vault.")
            self._submit.configure(text="Sign in")
            self._switch.configure(text="Create a new account")
            self._recover_link.grid()

            ttk.Label(self._fields, text="Account",
                      style="CardMuted.TLabel").grid(row=0, column=0, sticky="w")
            picker = ttk.Combobox(self._fields, textvariable=self.username,
                                  values=accounts, state="readonly", width=34)
            picker.grid(row=1, column=0, sticky="ew", pady=(3, 10))
            if accounts and self.username.get() not in accounts:
                self.username.set(accounts[0])

            ttk.Label(self._fields, text="Password",
                      style="CardMuted.TLabel").grid(row=2, column=0, sticky="w")
            field = theme.PasswordEntry(self._fields, textvariable=self.password,
                                        width=34)
            field.grid(row=3, column=0, sticky="ew", pady=(3, 0))
            field.focus()

        elif self.mode == SIGN_UP:
            self._heading.configure(text="Create an account")
            self._sub.configure(
                text="Pick a password you will not forget. It is the only thing "
                     "that can open this vault, apart from the recovery key.")
            self._submit.configure(text="Create account")
            self._switch.configure(
                text="Sign in to an existing account" if accounts else "")
            self._recover_link.grid_remove()

            ttk.Label(self._fields, text="Username",
                      style="CardMuted.TLabel").grid(row=0, column=0, sticky="w")
            entry = ttk.Entry(self._fields, textvariable=self.username, width=36)
            entry.grid(row=1, column=0, sticky="ew", pady=(3, 10))
            entry.focus_set()

            ttk.Label(self._fields, text="Password",
                      style="CardMuted.TLabel").grid(row=2, column=0, sticky="w")
            theme.PasswordEntry(self._fields, textvariable=self.password,
                                width=34).grid(row=3, column=0, sticky="ew",
                                               pady=(3, 6))

            self._meter = theme.StrengthMeter(self._fields, width=380)
            self._meter.grid(row=4, column=0, sticky="ew", pady=(0, 4))

            suggest = ttk.Button(self._fields, text="Suggest a strong passphrase",
                                 style="Link.TButton", command=self._suggest)
            suggest.grid(row=5, column=0, sticky="w", pady=(0, 10))

            ttk.Label(self._fields, text="Confirm password",
                      style="CardMuted.TLabel").grid(row=6, column=0, sticky="w")
            theme.PasswordEntry(self._fields, textvariable=self.confirm,
                                width=34).grid(row=7, column=0, sticky="ew",
                                               pady=(3, 10))

            ttk.Checkbutton(self._fields,
                            text="Create a recovery key (strongly recommended)",
                            variable=self.make_recovery).grid(row=8, column=0,
                                                              sticky="w")
            self.password.trace_add("write", self._on_password_typed)
            self._on_password_typed()

        else:  # RECOVER
            self._heading.configure(text="Use a recovery key")
            self._sub.configure(
                text="Enter the recovery key you saved when the account was "
                     "created. You will be asked to set a new password.")
            self._submit.configure(text="Unlock")
            self._switch.configure(text="Back to sign in")
            self._recover_link.grid_remove()

            ttk.Label(self._fields, text="Account",
                      style="CardMuted.TLabel").grid(row=0, column=0, sticky="w")
            ttk.Combobox(self._fields, textvariable=self.username, values=accounts,
                         state="readonly", width=34).grid(row=1, column=0,
                                                          sticky="ew", pady=(3, 10))
            if accounts and self.username.get() not in accounts:
                self.username.set(accounts[0])

            ttk.Label(self._fields, text="Recovery key",
                      style="CardMuted.TLabel").grid(row=2, column=0, sticky="w")
            entry = ttk.Entry(self._fields, textvariable=self.recovery, width=36,
                              font=theme.MONO)
            entry.grid(row=3, column=0, sticky="ew", pady=(3, 0))
            entry.focus_set()

    # -- helpers ----------------------------------------------------------
    def _on_password_typed(self, *_args) -> None:
        if hasattr(self, "_meter") and self._meter.winfo_exists():
            self._meter.show(passwords.estimate(self.password.get()))

    def _suggest(self) -> None:
        phrase = passwords.generate_passphrase(5, capitalise=True)
        self.password.set(phrase)
        self.confirm.set(phrase)
        messagebox.showinfo(
            "Suggested passphrase",
            f"{phrase}\n\nFive random words — about "
            f"{passwords.passphrase_entropy(5):.0f} bits. Save it somewhere "
            f"before continuing; it has been filled into both fields.",
            parent=self)

    def _set_mode(self, mode: str) -> None:
        self.mode = mode
        self.password.set("")
        self.confirm.set("")
        self.recovery.set("")
        self._render()

    def _toggle_mode(self) -> None:
        if self.mode == SIGN_IN:
            self._set_mode(SIGN_UP)
        else:
            if not self.store.list_accounts():
                return
            self._set_mode(SIGN_IN)

    def _error(self, message: str) -> None:
        self._status.configure(text=message, style="CardDanger.TLabel")

    def _busy(self, busy: bool, label: str = "") -> None:
        self._submit.configure(state="disabled" if busy else "normal",
                               text=label or self._submit.cget("text"))

    # -- actions ----------------------------------------------------------
    def _submit_action(self) -> None:
        if self.runner.busy:
            return
        self._status.configure(text="")
        if self.mode == SIGN_IN:
            self._do_sign_in()
        elif self.mode == SIGN_UP:
            self._do_sign_up()
        else:
            self._do_recover()

    def _do_sign_in(self) -> None:
        name = self.username.get().strip()
        if not name:
            self._error("Choose an account.")
            return
        if not self.password.get():
            self._error("Enter your password.")
            return

        original = self._submit.cget("text")
        self._busy(True, "Unlocking\u2026")
        password = self.password.get()

        def work(*, use_backup=False, **_kwargs):
            return self.store.get(name, allow_backup=use_backup).unlock(password)

        def done(session):
            self._busy(False, original)
            self.password.set("")
            self._warn_if_from_backup(session)
            self.on_success(session)

        def failed(exc):
            self._busy(False, original)
            if isinstance(exc, BackupAvailable) and self._offer_backup(exc):
                self._busy(True, "Unlocking\u2026")
                self.runner.run(work, on_done=done, on_error=failed,
                                use_backup=True)
                return
            self.password.set("")
            self._error(describe_error(exc))

        self.runner.run(work, on_done=done, on_error=failed)

    def _offer_backup(self, exc: BackupAvailable) -> bool:
        """
        Ask whether to run from the backup copy, and return the answer.

        This runs on the UI thread, where asking is possible — which is the
        whole reason the vault layer refuses to decide for itself. Loading a
        backup undoes everything done since it was written, so the dialog says
        so plainly and defaults to no.
        """
        return messagebox.askyesno(
            "Account file damaged",
            f"{exc}\n\nUse the backup copy?",
            default=messagebox.NO, icon=messagebox.WARNING, parent=self)

    def _warn_if_from_backup(self, session: Session) -> None:
        """
        Say so when the vault came from its backup.

        A backup is an older copy, so changes since then have reverted. Doing
        this quietly would let someone believe a password they changed is
        still changed when it is not.
        """
        warning = session.account.backup_warning
        if warning:
            messagebox.showwarning("Recovered from backup", warning, parent=self)

    def _do_sign_up(self) -> None:
        name = self.username.get().strip()
        password = self.password.get()

        if not name:
            self._error("Choose a username.")
            return
        if password != self.confirm.get():
            self._error("The two passwords do not match.")
            return
        try:
            check_password_policy(password)
        except VaultError as exc:
            self._error(str(exc))
            return

        strength = passwords.estimate(password)
        if strength.score <= 1:
            if not messagebox.askyesno(
                "Weak password",
                f"That password is rated {strength.label.lower()} "
                f"({strength.bits:.0f} bits).\n\n{strength.advice}\n\n"
                f"Nothing can recover this vault if it is guessed. Use it anyway?",
                parent=self, default="no",
            ):
                return

        original = self._submit.cget("text")
        self._busy(True, "Creating\u2026")
        wants_recovery = self.make_recovery.get()

        def work(**_kwargs):
            return self.store.create(name, password, with_recovery_key=wants_recovery)

        def done(result):
            session, recovery_key = result
            self._busy(False, original)
            self.password.set("")
            self.confirm.set("")
            if recovery_key:
                dialog = RecoveryKeyDialog(self.winfo_toplevel(), recovery_key,
                                           session.username)
                self.wait_window(dialog)
            self.on_success(session)

        def failed(exc):
            self._busy(False, original)
            self._error(describe_error(exc))

        self.runner.run(work, on_done=done, on_error=failed)

    def _do_recover(self) -> None:
        name = self.username.get().strip()
        key = self.recovery.get().strip()
        if not name:
            self._error("Choose an account.")
            return
        if not key:
            self._error("Enter the recovery key.")
            return

        original = self._submit.cget("text")
        self._busy(True, "Unlocking\u2026")

        def work(*, use_backup=False, **_kwargs):
            return self.store.get(
                name, allow_backup=use_backup).unlock_with_recovery_key(key)

        def done(session):
            self._busy(False, original)
            self.recovery.set("")
            self._warn_if_from_backup(session)
            messagebox.showinfo(
                "Recovered",
                "The vault is open. Set a new password now in Settings — the "
                "old one still works until you do.",
                parent=self)
            self.on_success(session)

        def failed(exc):
            self._busy(False, original)
            if isinstance(exc, BackupAvailable) and self._offer_backup(exc):
                self._busy(True, "Unlocking\u2026")
                self.runner.run(work, on_done=done, on_error=failed,
                                use_backup=True)
                return
            self._error(describe_error(exc))

        self.runner.run(work, on_done=done, on_error=failed)
