"""Shared GUI plumbing: background tasks, credential selection, small dialogs."""

from __future__ import annotations

import io
import queue
import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any, Callable, Optional

from .. import core, passwords, pqc
from ..vault import Session
from . import theme


# --------------------------------------------------------------------------
# Background work
# --------------------------------------------------------------------------

class TaskRunner:
    """
    Runs slow work off the UI thread.

    tkinter is not thread-safe, so the worker never touches a widget.  It puts
    messages on a queue, and the UI thread drains that queue on a timer.  This
    is the only pattern that is actually safe here — calling ``after()`` from
    a worker thread happens to work on CPython but is not guaranteed.
    """

    def __init__(self, root: tk.Misc, interval_ms: int = 40):
        self._root = root
        self._queue: queue.Queue = queue.Queue()
        self._interval = interval_ms
        self._cancel = threading.Event()
        self._busy = False
        self._root.after(self._interval, self._drain)

    @property
    def busy(self) -> bool:
        return self._busy

    def cancel(self) -> None:
        self._cancel.set()

    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def run(
        self,
        work: Callable[..., Any],
        *,
        on_done: Optional[Callable[[Any], None]] = None,
        on_error: Optional[Callable[[BaseException], None]] = None,
        on_progress: Optional[Callable[[int, int], None]] = None,
        on_status: Optional[Callable[[str], None]] = None,
    ) -> None:
        if self._busy:
            raise RuntimeError("A task is already running.")
        self._busy = True
        self._cancel.clear()

        def report(done: int, total: int) -> None:
            self._queue.put(("progress", (done, total)))

        def status(message: str) -> None:
            self._queue.put(("status", message))

        def target() -> None:
            try:
                result = work(progress=report, status=status,
                              cancelled=self._cancel.is_set)
                self._queue.put(("done", result))
            except BaseException as exc:  # noqa: BLE001 - reported to the user
                self._queue.put(("error", exc))

        self._handlers = {
            "done": on_done, "error": on_error,
            "progress": on_progress, "status": on_status,
        }
        threading.Thread(target=target, daemon=True).start()

    def _drain(self) -> None:
        # Once the owning widget is gone, stop rescheduling: calling after()
        # on a destroyed widget raises, and nothing is left to deliver to.
        try:
            if not self._root.winfo_exists():
                return
        except tk.TclError:
            return

        try:
            while True:
                kind, payload = self._queue.get_nowait()
                handler = getattr(self, "_handlers", {}).get(kind)
                if kind in ("done", "error"):
                    self._busy = False
                if handler is None:
                    continue
                if kind == "progress":
                    handler(*payload)
                else:
                    handler(payload)
        except queue.Empty:
            pass
        finally:
            try:
                self._root.after(self._interval, self._drain)
            except tk.TclError:
                pass


def peek_header_bytes(blob: bytes) -> core.Header:
    """Parse a container header from an in-memory blob."""
    return core._parse_header(io.BytesIO(blob))


def describe_error(exc: BaseException) -> str:
    """A message worth showing a person."""
    if isinstance(exc, core.CryptBoxError):
        return str(exc)
    if isinstance(exc, FileNotFoundError):
        return f"File not found: {exc.filename}"
    if isinstance(exc, PermissionError):
        return (f"Permission denied: {exc.filename}. The file may be open in "
                f"another program.")
    if isinstance(exc, OSError):
        return f"{type(exc).__name__}: {exc.strerror or exc}"
    return f"{type(exc).__name__}: {exc}"


# --------------------------------------------------------------------------
# Credential selection
# --------------------------------------------------------------------------

PASSPHRASE = "passphrase"
VAULT_KEY = "key"
RECIPIENT = "recipient"
IDENTITY = "identity"


class CredentialPanel(ttk.Frame):
    """
    Chooses how a container is protected, and builds the kwargs for core.

    In ``encrypt`` mode the user picks freely.  In ``decrypt`` mode the
    container header decides — a passphrase cannot open a key-protected file —
    so the panel follows what :meth:`adopt_header` is told.
    """

    def __init__(self, master, session: Session, mode: str = "encrypt",
                 on_change: Optional[Callable[[], None]] = None):
        super().__init__(master, style="Card.TFrame")
        self.session = session
        self.mode = mode
        self._on_change = on_change

        self.method = tk.StringVar(value=PASSPHRASE)
        self.passphrase = tk.StringVar()
        self.key_label = tk.StringVar()
        self.contact_name = tk.StringVar()
        self.identity_name = tk.StringVar()
        self.profile = tk.StringVar(value=core.DEFAULT_PROFILE)

        self.columnconfigure(1, weight=1)
        self._build()
        self.refresh()
        self._switch()

    # -- layout -----------------------------------------------------------
    def _build(self) -> None:
        row = ttk.Frame(self, style="Card.TFrame")
        row.grid(row=0, column=0, columnspan=2, sticky="w")

        choices = [("Passphrase", PASSPHRASE), ("Vault key", VAULT_KEY)]
        if self.mode == "encrypt":
            choices.append(("Someone's public key", RECIPIENT))
        else:
            choices.append(("My identity", IDENTITY))

        for index, (label, value) in enumerate(choices):
            ttk.Radiobutton(row, text=label, value=value, variable=self.method,
                            command=self._switch).grid(row=0, column=index,
                                                       padx=(0, 16))

        self._stack = ttk.Frame(self, style="Card.TFrame")
        self._stack.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        self._stack.columnconfigure(0, weight=1)

        # Passphrase
        self._pass_frame = ttk.Frame(self._stack, style="Card.TFrame")
        self._pass_frame.columnconfigure(0, weight=1)
        self._pass_entry = theme.PasswordEntry(self._pass_frame,
                                               textvariable=self.passphrase)
        self._pass_entry.grid(row=0, column=0, sticky="ew")
        self.passphrase.trace_add("write", lambda *_: self._on_passphrase())

        if self.mode == "encrypt":
            self._meter = theme.StrengthMeter(self._pass_frame, width=420)
            self._meter.grid(row=1, column=0, sticky="ew", pady=(8, 0))

            cost = ttk.Frame(self._pass_frame, style="Card.TFrame")
            cost.grid(row=2, column=0, sticky="w", pady=(10, 0))
            ttk.Label(cost, text="Key stretching:",
                      style="CardMuted.TLabel").grid(row=0, column=0, padx=(0, 8))
            for index, name in enumerate(core.PROFILES):
                ttk.Radiobutton(cost, text=name.capitalize(), value=name,
                                variable=self.profile).grid(row=0, column=index + 1,
                                                            padx=(0, 12))
            ttk.Label(
                cost,
                text="Slower settings cost you under a second and cost an "
                     "attacker proportionally more.",
                style="CardMuted.TLabel",
            ).grid(row=1, column=0, columnspan=5, sticky="w", pady=(4, 0))
        else:
            self._meter = None

        # Vault key
        self._key_frame = ttk.Frame(self._stack, style="Card.TFrame")
        self._key_frame.columnconfigure(0, weight=1)
        self._key_combo = ttk.Combobox(self._key_frame, textvariable=self.key_label,
                                       state="readonly")
        self._key_combo.grid(row=0, column=0, sticky="ew")
        self._key_note = ttk.Label(self._key_frame, text="", style="CardMuted.TLabel")
        self._key_note.grid(row=1, column=0, sticky="w", pady=(6, 0))
        self._key_combo.bind("<<ComboboxSelected>>", lambda _e: self._describe_key())

        # Recipient / identity
        self._people_frame = ttk.Frame(self._stack, style="Card.TFrame")
        self._people_frame.columnconfigure(0, weight=1)
        variable = self.contact_name if self.mode == "encrypt" else self.identity_name
        self._people_combo = ttk.Combobox(self._people_frame, textvariable=variable,
                                          state="readonly")
        self._people_combo.grid(row=0, column=0, sticky="ew")
        self._people_note = ttk.Label(self._people_frame, text="",
                                      style="CardMuted.TLabel", wraplength=460,
                                      justify="left")
        self._people_note.grid(row=1, column=0, sticky="w", pady=(6, 0))
        self._people_combo.bind("<<ComboboxSelected>>", lambda _e: self._describe_person())

    # -- state ------------------------------------------------------------
    def refresh(self) -> None:
        """Reload the dropdowns from the vault."""
        labels = self.session.key_labels()
        self._key_combo.configure(values=labels)
        if labels and self.key_label.get() not in labels:
            self.key_label.set(labels[0])

        if self.mode == "encrypt":
            names = self.session.contact_names()
            self._people_combo.configure(values=names)
            if names and self.contact_name.get() not in names:
                self.contact_name.set(names[0])
        else:
            names = self.session.identity_names()
            self._people_combo.configure(values=names)
            if names and self.identity_name.get() not in names:
                self.identity_name.set(names[0])

        self._describe_key()
        self._describe_person()

    def _switch(self) -> None:
        for frame in (self._pass_frame, self._key_frame, self._people_frame):
            frame.grid_forget()
        chosen = self.method.get()
        if chosen == PASSPHRASE:
            self._pass_frame.grid(row=0, column=0, sticky="ew")
        elif chosen == VAULT_KEY:
            self._key_frame.grid(row=0, column=0, sticky="ew")
        else:
            self._people_frame.grid(row=0, column=0, sticky="ew")
        if self._on_change:
            self._on_change()

    def _on_passphrase(self) -> None:
        if self._meter is not None:
            self._meter.show(passwords.estimate(self.passphrase.get()))

    def _describe_key(self) -> None:
        label = self.key_label.get()
        if not label:
            self._key_note.configure(
                text="This vault has no keys yet. Create one in the Keys tab.",
                style="CardWarning.TLabel")
            return
        try:
            stored = self.session.get_key(label)
        except Exception:  # noqa: BLE001
            self._key_note.configure(text="", style="CardMuted.TLabel")
            return
        status = stored.status()
        note = f"Fingerprint {stored.fingerprint}"
        style = "CardMuted.TLabel"
        if status == "expired":
            note += " — this key has expired. It still decrypts old data."
            style = "CardWarning.TLabel"
        elif status == "expiring":
            note += f" — expires in {stored.days_until_expiry()} days."
            style = "CardWarning.TLabel"
        self._key_note.configure(text=note, style=style)

    def _describe_person(self) -> None:
        if self.mode == "encrypt":
            name = self.contact_name.get()
            if not name:
                self._people_note.configure(
                    text="No contacts yet. Import someone's public key in the "
                         "Identities tab to encrypt to them.",
                    style="CardWarning.TLabel")
                return
            try:
                contact = self.session.get_contact(name)
            except Exception:  # noqa: BLE001
                return
            note = (f"{contact.fingerprint} · {contact.kem_name} + X25519 hybrid")
            style = "CardMuted.TLabel"
            if contact.is_expired:
                note += " — expired; this key can no longer be used to encrypt."
                style = "CardDanger.TLabel"
            elif contact.status() == "expiring":
                note += f" — expires in {contact.days_until_expiry()} days."
                style = "CardWarning.TLabel"
            self._people_note.configure(text=note, style=style)
        else:
            name = self.identity_name.get()
            if not name:
                self._people_note.configure(
                    text="This vault has no identities. Create one in the "
                         "Identities tab.", style="CardWarning.TLabel")
                return
            try:
                identity = self.session.get_identity(name)
            except Exception:  # noqa: BLE001
                return
            self._people_note.configure(
                text=f"{identity.fingerprint} · {identity.kem_name}",
                style="CardMuted.TLabel")

    def adopt_header(self, header: core.Header) -> None:
        """Point the panel at whatever the container actually needs."""
        if header.uses_passphrase:
            self.method.set(PASSPHRASE)
        elif header.uses_raw_key:
            self.method.set(VAULT_KEY)
        else:
            self.method.set(IDENTITY)
        self._switch()

    # -- output -----------------------------------------------------------
    def kwargs(self) -> dict:
        """
        Build the keyword arguments for ``core.encrypt_*`` / ``core.decrypt_*``.

        Raises :class:`core.CryptBoxError` with a message worth showing if the
        selection is incomplete.
        """
        chosen = self.method.get()

        if chosen == PASSPHRASE:
            phrase = self.passphrase.get()
            if not phrase:
                raise core.CryptBoxError("Enter a passphrase.")
            result = {"passphrase": phrase}
            if self.mode == "encrypt":
                result["profile"] = self.profile.get()
            return result

        if chosen == VAULT_KEY:
            label = self.key_label.get()
            if not label:
                raise core.CryptBoxError(
                    "This vault has no keys. Create one in the Keys tab first.")
            stored = self.session.get_key(label)
            if self.mode == "encrypt" and stored.is_expired:
                raise core.CryptBoxError(
                    f"'{label}' expired on {stored.expires[:10]}. Rotate it in the "
                    f"Keys tab, or pick another key.")
            return {"key": stored.key}

        if chosen == RECIPIENT:
            name = self.contact_name.get()
            if not name:
                raise core.CryptBoxError(
                    "No contact selected. Import someone's public key in the "
                    "Identities tab.")
            return {"recipient": self.session.get_contact(name)}

        name = self.identity_name.get()
        if not name:
            raise core.CryptBoxError(
                "No identity selected. Create one in the Identities tab.")
        return {"identity": self.session.get_identity(name)}

    def focus_input(self) -> None:
        if self.method.get() == PASSPHRASE:
            self._pass_entry.focus()


# --------------------------------------------------------------------------
# Dialogs
# --------------------------------------------------------------------------

class RecoveryKeyDialog(tk.Toplevel):
    """Shows a recovery key once, and makes the user acknowledge it."""

    def __init__(self, master, recovery_key: str, username: str):
        super().__init__(master)
        self.title("Save your recovery key")
        self.configure(background=theme.BG)
        self.resizable(False, False)
        self.transient(master)
        self.grab_set()

        wrapper = ttk.Frame(self, padding=24)
        wrapper.grid(row=0, column=0, sticky="nsew")

        ttk.Label(wrapper, text="Save your recovery key",
                  style="Title.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(
            wrapper,
            text=(f"This is the only way back into '{username}' if the password is "
                  f"forgotten. It is shown once and is not stored anywhere it "
                  f"could be read back.\n\nWrite it down or put it in a password "
                  f"manager now. Nobody — including this program — can recover "
                  f"the vault without it."),
            style="Muted.TLabel", wraplength=460, justify="left",
        ).grid(row=1, column=0, sticky="w", pady=(8, 16))

        box = tk.Text(wrapper, height=2, width=44, relief="flat",
                      background=theme.SURFACE_HI, foreground=theme.SUCCESS,
                      font=(theme.MONO[0], 13, "bold"), padx=12, pady=12,
                      highlightthickness=1, highlightbackground=theme.BORDER)
        box.insert("1.0", recovery_key)
        box.configure(state="disabled")
        box.grid(row=2, column=0, sticky="ew")

        self._acknowledged = tk.BooleanVar(value=False)
        check = ttk.Checkbutton(
            wrapper, text="I have saved this recovery key somewhere safe",
            variable=self._acknowledged, command=self._update,
            style="TCheckbutton")
        check.grid(row=3, column=0, sticky="w", pady=(16, 0))

        buttons = ttk.Frame(wrapper)
        buttons.grid(row=4, column=0, sticky="e", pady=(18, 0))
        ttk.Button(buttons, text="Copy",
                   command=lambda: self._copy(recovery_key)).grid(row=0, column=0,
                                                                  padx=(0, 8))
        self._continue = ttk.Button(buttons, text="Continue", style="Accent.TButton",
                                    state="disabled", command=self.destroy)
        self._continue.grid(row=0, column=1)

        self.protocol("WM_DELETE_WINDOW", lambda: None)  # must acknowledge
        self.update_idletasks()
        _centre_on(self, master)

    def _update(self) -> None:
        self._continue.configure(
            state="normal" if self._acknowledged.get() else "disabled")

    def _copy(self, text: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)


def _centre_on(window: tk.Toplevel, master: tk.Misc) -> None:
    window.update_idletasks()
    try:
        x = master.winfo_rootx() + (master.winfo_width() - window.winfo_width()) // 2
        y = master.winfo_rooty() + (master.winfo_height() - window.winfo_height()) // 3
        window.geometry(f"+{max(0, x)}+{max(0, y)}")
    except tk.TclError:
        pass


def ask_text(master, title: str, prompt: str, *, secret: bool = False,
             initial: str = "") -> Optional[str]:
    """A themed replacement for simpledialog.askstring."""
    dialog = tk.Toplevel(master)
    dialog.title(title)
    dialog.configure(background=theme.BG)
    dialog.resizable(False, False)
    dialog.transient(master)
    dialog.grab_set()

    result: dict[str, Optional[str]] = {"value": None}
    wrapper = ttk.Frame(dialog, padding=20)
    wrapper.grid(row=0, column=0, sticky="nsew")
    wrapper.columnconfigure(0, weight=1)

    ttk.Label(wrapper, text=prompt, style="Muted.TLabel", wraplength=380,
              justify="left").grid(row=0, column=0, sticky="w", pady=(0, 10))

    variable = tk.StringVar(value=initial)
    if secret:
        field = theme.PasswordEntry(wrapper, textvariable=variable, width=36)
        field.grid(row=1, column=0, sticky="ew")
        field.focus()
    else:
        field = ttk.Entry(wrapper, textvariable=variable, width=38)
        field.grid(row=1, column=0, sticky="ew")
        field.focus_set()

    def accept() -> None:
        result["value"] = variable.get()
        dialog.destroy()

    buttons = ttk.Frame(wrapper)
    buttons.grid(row=2, column=0, sticky="e", pady=(16, 0))
    ttk.Button(buttons, text="Cancel", command=dialog.destroy).grid(row=0, column=0,
                                                                    padx=(0, 8))
    ttk.Button(buttons, text="OK", style="Accent.TButton",
               command=accept).grid(row=0, column=1)

    dialog.bind("<Return>", lambda _e: accept())
    dialog.bind("<Escape>", lambda _e: dialog.destroy())
    _centre_on(dialog, master)
    master.wait_window(dialog)
    return result["value"]


def copy_to_clipboard(widget: tk.Misc, text: str, *, clear_after_ms: int = 60000):
    """
    Copy text, then clear the clipboard later if it still holds that text.

    Checking before clearing matters: wiping whatever the person copied in the
    meantime would be its own small disaster.
    """
    widget.clipboard_clear()
    widget.clipboard_append(text)

    def maybe_clear() -> None:
        try:
            if widget.winfo_exists() and widget.clipboard_get() == text:
                widget.clipboard_clear()
        except tk.TclError:
            pass

    widget.after(clear_after_ms, maybe_clear)
