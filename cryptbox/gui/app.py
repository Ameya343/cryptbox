"""The main window, and the controller that swaps between login and app."""

from __future__ import annotations

import sys
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Optional

from .. import __version__
from ..vault import AccountStore, Session
from . import theme
from .login import LoginFrame
from .tabs_crypto import FilesTab, TextTab
from .tabs_manage import AccountTab, IdentitiesTab, KeysTab, ToolsTab

LOGIN_GEOMETRY = "560x640"
MAIN_GEOMETRY = "1060x760"
MIN_SIZE = (900, 640)


def _set_app_user_model_id() -> None:
    """Give the process its own taskbar identity so Windows uses our icon.

    Without this, a Python GUI is grouped under (and shows the icon of) the
    python.exe host. Must run before the first window is created. No-op off
    Windows and never fatal.
    """
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("CryptBox.App")
    except Exception:  # noqa: BLE001 - cosmetic only
        pass


def _apply_window_icon(root: tk.Misc) -> None:
    """Set the window and taskbar icon from the bundled logo, if present.

    Purely cosmetic: a missing or unreadable asset must never stop the app.
    """
    candidates = [Path(__file__).resolve().parents[2] / "assets",
                  Path(__file__).resolve().parents[1] / "assets"]
    ico = next((d / "icon.ico" for d in candidates
                if (d / "icon.ico").is_file()), None)

    # On Windows the .ico is the reliable path for the title bar AND taskbar.
    # iconbitmap(path) sets *this* window; default=path covers future toplevels
    # (message boxes, the login/app swap). iconphoto does not set the Windows
    # title-bar icon, so we deliberately prefer iconbitmap here.
    if sys.platform == "win32" and ico is not None:
        try:
            root.iconbitmap(str(ico))
            root.iconbitmap(default=str(ico))
            return
        except Exception:  # noqa: BLE001 - fall through to iconphoto
            pass

    # Cross-platform fallback (Linux/macOS, or if the .ico failed): iconphoto
    # with several sizes so the window manager can pick a good one.
    pngs = [d / name for d in candidates
            for name in ("icon-256.png", "icon-128.png", "icon-64.png")
            if (d / name).is_file()]
    if pngs:
        try:
            images = [tk.PhotoImage(file=str(p)) for p in pngs]
            root.iconphoto(True, *images)
            root._cryptbox_icons = images  # keep refs so Tk doesn't GC them
        except Exception:  # noqa: BLE001 - cosmetic only
            pass


class MainApp(ttk.Frame):
    """The tabbed window shown once an account is unlocked."""

    def __init__(self, master, session: Session, controller: "AppController"):
        super().__init__(master, padding=0)
        self.session = session
        self.controller = controller
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        self._build_header()
        self._build_tabs()
        self._build_status()
        self._watch_idle()

    # -- layout -----------------------------------------------------------
    def _build_header(self) -> None:
        bar = ttk.Frame(self, padding=(16, 12))
        bar.grid(row=0, column=0, sticky="ew")
        bar.columnconfigure(1, weight=1)

        ttk.Label(bar, text="CryptBox", style="Title.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(bar, text=f"  v{__version__}", style="Muted.TLabel").grid(
            row=0, column=1, sticky="w")

        right = ttk.Frame(bar)
        right.grid(row=0, column=2, sticky="e")
        ttk.Label(right, text=f"Signed in as {self.session.username}",
                  style="Muted.TLabel").grid(row=0, column=0, padx=(0, 12))
        ttk.Button(right, text="Lock", command=self.controller.sign_out).grid(
            row=0, column=1)

    def _build_tabs(self) -> None:
        self.notebook = ttk.Notebook(self)
        self.notebook.grid(row=1, column=0, sticky="nsew", padx=12)

        self.tabs = {
            "Text": TextTab(self.notebook, self),
            "Files": FilesTab(self.notebook, self),
            "Keys": KeysTab(self.notebook, self),
            "Identities": IdentitiesTab(self.notebook, self),
            "Tools": ToolsTab(self.notebook, self),
            "Account": AccountTab(self.notebook, self),
        }
        for name, frame in self.tabs.items():
            self.notebook.add(frame, text=name)
        self.notebook.bind("<<NotebookTabChanged>>", lambda _e: self._on_tab_change())

    def _build_status(self) -> None:
        bar = ttk.Frame(self, padding=(18, 8))
        bar.grid(row=2, column=0, sticky="ew")
        bar.columnconfigure(0, weight=1)
        self._status = ttk.Label(bar, text="Ready.", style="Muted.TLabel")
        self._status.grid(row=0, column=0, sticky="w")
        self._lock_note = ttk.Label(bar, text="", style="Muted.TLabel")
        self._lock_note.grid(row=0, column=1, sticky="e")

    # -- behaviour --------------------------------------------------------
    def set_status(self, message: str) -> None:
        self._status.configure(text=message)

    def _sync_vault(self) -> None:
        """
        Pull in changes another instance may have written.

        A session caches the decrypted vault, so without this a second window
        (or the CLI) could add a key and this one would never show it. Cheap:
        the vault is small, and reload() takes the same lock writers use.
        """
        if self.session is None or self.session.is_locked:
            return
        try:
            self.session.reload()
        except Exception:  # noqa: BLE001 - keep showing the cached view
            pass

    def refresh_all(self) -> None:
        """Re-read the vault from disk into every tab that lists its contents."""
        self._sync_vault()
        for frame in self.tabs.values():
            refresh = getattr(frame, "refresh", None)
            if callable(refresh):
                try:
                    refresh()
                except Exception:  # noqa: BLE001 - a stale tab must not break others
                    pass

    def sign_out(self) -> None:
        self.controller.sign_out()

    def _on_tab_change(self) -> None:
        self._sync_vault()
        current = self.notebook.tab(self.notebook.select(), "text")
        frame = self.tabs.get(current)
        refresh = getattr(frame, "refresh", None)
        if callable(refresh):
            try:
                refresh()
            except Exception:  # noqa: BLE001
                pass

    def _watch_idle(self) -> None:
        """Lock the vault after a period with no interaction."""
        if not self.winfo_exists() or self.session is None:
            return
        try:
            setting = self.session.setting("auto_lock_minutes", 15)
        except Exception:  # noqa: BLE001 - session already locked elsewhere
            return
        if setting == "never" or self.session.is_locked:
            self._lock_note.configure(text="")
        else:
            try:
                limit = float(setting) * 60
            except (TypeError, ValueError):
                limit = 900.0
            remaining = limit - self.session.idle_seconds()
            if remaining <= 0:
                self.controller.sign_out(
                    reason="Locked automatically after a period of inactivity.")
                return
            if remaining < 120:
                self._lock_note.configure(
                    text=f"Locking in {int(remaining)}s", style="Warning.TLabel")
            else:
                self._lock_note.configure(text="")
        try:
            self.after(1000, self._watch_idle)
        except tk.TclError:
            pass


class AppController:
    """Owns the root window and swaps the login screen for the main app."""

    def __init__(self, data_dir: Optional[str] = None):
        theme.enable_dpi_awareness()
        _set_app_user_model_id()  # before the first window, for the taskbar icon
        self.root = tk.Tk()
        self.root.title("CryptBox")
        _apply_window_icon(self.root)
        self.root.minsize(*MIN_SIZE)
        theme.apply_theme(self.root)
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)

        self.store = AccountStore(data_dir)
        self.session: Optional[Session] = None
        self.current: Optional[ttk.Frame] = None

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._bind_activity()
        self.show_login()
        self.root.after(200, self._warn_if_tampered)

    def _warn_if_tampered(self) -> None:
        """At launch, flag an installation whose code looks modified."""
        try:
            from .. import integrity
            warnings = integrity.startup_warnings(self.store.directory)
        except Exception:
            return
        if warnings:
            messagebox.showwarning(
                "Integrity check",
                "\n\n".join(warnings)
                + "\n\nIf you did not just update or reinstall CryptBox, "
                  "treat this as a warning and reinstall from a trusted source.",
                parent=self.root)

    # -- screens ----------------------------------------------------------
    def _clear(self) -> None:
        if self.current is not None:
            self.current.destroy()
            self.current = None

    def show_login(self, message: str = "") -> None:
        self._clear()
        self.root.geometry(LOGIN_GEOMETRY)
        self.root.minsize(520, 600)
        frame = LoginFrame(self.root, self.store, self._on_signed_in)
        frame.grid(row=0, column=0, sticky="nsew")
        self.current = frame
        if message:
            self.root.after(100, lambda: messagebox.showinfo(
                "Locked", message, parent=self.root))

    def _on_signed_in(self, session: Session) -> None:
        self.session = session
        self._clear()
        self.root.minsize(*MIN_SIZE)
        self.root.geometry(MAIN_GEOMETRY)
        app = MainApp(self.root, session, self)
        app.grid(row=0, column=0, sticky="nsew")
        self.current = app
        app.set_status(f"Vault unlocked. {len(session.keys())} key(s), "
                       f"{len(session.identities())} identity(ies).")

    def sign_out(self, reason: str = "") -> None:
        if self.session is not None:
            self.session.lock()
            self.session = None
        self.show_login(reason)

    # -- activity ---------------------------------------------------------
    def _bind_activity(self) -> None:
        for event in ("<Key>", "<Button>", "<MouseWheel>", "<Motion>"):
            self.root.bind_all(event, self._touch, add="+")

    def _touch(self, _event=None) -> None:
        if self.session is not None and not self.session.is_locked:
            self.session.touch()

    def _on_close(self) -> None:
        if self.session is not None:
            self.session.lock()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()
