"""
Build every GUI screen in a real window and tear it down.

This does not click anything; it catches the errors that only appear when
tkinter actually constructs and lays out the widget tree — bad style names,
grid conflicts, missing attributes, broken callbacks at construction time.
"""

from __future__ import annotations

import os
import sys
import tempfile
import traceback

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import tkinter as tk
from tkinter import ttk

from cryptbox import passwords
from cryptbox.gui import theme
from cryptbox.gui.app import AppController, MainApp
from cryptbox.gui.login import LoginFrame
from cryptbox.vault import AccountStore

failures: list[str] = []


def check(name: str, fn):
    try:
        fn()
        print(f"  ok    {name}")
    except Exception:  # noqa: BLE001
        failures.append(name)
        print(f"  FAIL  {name}")
        traceback.print_exc()


def main() -> int:
    directory = tempfile.mkdtemp(prefix="cryptbox-smoke-")
    print(f"scratch account store: {directory}\n")

    root = tk.Tk()
    root.withdraw()
    theme.apply_theme(root)
    store = AccountStore(directory)

    print("login screen")
    holder = ttk.Frame(root)
    holder.grid()
    check("LoginFrame (sign-up, no accounts)",
          lambda: LoginFrame(holder, store, lambda s: None))

    session, recovery = store.create("smoketest", "a long enough passphrase")
    print(f"\naccount created, recovery key {recovery[:9]}...")

    check("LoginFrame (sign-in, account exists)",
          lambda: LoginFrame(holder, store, lambda s: None))

    # Populate a vault so every list has rows to render.
    session.add_key("demo key", valid_days=365)
    session.add_key("expiring key", valid_days=5)
    identity = session.add_identity("Smoke Tester")
    other = __import__("cryptbox.pqc", fromlist=["pqc"]).generate_identity("Remote Pal")
    session.add_contact(other.public())

    from cryptbox import certs
    session.store_certificate(
        certs.issue_certificate(identity, other.public()).to_dict())

    print("\nmain window")

    class FakeController:
        def sign_out(self, reason=""):
            pass

    app_holder = ttk.Frame(root)
    app_holder.grid()
    built = {}

    def build_main():
        built["app"] = MainApp(app_holder, session, FakeController())
        root.update_idletasks()

    check("MainApp with all six tabs", build_main)

    app = built.get("app")
    if app is not None:
        for name, frame in app.tabs.items():
            refresh = getattr(frame, "refresh", None)
            if callable(refresh):
                check(f"{name}.refresh()", refresh)

        # Exercise the parts that have logic rather than only layout.
        check("Text tab: switch to decrypt mode",
              lambda: (app.tabs["Text"].mode.set("decrypt"),
                       app.tabs["Text"]._switch()))
        check("Text tab: back to encrypt mode",
              lambda: (app.tabs["Text"].mode.set("encrypt"),
                       app.tabs["Text"]._switch()))
        check("Files tab: switch modes",
              lambda: (app.tabs["Files"].mode.set("decrypt"),
                       app.tabs["Files"]._switch(),
                       app.tabs["Files"].mode.set("encrypt"),
                       app.tabs["Files"]._switch()))
        check("Tools tab: regenerate password",
              lambda: app.tabs["Tools"]._generate())
        check("Tools tab: passphrase mode",
              lambda: (app.tabs["Tools"].gen_kind.set("random"),
                       app.tabs["Tools"]._generate()))
        check("Strength meter renders",
              lambda: app.tabs["Tools"].check_meter.show(
                  passwords.estimate("some test password")))
        check("CredentialPanel kwargs (passphrase)",
              lambda: _credential_passphrase(app))
        check("CredentialPanel kwargs (vault key)",
              lambda: _credential_key(app))
        check("OptionsRow kwargs with signer",
              lambda: _options_with_signer(app))
        check("Account tab refresh after changes",
              lambda: app.tabs["Account"].refresh())

    root.update_idletasks()
    root.destroy()

    print()
    if failures:
        print(f"{len(failures)} failure(s): {', '.join(failures)}")
        return 1
    print("all GUI screens constructed cleanly")
    return 0


def _credential_passphrase(app):
    panel = app.tabs["Text"].encrypt_panel
    panel.method.set("passphrase")
    panel.passphrase.set("test passphrase here")
    result = panel.kwargs()
    assert "passphrase" in result and "profile" in result, result


def _credential_key(app):
    panel = app.tabs["Text"].encrypt_panel
    panel.method.set("key")
    panel.key_label.set("demo key")
    result = panel.kwargs()
    assert len(result["key"]) == 32, result


def _options_with_signer(app):
    options = app.tabs["Text"].options
    options.suite.set("cascade")
    options.signer.set("Smoke Tester")
    result = options.kwargs()
    assert result["suite"] == "cascade" and "signer" in result, result


if __name__ == "__main__":
    raise SystemExit(main())
