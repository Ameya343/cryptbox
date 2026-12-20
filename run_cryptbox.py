#!/usr/bin/env python3
"""
Double-clickable launcher for CryptBox.

Checks the environment first and explains anything missing in plain language,
rather than dropping a traceback on someone who just wanted to open the app.
"""

from __future__ import annotations

import os
import sys

MINIMUM_PYTHON = (3, 9)


def _die(title: str, body: str) -> int:
    message = f"{title}\n\n{body}"
    print(message, file=sys.stderr)
    try:  # a console window may not exist when double-clicked
        import tkinter
        from tkinter import messagebox
        root = tkinter.Tk()
        root.withdraw()
        messagebox.showerror("CryptBox", message)
        root.destroy()
    except Exception:  # noqa: BLE001
        pass
    return 1


def main() -> int:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

    if sys.version_info < MINIMUM_PYTHON:
        return _die(
            "This Python is too old.",
            f"CryptBox needs Python {MINIMUM_PYTHON[0]}.{MINIMUM_PYTHON[1]} or "
            f"newer; this is {sys.version.split()[0]}.",
        )

    try:
        import cryptography
    except ImportError:
        return _die(
            "The cryptography package is not installed.",
            "Install it with:\n\n    pip install -r requirements.txt",
        )

    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem  # noqa: F401
    except ImportError:
        return _die(
            "This build of cryptography has no post-quantum support.",
            f"ML-KEM and ML-DSA need cryptography 46+ built against OpenSSL 3.5+. "
            f"Installed: {cryptography.__version__}.\n\n"
            f"Upgrade with:\n\n    pip install --upgrade 'cryptography>=46'\n\n"
            f"Everything except public-key mode and signing works without it.",
        )

    try:
        import tkinter  # noqa: F401
    except ImportError:
        return _die(
            "tkinter is not available in this Python build.",
            "On Debian/Ubuntu:  sudo apt install python3-tk\n"
            "On Fedora:         sudo dnf install python3-tkinter\n"
            "On macOS/Windows:  reinstall Python from python.org\n\n"
            "The command line works without it:\n"
            "    python -m cryptbox.cli --help",
        )

    from cryptbox.gui import launch
    launch()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
