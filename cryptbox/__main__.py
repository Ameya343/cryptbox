"""``python -m cryptbox`` opens the graphical interface."""

from __future__ import annotations

import sys


def main() -> int:
    try:
        from .gui import launch
    except ImportError as exc:  # tkinter missing from the Python build
        print(
            "CryptBox could not start its window because tkinter is unavailable.\n"
            f"  {exc}\n\n"
            "On Debian/Ubuntu:  sudo apt install python3-tk\n"
            "On Fedora:         sudo dnf install python3-tkinter\n"
            "On macOS/Windows:  reinstall Python from python.org, which bundles it.\n\n"
            "The command line works without tkinter:  python -m cryptbox.cli --help",
            file=sys.stderr,
        )
        return 1

    launch()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
