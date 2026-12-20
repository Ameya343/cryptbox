"""The CryptBox desktop interface (tkinter)."""

from __future__ import annotations

from typing import Optional

__all__ = ["launch"]


def launch(data_dir: Optional[str] = None) -> None:
    """Open the application window and run until it is closed."""
    from .app import AppController

    AppController(data_dir).run()
