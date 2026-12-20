"""Colours, ttk styling and small reusable widgets."""

from __future__ import annotations

import sys
import tkinter as tk
from tkinter import ttk

# --------------------------------------------------------------------------
# Palette
# --------------------------------------------------------------------------

BG = "#16181d"
SURFACE = "#1e2128"
SURFACE_HI = "#262a33"
BORDER = "#333945"
TEXT = "#e8eaed"
MUTED = "#9aa3b2"
FAINT = "#6b7483"

ACCENT = "#5b9cf6"
ACCENT_HOVER = "#74adf8"
SUCCESS = "#3ecf8e"
WARNING = "#f5a623"
DANGER = "#ff6b6b"

# Strength meter, weakest to strongest.
METER_COLOURS = (DANGER, "#ff9f43", WARNING, "#9ccc65", SUCCESS)

MONO = ("Consolas", 10) if sys.platform == "win32" else ("Menlo", 11)
MONO_SMALL = (MONO[0], 9)
UI = ("Segoe UI", 10) if sys.platform == "win32" else ("Helvetica", 11)
UI_BOLD = (UI[0], 10, "bold")
UI_TITLE = (UI[0], 16, "bold")
UI_SUB = (UI[0], 9)


def enable_dpi_awareness() -> None:
    """Crisp text on high-DPI Windows displays."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:  # noqa: BLE001 - cosmetic only, never worth failing over
        pass


def apply_theme(root: tk.Misc) -> ttk.Style:
    """Apply the dark theme to a window and return the configured style."""
    style = ttk.Style(root)
    style.theme_use("clam")

    root.configure(background=BG)

    style.configure(".", background=BG, foreground=TEXT, fieldbackground=SURFACE,
                    bordercolor=BORDER, lightcolor=SURFACE, darkcolor=SURFACE,
                    focuscolor=ACCENT, font=UI)

    style.configure("TFrame", background=BG)
    style.configure("Card.TFrame", background=SURFACE, relief="flat")
    style.configure("Surface.TFrame", background=SURFACE)

    style.configure("TLabel", background=BG, foreground=TEXT, font=UI)
    style.configure("Card.TLabel", background=SURFACE, foreground=TEXT)
    style.configure("Title.TLabel", font=UI_TITLE, foreground=TEXT, background=BG)
    style.configure("CardTitle.TLabel", font=UI_BOLD, foreground=TEXT, background=SURFACE)
    style.configure("Muted.TLabel", foreground=MUTED, font=UI_SUB, background=BG)
    style.configure("CardMuted.TLabel", foreground=MUTED, font=UI_SUB, background=SURFACE)
    style.configure("Mono.TLabel", font=MONO, foreground=TEXT, background=SURFACE)
    style.configure("Success.TLabel", foreground=SUCCESS, background=BG)
    style.configure("Warning.TLabel", foreground=WARNING, background=BG)
    style.configure("Danger.TLabel", foreground=DANGER, background=BG)
    style.configure("CardSuccess.TLabel", foreground=SUCCESS, background=SURFACE)
    style.configure("CardWarning.TLabel", foreground=WARNING, background=SURFACE)
    style.configure("CardDanger.TLabel", foreground=DANGER, background=SURFACE)

    # Buttons
    style.configure("TButton", background=SURFACE_HI, foreground=TEXT,
                    borderwidth=0, focusthickness=0, padding=(14, 7), font=UI)
    style.map("TButton",
              background=[("active", BORDER), ("disabled", SURFACE)],
              foreground=[("disabled", FAINT)])

    style.configure("Accent.TButton", background=ACCENT, foreground="#0b1220",
                    font=UI_BOLD, padding=(16, 8))
    style.map("Accent.TButton",
              background=[("active", ACCENT_HOVER), ("disabled", BORDER)],
              foreground=[("disabled", FAINT)])

    style.configure("Danger.TButton", background="#3a2227", foreground=DANGER)
    style.map("Danger.TButton", background=[("active", "#4d2a30")])

    style.configure("Link.TButton", background=SURFACE, foreground=ACCENT,
                    padding=(4, 2), font=UI_SUB)
    style.map("Link.TButton", background=[("active", SURFACE)],
              foreground=[("active", ACCENT_HOVER)])

    # Entries
    for name in ("TEntry", "TCombobox"):
        style.configure(name, fieldbackground=SURFACE_HI, background=SURFACE_HI,
                        foreground=TEXT, bordercolor=BORDER, insertcolor=TEXT,
                        padding=7, arrowcolor=MUTED)
        style.map(name,
                  fieldbackground=[("readonly", SURFACE_HI), ("disabled", SURFACE)],
                  foreground=[("disabled", FAINT)],
                  bordercolor=[("focus", ACCENT)])

    # Notebook
    style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
    style.configure("TNotebook.Tab", background=BG, foreground=MUTED,
                    padding=(18, 10), borderwidth=0, font=UI)
    style.map("TNotebook.Tab",
              background=[("selected", SURFACE)],
              foreground=[("selected", TEXT), ("active", TEXT)])

    # Other
    style.configure("TCheckbutton", background=SURFACE, foreground=TEXT, font=UI)
    style.map("TCheckbutton", background=[("active", SURFACE)],
              indicatorcolor=[("selected", ACCENT)])
    style.configure("TRadiobutton", background=SURFACE, foreground=TEXT, font=UI)
    style.map("TRadiobutton", background=[("active", SURFACE)],
              indicatorcolor=[("selected", ACCENT)])

    style.configure("TProgressbar", background=ACCENT, troughcolor=SURFACE_HI,
                    borderwidth=0, thickness=6)
    style.configure("TScale", background=SURFACE, troughcolor=SURFACE_HI,
                    borderwidth=0, lightcolor=ACCENT, darkcolor=ACCENT)
    style.map("TScale", background=[("active", SURFACE)])
    style.configure("TSeparator", background=BORDER)

    style.configure("Treeview", background=SURFACE, fieldbackground=SURFACE,
                    foreground=TEXT, borderwidth=0, rowheight=28, font=UI)
    style.configure("Treeview.Heading", background=SURFACE_HI, foreground=MUTED,
                    borderwidth=0, font=UI_SUB, padding=(8, 6))
    style.map("Treeview", background=[("selected", ACCENT)],
              foreground=[("selected", "#0b1220")])
    style.map("Treeview.Heading", background=[("active", BORDER)])

    style.configure("Vertical.TScrollbar", background=SURFACE_HI, troughcolor=BG,
                    borderwidth=0, arrowcolor=MUTED)
    style.map("Vertical.TScrollbar", background=[("active", BORDER)])

    return style


# --------------------------------------------------------------------------
# Widgets
# --------------------------------------------------------------------------

class Card(ttk.Frame):
    """A padded panel with an optional title and subtitle."""

    def __init__(self, master, title: str = "", subtitle: str = "", **kwargs):
        super().__init__(master, style="Card.TFrame", padding=16, **kwargs)
        self.body_row = 0
        if title:
            ttk.Label(self, text=title, style="CardTitle.TLabel").grid(
                row=0, column=0, sticky="w", columnspan=4)
            self.body_row = 1
        if subtitle:
            ttk.Label(self, text=subtitle, style="CardMuted.TLabel",
                      wraplength=640, justify="left").grid(
                row=self.body_row, column=0, sticky="w", columnspan=4, pady=(2, 0))
            self.body_row += 1
        if title or subtitle:
            ttk.Frame(self, height=12, style="Card.TFrame").grid(row=self.body_row,
                                                                 column=0)
            self.body_row += 1


def text_area(master, height: int = 8, mono: bool = True, **kwargs) -> tk.Text:
    """A themed, scrollable multi-line text box."""
    widget = tk.Text(
        master, height=height, wrap="word", relief="flat", borderwidth=0,
        background=SURFACE_HI, foreground=TEXT, insertbackground=TEXT,
        selectbackground=ACCENT, selectforeground="#0b1220",
        font=MONO if mono else UI, padx=10, pady=8,
        highlightthickness=1, highlightbackground=BORDER, highlightcolor=ACCENT,
        **kwargs,
    )
    return widget


def with_scrollbar(master, widget_factory):
    """Pack a widget next to a vertical scrollbar inside a container frame."""
    container = ttk.Frame(master, style="Card.TFrame")
    widget = widget_factory(container)
    bar = ttk.Scrollbar(container, orient="vertical", command=widget.yview)
    widget.configure(yscrollcommand=bar.set)
    widget.grid(row=0, column=0, sticky="nsew")
    bar.grid(row=0, column=1, sticky="ns")
    container.rowconfigure(0, weight=1)
    container.columnconfigure(0, weight=1)
    return container, widget


class StrengthMeter(ttk.Frame):
    """Five segments plus a verdict line, driven by passwords.estimate()."""

    SEGMENTS = 5

    def __init__(self, master, on_surface: bool = True, width: int = 360):
        style = "Card.TFrame" if on_surface else "TFrame"
        super().__init__(master, style=style)
        background = SURFACE if on_surface else BG
        self._canvas = tk.Canvas(self, height=6, width=width, highlightthickness=0,
                                 background=background, borderwidth=0)
        self._canvas.grid(row=0, column=0, sticky="ew")
        self._label = ttk.Label(
            self, text="", style="CardMuted.TLabel" if on_surface else "Muted.TLabel",
            wraplength=width, justify="left")
        self._label.grid(row=1, column=0, sticky="w", pady=(5, 0))
        self.columnconfigure(0, weight=1)
        self._width = width
        self._bars: list[int] = []
        self._canvas.bind("<Configure>", lambda _event: self._redraw())
        self._score = -1
        self._draw_segments()

    def _draw_segments(self) -> None:
        self._canvas.delete("all")
        self._bars.clear()
        width = max(self._canvas.winfo_width(), self._width)
        gap = 5
        each = (width - gap * (self.SEGMENTS - 1)) / self.SEGMENTS
        for index in range(self.SEGMENTS):
            x0 = index * (each + gap)
            self._bars.append(self._canvas.create_rectangle(
                x0, 0, x0 + each, 6, fill=SURFACE_HI, outline=""))

    def _redraw(self) -> None:
        self._draw_segments()
        if self._score >= 0:
            self._paint(self._score)

    def _paint(self, score: int) -> None:
        colour = METER_COLOURS[min(score, len(METER_COLOURS) - 1)]
        for index, bar in enumerate(self._bars):
            self._canvas.itemconfigure(
                bar, fill=colour if index <= score else SURFACE_HI)

    def show(self, strength) -> None:
        """Display a :class:`cryptbox.passwords.Strength`."""
        self._score = strength.score
        self._paint(strength.score)
        if strength.bits <= 0:
            self._label.configure(text="")
            for bar in self._bars:
                self._canvas.itemconfigure(bar, fill=SURFACE_HI)
            return
        self._label.configure(
            text=f"{strength.label} — {strength.bits:.0f} bits. "
                 f"Offline guessing: {strength.crack_time()}. {strength.advice}")

    def clear(self) -> None:
        self._score = -1
        self._label.configure(text="")
        for bar in self._bars:
            self._canvas.itemconfigure(bar, fill=SURFACE_HI)


class PasswordEntry(ttk.Frame):
    """A password field with a show/hide toggle."""

    def __init__(self, master, textvariable=None, width: int = 32, **kwargs):
        super().__init__(master, style="Card.TFrame")
        self.var = textvariable or tk.StringVar()
        self.entry = ttk.Entry(self, textvariable=self.var, show="\u2022",
                               width=width, **kwargs)
        self.entry.grid(row=0, column=0, sticky="ew")
        self._shown = False
        self._toggle = ttk.Button(self, text="Show", width=6, command=self.toggle)
        self._toggle.grid(row=0, column=1, padx=(6, 0))
        self.columnconfigure(0, weight=1)

    def toggle(self) -> None:
        self._shown = not self._shown
        self.entry.configure(show="" if self._shown else "\u2022")
        self._toggle.configure(text="Hide" if self._shown else "Show")

    def get(self) -> str:
        return self.var.get()

    def set(self, value: str) -> None:
        self.var.set(value)

    def focus(self) -> None:
        self.entry.focus_set()
