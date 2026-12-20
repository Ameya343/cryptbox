"""
Assemble a short animated-GIF tour of CryptBox from real captured frames.

This is a silent screen capture of the actual app, not a rendered animation.
Run:  python tools/capture_demo.py
"""
import os, sys, time, tempfile, shutil
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PIL import Image, ImageGrab
from cryptbox import core, vault
from cryptbox.gui.app import AppController

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "docs", "images")
os.makedirs(OUT, exist_ok=True)
vault.LOGIN_PROFILE = "fast"
GEO = "1160x830+150+8"
WIDTH = 760       # downscaled so the GIF stays small

def grab(root):
    root.update_idletasks(); root.attributes("-topmost", True)
    root.lift(); root.update(); time.sleep(0.45); root.update()
    x, y = root.winfo_rootx(), root.winfo_rooty()
    w, h = root.winfo_width(), root.winfo_height()
    img = ImageGrab.grab(bbox=(x, y, x + w, y + h)).convert("RGB")
    scale = WIDTH / img.width
    return img.resize((WIDTH, int(img.height * scale)), Image.LANCZOS)

def main():
    workdir = tempfile.mkdtemp(prefix="cbx-demo-")
    ctl = AppController(workdir); ctl.root.geometry(GEO)
    session, _ = ctl.store.create("ava", "river-ladder-quiet-ember")
    session.add_key("laptop-backups"); session.add_key("photos-archive")
    session.add_identity("ava")
    ctl._on_signed_in(session); ctl.root.geometry(GEO)
    app = ctl.current

    frames, durations = [], []
    def add(ms):
        frames.append(grab(ctl.root)); durations.append(ms)

    text = app.tabs["Text"]
    app.notebook.select(text)
    text.input.delete("1.0", "end")
    add(900)                                            # empty Text tab
    text.input.insert("1.0", "Meet me at the north entrance at 7.\nBring the drive.")
    add(1400)                                           # message typed
    blob = core.armor(core.encrypt_bytes(
        b"Meet me at the north entrance at 7.\nBring the drive.",
        passphrase="river-ladder-quiet-ember", profile="fast"))
    text.output.delete("1.0", "end"); text.output.insert("1.0", blob)
    add(2200)                                           # encrypted output

    for name, ms in (("Keys", 1900), ("Identities", 1900),
                     ("Tools", 1900), ("Account", 2400)):
        frame = app.tabs[name]; app.notebook.select(frame)
        if hasattr(frame, "refresh"):
            frame.refresh()
        add(ms)

    session.lock(); ctl.root.destroy(); shutil.rmtree(workdir, ignore_errors=True)

    path = os.path.join(OUT, "demo.gif")
    quantized = [f.quantize(colors=128, method=Image.FASTOCTREE) for f in frames]
    quantized[0].save(path, save_all=True, append_images=quantized[1:],
                      duration=durations, loop=0, optimize=True, disposal=2)
    size_kb = os.path.getsize(path) / 1024
    print(f"saved demo.gif  ({len(frames)} frames, {size_kb:.0f} KB)")

if __name__ == "__main__":
    main()
