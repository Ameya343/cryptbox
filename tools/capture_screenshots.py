"""
Capture real screenshots of the running CryptBox GUI on this machine.

Not mock-ups: this launches the actual application, fills it with demo data,
and grabs each window with PIL.ImageGrab. Run it yourself to regenerate:

    python tools/capture_screenshots.py
"""
import os, sys, time, tempfile, shutil
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PIL import ImageGrab
from cryptbox import core, vault
from cryptbox.gui.app import AppController
from cryptbox.gui import login as login_mod

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "docs", "images")
os.makedirs(OUT, exist_ok=True)
vault.LOGIN_PROFILE = "fast"       # snappy for the demo; real app uses balanced

def shot(root, name, geometry=None):
    if geometry:
        root.geometry(geometry)
    root.update_idletasks()
    root.attributes("-topmost", True)
    root.lift()
    root.focus_force()
    root.update()
    time.sleep(0.6)
    root.update()
    x, y = root.winfo_rootx(), root.winfo_rooty()
    w, h = root.winfo_width(), root.winfo_height()
    img = ImageGrab.grab(bbox=(x, y, x + w, y + h))
    path = os.path.join(OUT, name)
    img.save(path)
    print(f"  saved {name}  ({img.size[0]}x{img.size[1]})")

def main():
    workdir = tempfile.mkdtemp(prefix="cbx-shots-")
    ctl = AppController(workdir)
    ctl.root.title("CryptBox")

    login = ctl.current                      # LoginFrame, empty store -> sign-up
    login._set_mode(login_mod.SIGN_UP)
    login.username.set("ava")
    login.password.set("river-ladder-quiet-ember")
    shot(ctl.root, "01-signup.png", "540x660+480+90")

    # a real account, populated with demo content
    session, recovery = ctl.store.create("ava", "river-ladder-quiet-ember")
    session.add_key("laptop-backups")
    session.add_key("photos-archive")
    session.add_identity("ava")

    ctl.show_login()
    signin = ctl.current
    signin._set_mode(login_mod.SIGN_IN)
    signin.username.set("ava")
    signin.password.set("river-ladder-quiet-ember")
    shot(ctl.root, "02-signin.png", "540x660+480+90")

    ctl._on_signed_in(session)
    app = ctl.current                        # MainApp
    main_geo = "1160x830+150+8"

    # Text tab with a genuine armoured block as output
    text_tab = app.tabs["Text"]
    text_tab.input.delete("1.0", "end")
    text_tab.input.insert(
        "1.0", "Meet me at the north entrance at 7.\nBring the drive.")
    blob = core.armor(core.encrypt_bytes(
        b"Meet me at the north entrance at 7.\nBring the drive.",
        passphrase="river-ladder-quiet-ember", profile="fast"))
    text_tab.output.delete("1.0", "end")
    text_tab.output.insert("1.0", blob)
    app.notebook.select(text_tab)
    shot(ctl.root, "03-text.png", main_geo)

    for tab_name, filename in (("Keys", "04-keys.png"),
                               ("Identities", "05-identities.png"),
                               ("Tools", "06-tools.png"),
                               ("Account", "07-account.png")):
        frame = app.tabs[tab_name]
        app.notebook.select(frame)
        if hasattr(frame, "refresh"):
            frame.refresh()
        shot(ctl.root, filename, main_geo)

    session.lock()
    ctl.root.destroy()
    shutil.rmtree(workdir, ignore_errors=True)
    print("done:", OUT)

if __name__ == "__main__":
    main()
