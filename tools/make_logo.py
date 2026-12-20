"""Render the CryptBox logo (same geometry as assets/logo.svg) to PNG + ICO.

Pure Pillow, supersampled for clean anti-aliasing. No network, no SVG lib.
"""
import os
from PIL import Image, ImageDraw, ImageFont

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))), "encryption", "assets")
# Robust: the script lives deep in scratchpad; take assets dir from argv instead.
import sys
if len(sys.argv) > 1:
    OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)

TILE_TOP = (106, 166, 248)      # #6aa6f8
TILE_BOT = (59, 111, 208)       # #3b6fd0
METAL_TOP = (255, 255, 255)     # #ffffff
METAL_BOT = (223, 232, 251)     # #dfe8fb
NAVY = (42, 91, 176)            # #2a5bb0
DARK_BG = (22, 24, 29)          # #16181d
CARD = (30, 33, 40)             # #1e2128
TEXT = (232, 234, 237)          # #e8eaed
MUTED = (154, 163, 178)         # #9aa3b2


def vgrad(w, h, top, bot):
    img = Image.new("RGB", (w, h))
    px = img.load()
    for y in range(h):
        t = y / max(h - 1, 1)
        r = int(top[0] + (bot[0] - top[0]) * t)
        g = int(top[1] + (bot[1] - top[1]) * t)
        b = int(top[2] + (bot[2] - top[2]) * t)
        for x in range(w):
            px[x, y] = (r, g, b)
    return img


def draw_icon(px, ss=4):
    """Return an RGBA icon of edge `px`, drawn in a 256 design space at ss x."""
    S = px * ss
    f = S / 256.0
    def s(v):  # scale a design-space coordinate
        return int(round(v * f))

    canvas = Image.new("RGBA", (S, S), (0, 0, 0, 0))

    # --- rounded tile with vertical gradient ---
    tile_mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(tile_mask).rounded_rectangle(
        [s(16), s(16), s(240), s(240)], radius=s(52), fill=255)
    tile = vgrad(S, S, TILE_TOP, TILE_BOT).convert("RGBA")
    canvas.paste(tile, (0, 0), tile_mask)

    # --- soft top sheen ---
    sheen = Image.new("L", (S, S), 0)
    sd = ImageDraw.Draw(sheen)
    sd.rounded_rectangle([s(16), s(16), s(240), s(128)], radius=s(52), fill=int(255 * 0.10))
    white = Image.new("RGBA", (S, S), (255, 255, 255, 255))
    # clip sheen to the tile shape
    sheen = Image.composite(sheen, Image.new("L", (S, S), 0), tile_mask)
    canvas.paste(white, (0, 0), sheen)

    d = ImageDraw.Draw(canvas)

    # --- shackle (metal U) ---
    metal = METAL_TOP
    sw = s(18)
    # top semicircle: circle center (128,92) r32 -> bbox (96,60,160,124)
    d.arc([s(96), s(60), s(160), s(124)], start=180, end=360, fill=metal, width=sw)
    # legs
    d.line([(s(96), s(90)), (s(96), s(118))], fill=metal, width=sw)
    d.line([(s(160), s(90)), (s(160), s(118))], fill=metal, width=sw)
    # round off shackle top ends
    r = sw // 2
    for cx in (96, 160):
        d.ellipse([s(cx) - r, s(92) - r, s(cx) + r, s(92) + r], fill=metal)

    # --- lock body with gradient ---
    body_mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(body_mask).rounded_rectangle(
        [s(78), s(110), s(178), s(192)], radius=s(18), fill=255)
    body = vgrad(S, S, METAL_TOP, METAL_BOT).convert("RGBA")
    canvas.paste(body, (0, 0), body_mask)

    # --- keyhole ---
    d = ImageDraw.Draw(canvas)
    d.ellipse([s(115), s(133), s(141), s(159)], fill=NAVY)       # circle r13 @ (128,146)
    d.polygon([(s(123), s(150)), (s(133), s(150)),
               (s(137), s(178)), (s(119), s(178))], fill=NAVY)    # tapered slot

    return canvas.resize((px, px), Image.LANCZOS)


def font(path_names, size):
    for name in path_names:
        p = os.path.join("C:\\Windows\\Fonts", name)
        if os.path.exists(p):
            try:
                return ImageFont.truetype(p, size)
            except Exception:
                pass
    return ImageFont.load_default()


# ---- icon PNGs ----
for size in (1024, 512, 256, 128, 64):
    draw_icon(size).save(os.path.join(OUT, f"icon-{size}.png"))
print("wrote icon PNGs")

# ---- multi-resolution .ico ----
# bitmap_format="bmp" matters: Tk's `wm iconbitmap` cannot read the PNG-compressed
# entries Pillow writes by default, so the window icon would silently not apply.
ico_base = draw_icon(256)
ico_base.save(os.path.join(OUT, "icon.ico"),
              sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
              bitmap_format="bmp")
print("wrote icon.ico")

# ---- README banner (self-contained, reads on light or dark GitHub) ----
W, H = 1340, 340
banner = Image.new("RGBA", (W, H), (0, 0, 0, 0))
card = Image.new("L", (W, H), 0)
ImageDraw.Draw(card).rounded_rectangle([0, 0, W - 1, H - 1], radius=40, fill=255)
bg = Image.new("RGBA", (W, H), DARK_BG + (255,))
banner.paste(bg, (0, 0), card)
# subtle accent hairline at the bottom
bd = ImageDraw.Draw(banner)

icon = draw_icon(200)
banner.paste(icon, (72, (H - 200) // 2), icon)

f_title = font(["segoeuib.ttf", "arialbd.ttf", "seguisb.ttf"], 112)
f_sub = font(["segoeui.ttf", "arial.ttf"], 32)
tx = 312
bd.text((tx, 108), "CryptBox", font=f_title, fill=TEXT)
bd.text((tx + 4, 234), "Encryption \u2022 password vault \u2022 post-quantum keys \u2022 TPM binding",
        font=f_sub, fill=MUTED)
banner.save(os.path.join(OUT, "logo-banner.png"))
print("wrote logo-banner.png")

print("done ->", OUT)
for n in sorted(os.listdir(OUT)):
    print("  ", n, os.path.getsize(os.path.join(OUT, n)), "bytes")
