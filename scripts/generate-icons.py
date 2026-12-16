#!/usr/bin/env python3
"""Generate all binary icon/logo assets for AppLock by Biplop.

Windows icons are generated at build time (in CI and locally) rather
than stored in git; the relay PWA icons are generated into
SecureAppLocker.Relay/wwwroot. Design: a clean rounded-square gradient
(violet #6D28D9 -> rose #BE185D) with a minimal white padlock. Tray
variants differ by accent colour and a small badge so state is
readable at 16px. (Internal project/path names keep the legacy
SecureAppLocker name; only the product brand changed.)

Requires Pillow:  pip install Pillow
Usage:            python scripts/generate-icons.py
"""

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
S = 1024  # supersample canvas; downscaled for crisp edges
ICO_SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]

VIOLET = (109, 40, 217)   # #6D28D9 (brand primary)
ROSE = (190, 24, 93)      # #BE185D (brand secondary)
GREEN = (22, 163, 74)     # #16A34A
AMBER = (217, 119, 6)     # #D97706
GRAY = (100, 116, 139)    # #64748B
WHITE = (255, 255, 255)


def lerp(a, b, t):
    return tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))


def gradient(size, top_left, bottom_right):
    """Diagonal linear gradient (built small, upscaled smoothly)."""
    small = 256
    img = Image.new("RGB", (small, small))
    px = img.load()
    for y in range(small):
        for x in range(small):
            px[x, y] = lerp(top_left, bottom_right,
                             (x + y) / (2 * (small - 1)))
    return img.resize((size, size), Image.BILINEAR)


def rounded_mask(size, radius_ratio=0.22):
    mask = Image.new("L", (size, size), 0)
    d = ImageDraw.Draw(mask)
    d.rounded_rectangle([0, 0, size - 1, size - 1],
                        radius=int(size * radius_ratio), fill=255)
    return mask


def draw_lock(d, cx, cy, scale, hole_colour, open_shackle=False):
    """Minimal white padlock centred at (cx, cy); scale = body width px."""
    body_w = scale
    body_h = scale * 0.78
    body_x0, body_y0 = cx - body_w / 2, cy - body_h * 0.18
    body_x1, body_y1 = cx + body_w / 2, body_y0 + body_h

    # Shackle: thick arc above the body. Open variant is lifted/tilted by
    # shifting it right and leaving a gap on the right side.
    sh_w = body_w * 0.62
    sh_h = body_h * 0.95
    shift = body_w * 0.10 if open_shackle else 0
    lift = body_h * 0.10 if open_shackle else 0
    bbox = [cx - sh_w / 2 + shift, body_y0 - sh_h + body_h * 0.22 - lift,
            cx + sh_w / 2 + shift, body_y0 + body_h * 0.22 - lift]
    width = max(8, int(body_w * 0.13))
    end = 320 if open_shackle else 360
    d.arc(bbox, start=180, end=end, fill=WHITE, width=width)
    # Round caps at shackle feet.
    r = width / 2
    for fx in (bbox[0] + r, bbox[2] - r):
        fy = bbox[3] - (bbox[3] - bbox[1]) / 2
        d.ellipse([fx - r, fy - r, fx + r, fy + r], fill=WHITE)

    # Body.
    d.rounded_rectangle([body_x0, body_y0, body_x1, body_y1],
                        radius=int(body_w * 0.16), fill=WHITE)
    # Keyhole.
    kr = body_w * 0.11
    kx, ky = cx, body_y0 + body_h * 0.42
    d.ellipse([kx - kr, ky - kr, kx + kr, ky + kr], fill=hole_colour)
    stem_w = kr * 0.9
    d.rounded_rectangle([kx - stem_w / 2, ky, kx + stem_w / 2,
                         ky + body_h * 0.30], radius=int(stem_w / 2),
                        fill=hole_colour)


def badge(d, size, colour, kind):
    """Small state badge, bottom-right."""
    r = size * 0.20
    cx, cy = size - r - size * 0.04, size - r - size * 0.04
    ring = max(6, int(size * 0.025))
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=colour,
              outline=WHITE, width=ring)
    w = max(6, int(size * 0.035))
    if kind == "pause":
        for dx in (-0.32, 0.32):
            x = cx + dx * r
            d.line([x, cy - r * 0.45, x, cy + r * 0.45], fill=WHITE, width=w)
    elif kind == "off":
        d.line([cx - r * 0.45, cy + r * 0.45, cx + r * 0.45, cy - r * 0.45],
               fill=WHITE, width=w)
    elif kind == "check":
        d.line([cx - r * 0.45, cy, cx - r * 0.12, cy + r * 0.38],
               fill=WHITE, width=w)
        d.line([cx - r * 0.12, cy + r * 0.38, cx + r * 0.48, cy - r * 0.42],
               fill=WHITE, width=w)
    elif kind == "usb":
        d.ellipse([cx - r * 0.22, cy - r * 0.22, cx + r * 0.22, cy + r * 0.22],
                  fill=WHITE)


def make_icon(top_left=VIOLET, bottom_right=ROSE, badge_colour=None,
              badge_kind=None, open_shackle=False, output_size=256):
    base = gradient(S, top_left, bottom_right).convert("RGBA")
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    img.paste(base, (0, 0), rounded_mask(S))
    d = ImageDraw.Draw(img)
    hole = lerp(top_left, bottom_right, 0.5)
    draw_lock(d, S / 2, S * 0.54, S * 0.46, hole, open_shackle=open_shackle)
    if badge_colour is not None:
        badge(d, S, badge_colour, badge_kind)
    return img.resize((output_size, output_size), Image.LANCZOS)


def make_maskable_icon(output_size=512):
    """PWA maskable icon: full-bleed gradient (the platform applies
    its own mask, so no rounded corners / transparency) with the
    lock kept inside the central safe zone (~80% diameter circle),
    so circle/squircle crops never clip it."""
    img = gradient(S, VIOLET, ROSE).convert("RGBA")
    d = ImageDraw.Draw(img)
    hole = lerp(VIOLET, ROSE, 0.5)
    draw_lock(d, S / 2, S * 0.52, S * 0.34, hole)
    return img.resize((output_size, output_size), Image.LANCZOS)


def save_ico(img, rel_path):
    path = ROOT / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    img.save(path, format="ICO", sizes=ICO_SIZES)
    print(f"  {rel_path}")


def save_png(img, rel_path, size):
    path = ROOT / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    img.resize(size, Image.LANCZOS).save(path, format="PNG")
    print(f"  {rel_path} ({size[0]}x{size[1]})")


def main():
    print("Generating icons...")
    main_icon = make_icon()

    # Application icons (identical everywhere).
    for rel in [
        "SecureAppLocker.Manager/icon.ico",
        "SecureAppLocker.Manager/Assets/logo.ico",
        "SecureAppLocker.Service/icon.ico",
        "SecureAppLocker.Service/Assets/logo.ico",
        "SecureAppLocker.UI/icon.ico",
        "SecureAppLocker.UI/Assets/logo.ico",
    ]:
        save_ico(main_icon, rel)
    save_png(main_icon, "SecureAppLocker.Manager/Assets/logo.png", (256, 256))

    # Package manifest tiles (referenced by Package.appxmanifest).
    for project in ("SecureAppLocker.Manager", "SecureAppLocker.UI"):
        save_png(main_icon, f"{project}/Assets/StoreLogo.png", (50, 50))
        save_png(main_icon, f"{project}/Assets/Square44x44Logo.png", (44, 44))
        save_png(main_icon, f"{project}/Assets/Square150x150Logo.png", (150, 150))
        save_png(main_icon, f"{project}/Assets/Wide310x150Logo.png", (310, 150))
        save_png(main_icon, f"{project}/Assets/SplashScreen.png", (620, 300))

    # Relay PWA icons (shared wwwroot for both relay implementations).
    pwa_icon = make_icon(output_size=512)
    save_png(pwa_icon, "SecureAppLocker.Relay/wwwroot/icon-192.png",
             (192, 192))
    save_png(pwa_icon, "SecureAppLocker.Relay/wwwroot/icon-512.png",
             (512, 512))
    save_png(make_maskable_icon(),
             "SecureAppLocker.Relay/wwwroot/icon-maskable-512.png",
             (512, 512))

    # Tray state icons. Active uses the brand gradient; the other
    # states keep their semantic colours (green/amber/gray) with
    # gradients that sit coherently next to violet/rose, and USB
    # uses a lighter violet -> rose so it reads as "brand, key in".
    tray = {
        "tray_active.ico": make_icon(),
        "tray_unlocked.ico": make_icon(GREEN, (5, 150, 105), GREEN,
                                       "check", open_shackle=True),
        "tray_paused.ico": make_icon(AMBER, (234, 88, 12), AMBER, "pause"),
        "tray_disabled.ico": make_icon(GRAY, (71, 85, 105), GRAY, "off"),
        "tray_usb.ico": make_icon((124, 58, 237), ROSE, VIOLET, "usb"),
    }
    for name, img in tray.items():
        save_ico(img, f"SecureAppLocker.UI/Assets/Tray/{name}")

    print("Done.")


if __name__ == "__main__":
    main()
