#!/usr/bin/env python3
"""Generate the AetherMesh Android launcher icons.

Design (own artwork, minimal): a geometric æ -- a-bowl, shared stem,
e-bowl -- in white on deep navy, with three teal mesh nodes sitting
on the letterform. The same geometry lives in ``ic_launcher.svg``
(source) and in the adaptive-icon vector drawables under
``res/drawable/`` (what API 26+ launchers actually render, via
``res/mipmap-anydpi-v26/ic_launcher.xml``). This script rasterises
the legacy per-density PNGs plus a 512px store/listing icon.

Geometry is in the 108x108 adaptive-icon canvas; the foreground
spans x 21-85, y 33-79, inside the safe zone, so circle/squircle/
teardrop masks never clip it. Rendered at 8x and downscaled.

    python3 crates/aether-app/android/make_icon.py
"""

from pathlib import Path

from PIL import Image, ImageDraw

HERE = Path(__file__).resolve().parent

NAVY = (10, 22, 48, 255)  # #0A1630
WHITE = (255, 255, 255, 255)
TEAL = (0, 208, 156, 255)  # #00D09C

# density -> launcher icon size in px (Android launcher icon sizes)
DENSITIES = {
    "mipmap-mdpi": 48,
    "mipmap-hdpi": 72,
    "mipmap-xhdpi": 96,
    "mipmap-xxhdpi": 144,
    "mipmap-xxxhdpi": 192,
}

SS = 8  # supersample factor over the 108 canvas


def draw_icon() -> Image.Image:
    """The full icon (background + foreground) at 108*SS px."""
    size = 108 * SS
    im = Image.new("RGBA", (size, size), NAVY)
    d = ImageDraw.Draw(im)

    def line(p, q, w):
        d.line(
            [p[0] * SS, p[1] * SS, q[0] * SS, q[1] * SS],
            fill=WHITE,
            width=int(w * SS),
        )

    def arc(box, start, end, w):
        d.arc([c * SS for c in box], start, end, fill=WHITE, width=int(w * SS))

    stroke = 6
    arc((21, 39, 55, 73), 0, 360, stroke)  # a-bowl (centre 38,56 r14)
    line((52, 39), (52, 73), stroke)  # shared stem
    arc((51, 39, 85, 73), 36, 360, stroke)  # e-bowl (centre 68,56 r14)
    line((54, 56), (82, 56), stroke)  # e-bar

    for x, y in [(38, 37), (68, 37), (52, 75)]:  # mesh nodes
        r = 4.2
        d.ellipse(
            [(x - r) * SS, (y - r) * SS, (x + r) * SS, (y + r) * SS],
            fill=TEAL,
            outline=NAVY,
            width=int(1.5 * SS),
        )
    return im


def main() -> None:
    master = draw_icon()
    for density, size in DENSITIES.items():
        out_dir = HERE / "res" / density
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / "ic_launcher.png"
        master.resize((size, size), Image.LANCZOS).save(
            out_path, format="PNG", optimize=True
        )
        print(f"wrote {out_path} {size}x{size}")
    store = HERE / "ic_launcher_512.png"
    master.resize((512, 512), Image.LANCZOS).save(
        store, format="PNG", optimize=True
    )
    print(f"wrote {store} 512x512")


if __name__ == "__main__":
    main()
