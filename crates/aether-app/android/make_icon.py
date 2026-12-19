#!/usr/bin/env python3
"""Generate the aether Android launcher icons.

Reads the shipped rocket sticker (``../../assets/stickers/rocket.png``,
itself a real PNG: a purple rounded square with a white triangle) and
resamples it to every Android launcher density. The source is 256x256,
so every output (48-192 px) is a downscale -- nothing is upscaled or
invented. Re-run after the source sticker changes:

    python3 crates/aether-app/android/make_icon.py
"""

from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
APP_DIR = HERE.parent
SOURCE = APP_DIR / "assets" / "stickers" / "rocket.png"

# density -> launcher icon size in px (Android launcher icon sizes)
DENSITIES = {
    "mipmap-mdpi": 48,
    "mipmap-hdpi": 72,
    "mipmap-xhdpi": 96,
    "mipmap-xxhdpi": 144,
    "mipmap-xxxhdpi": 192,
}


def main() -> None:
    source = Image.open(SOURCE)
    if source.mode != "RGBA":
        source = source.convert("RGBA")
    print(f"source: {SOURCE} {source.size[0]}x{source.size[1]} {source.mode}")
    for density, size in DENSITIES.items():
        out_dir = HERE / "res" / density
        out_dir.mkdir(parents=True, exist_ok=True)
        icon = source.resize((size, size), Image.LANCZOS)
        out_path = out_dir / "ic_launcher.png"
        icon.save(out_path, format="PNG", optimize=True)
        print(f"wrote {out_path} {size}x{size}")


if __name__ == "__main__":
    main()
