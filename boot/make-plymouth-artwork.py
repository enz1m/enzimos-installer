#!/usr/bin/env python3
"""Regenerate the enzimOS Plymouth theme artwork.

Usage: make-plymouth-artwork.py BRAND_DIR OUTPUT_DIR

BRAND_DIR is the brand directory of the enzimOS icon theme, which holds
enzimos-lockup-stacked.svg. Needs Pillow and rsvg-convert.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw

INK = (0x1C, 0x1C, 0x1C)
PAPER = (0xF1, 0xF0, 0xEE)
TRACK = (0xD9, 0xD7, 0xD2)
FIELD = (0xFF, 0xFF, 0xFF)
ERROR = (0xB3, 0x26, 0x1E)
# Plymouth scales with bilinear sampling, which aliases the logo's grain below
# about two-thirds size, so the script picks the smallest tier at least as large
# as the target.
LOCKUP_TIERS = (256, 384, 512, 768)
SMALL_TIERS = (16, 24, 32)
# Field corner radius and border for screens up to 1300, 1800 and beyond.
FIELD_TIERS = ((10, 2), (14, 3), (20, 4))
SUPER = 4


def save(image, path):
    image.save(path, optimize=True)


def lockups(brand, out):
    with tempfile.TemporaryDirectory() as tmp:
        raster = Path(tmp) / "lockup.png"
        subprocess.run(["rsvg-convert", "-h", str(max(LOCKUP_TIERS) * SUPER), "-o", str(raster),
                        str(brand / "enzimos-lockup-stacked.svg")], check=True)
        full = Image.open(raster).convert("RGBA")
        full = full.crop(full.getbbox())
        for height in LOCKUP_TIERS:
            width = round(full.width * height / full.height)
            save(full.resize((width, height), Image.LANCZOS), out / f"lockup-{height}.png")


def polygon(draw, points, colour):
    draw.polygon([(x * SUPER, y * SUPER) for x, y in points], fill=colour)


def chips(out):
    # Irregular grain chips, like the ones the mark erodes into.
    shapes = (
        ((.20, 0), (.90, .15), (1, .70), (.55, 1), (0, .75), (.05, .25)),
        ((.35, 0), (1, .30), (.85, .90), (.25, 1), (0, .45)),
        ((.10, .10), (.70, 0), (1, .50), (.65, 1), (0, .85)),
        ((.45, 0), (1, .20), (1, .80), (.40, 1), (0, .55), (.10, .15)),
        ((0, .20), (.60, 0), (.95, .35), (.80, 1), (.15, .90)),
        ((.30, .05), (.95, 0), (.90, .65), (.50, 1), (0, .70)),
    )
    for index, shape in enumerate(shapes):
        for size in SMALL_TIERS:
            image = Image.new("RGBA", (size * SUPER, size * SUPER), (0, 0, 0, 0))
            polygon(ImageDraw.Draw(image), [(x * size, y * size) for x, y in shape], INK)
            save(image.resize((size, size), Image.LANCZOS), out / f"chip-{index}-{size}.png")


def caps(out):
    # An outlined upward arrow over a bar: the Caps Lock key symbol.
    for size in SMALL_TIERS:
        image = Image.new("RGBA", (size * SUPER, size * SUPER), (0, 0, 0, 0))
        draw = ImageDraw.Draw(image)
        s = size * SUPER
        line = max(SUPER, round(s * 0.095))
        arrow = [(.50, .10), (.12, .52), (.32, .52), (.32, .70), (.68, .70), (.68, .52), (.88, .52)]
        draw.line([(x * s, y * s) for x, y in arrow + [arrow[0]]], fill=INK, width=line, joint="curve")
        draw.rectangle([.32 * s, .82 * s, .68 * s, .82 * s + line], fill=INK)
        save(image.resize((size, size), Image.LANCZOS), out / f"caps-{size}.png")


def switches(out):
    # What the disk prompt can switch to: a key, and a field with hidden characters.
    for size in SMALL_TIERS:
        s = size * SUPER
        line = max(SUPER, round(s * 0.095))
        image = Image.new("RGBA", (s, s), (0, 0, 0, 0))
        draw = ImageDraw.Draw(image)
        draw.ellipse([.46 * s, .06 * s, .94 * s, .54 * s], outline=PAPER, width=line)
        draw.line([(.53 * s, .47 * s), (.10 * s, .90 * s)], fill=PAPER, width=line)
        draw.line([(.12 * s, .88 * s), (.27 * s, .97 * s)], fill=PAPER, width=line)
        draw.line([(.28 * s, .72 * s), (.43 * s, .84 * s)], fill=PAPER, width=line)
        save(image.resize((size, size), Image.LANCZOS), out / f"key-{size}.png")
        image = Image.new("RGBA", (s, s), (0, 0, 0, 0))
        draw = ImageDraw.Draw(image)
        draw.rounded_rectangle([.04 * s, .24 * s, .96 * s, .76 * s], .10 * s, outline=PAPER, width=line)
        for x in (.29, .50, .71):
            draw.ellipse([(x - .05) * s, .45 * s, (x + .05) * s, .55 * s], fill=PAPER)
        save(image.resize((size, size), Image.LANCZOS), out / f"hidden-{size}.png")


def field_boxes(out):
    # Nine-slice sources: the script crops corners of RADIUS and stretches the
    # one-pixel middle row and column.
    for tier, (radius, border) in enumerate(FIELD_TIERS):
        for name, edge in (("field", INK), ("field-error", ERROR)):
            size = 2 * radius + 1
            image = Image.new("RGBA", (size * SUPER, size * SUPER), (0, 0, 0, 0))
            draw = ImageDraw.Draw(image)
            extent = size * SUPER - 1
            draw.rounded_rectangle([0, 0, extent, extent], radius * SUPER, fill=edge)
            inset = border * SUPER
            draw.rounded_rectangle([inset, inset, extent - inset, extent - inset],
                                   (radius - border) * SUPER, fill=FIELD)
            save(image.resize((size, size), Image.LANCZOS), out / f"{name}-{tier}.png")


def pixels(out):
    for name, colour in (("ink", INK), ("track", TRACK)):
        save(Image.new("RGBA", (1, 1), (*colour, 255)), out / f"{name}.png")


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    brand, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    lockups(brand, out)
    chips(out)
    caps(out)
    switches(out)
    field_boxes(out)
    pixels(out)


if __name__ == "__main__":
    main()
