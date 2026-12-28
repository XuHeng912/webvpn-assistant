"""Generate extension icons (16/48/128 px) with Pillow.

Design: rounded deep-blue tile, white "H", green status dot on 48/128.
Run:  python tools/make_icons.py
"""
from PIL import Image, ImageDraw, ImageFont
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "icons")

BG = (23, 56, 138, 255)      # deep blue
BORDER = (255, 255, 255, 255)
LETTER = (255, 255, 255, 255)
DOT = (76, 199, 116, 255)    # green

FONT_CANDIDATES = [
    "C:/Windows/Fonts/arialbd.ttf",
    "C:/Windows/Fonts/arial.ttf",
    "C:/Windows/Fonts/seguisb.ttf",
]


def load_font(size):
    for path in FONT_CANDIDATES:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size)
            except OSError:
                continue
    return ImageFont.load_default()


def make_icon(size):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    radius = max(2, int(size * 0.18))
    d.rounded_rectangle([0, 0, size - 1, size - 1], radius=radius, fill=BG)

    # inner white border
    bw = max(1, size // 24)
    inset = max(1, int(size * 0.045))
    d.rounded_rectangle(
        [inset, inset, size - 1 - inset, size - 1 - inset],
        radius=max(1, radius - inset),
        outline=BORDER,
        width=bw,
    )

    # big "H"
    font = load_font(int(size * 0.56))
    bbox = d.textbbox((0, 0), "H", font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    d.text(
        ((size - tw) / 2 - bbox[0], (size - th) / 2 - bbox[1]),
        "H",
        font=font,
        fill=LETTER,
    )

    # status dot (skip on tiny icon)
    if size >= 48:
        r = size * 0.09
        cx, cy = size * 0.80, size * 0.20
        d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=DOT)

    return img


def main():
    os.makedirs(OUT, exist_ok=True)
    for size in (16, 48, 128):
        img = make_icon(size)
        path = os.path.join(OUT, "icon%d.png" % size)
        img.save(path)
        print("wrote", path)


if __name__ == "__main__":
    main()
