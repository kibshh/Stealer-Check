"""Build the Cooked Raccoon artwork: mascot moods, app icon, logo lockups, wordmarks.

    python3 brand/build.py              # mascot moods + icon (standard library only)
    python3 brand/build.py --logos      # also the outlined logos/wordmarks (needs: pip install fonttools brotli)

Writes:
  seccon/static/brand/raccoon-<mood>.svg   mascot moods used by the dashboard
  seccon/static/brand/icon.svg             app icon / favicon
  seccon/static/brand/logo-dark.svg        logo lockup for dark backgrounds (dashboard sidebar)
  brand/logo-light.svg                     logo lockup for light backgrounds
  brand/wordmark-dark.svg, wordmark-light.svg

Edit the shapes and colours here, never the generated SVG files. See brand/BRAND.md.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "seccon" / "static" / "brand"
BRAND = ROOT / "brand"
BOLD_FONT = ROOT / "seccon" / "static" / "fonts" / "space-grotesk-700.woff2"

# colours (keep in sync with BRAND.md)
INK = "#0B1012"
HOOD = "#1C2629"
HOOD_HI = "#26343A"
HOOD_EDGE = "#3A4C53"
MINT = "#2EE6A8"
MINT_DEEP = "#0A7D59"
CORAL = "#FF6F59"
FUR = "#9AA7AD"
FUR_DARK = "#5C6A70"
EAR_RIM = "#C9D2D6"
WHITE = "#F2F6F5"
SMOKE = "#AAB4B8"

# all shapes are drawn on a 128 x 128 grid
EARS_AND_HOOD = (
    f'<path d="M27 40 C18 28 20 10 30 8 C40 6 50 16 54 26 Z" fill="{FUR_DARK}" stroke="{EAR_RIM}" stroke-width="3" stroke-linejoin="round"/>'
    f'<path d="M30 33 C26 25 27 16 32 15 C37 14 43 20 46 26 Z" fill="{INK}"/>'
    f'<path d="M101 40 C110 28 108 10 98 8 C88 6 78 16 74 26 Z" fill="{FUR_DARK}" stroke="{EAR_RIM}" stroke-width="3" stroke-linejoin="round"/>'
    f'<path d="M98 33 C102 25 101 16 96 15 C91 14 85 20 82 26 Z" fill="{INK}"/>'
    f'<path d="M64 16 C100 16 114 44 114 70 C114 98 92 116 64 116 C36 116 14 98 14 70 C14 44 28 16 64 16 Z" fill="{HOOD}" stroke="{HOOD_EDGE}" stroke-width="2"/>'
    f'<path d="M64 22 C94 22 106 46 106 66" fill="none" stroke="{HOOD_HI}" stroke-width="4" stroke-linecap="round"/>'
)

# mint hood rim, fur, white forehead stripe and brows, the bandit mask, muzzle and nose
FACE = (
    f'<ellipse cx="64" cy="72" rx="37" ry="33" fill="{MINT}"/>'
    f'<ellipse cx="64" cy="72" rx="34" ry="30" fill="{FUR}"/>'
    f'<path d="M58 43 Q64 39 70 43 L67 62 Q64 65 61 62 Z" fill="{WHITE}"/>'
    f'<path d="M36 60 Q46 51 57 58" fill="none" stroke="{WHITE}" stroke-width="4" stroke-linecap="round"/>'
    f'<path d="M92 60 Q82 51 71 58" fill="none" stroke="{WHITE}" stroke-width="4" stroke-linecap="round"/>'
    f'<path d="M31 72 C34 60 50 58 60 67 L64 69 L68 67 C78 58 94 60 97 72 C94 83 79 86 69 79 L64 77 L59 79 C49 86 34 83 31 72 Z" fill="{INK}"/>'
    f'<ellipse cx="64" cy="89" rx="17" ry="12" fill="{WHITE}"/>'
    f'<path d="M58.5 81 Q64 78 69.5 81 Q67 86 64 86.5 Q61 86 58.5 81 Z" fill="{INK}"/>'
)

# hoodie shoulders with mint drawstrings
BODY = (
    f'<path d="M10 128 C12 112 26 104 40 102 L88 102 C102 104 116 112 118 128 Z" fill="{HOOD}" stroke="{HOOD_EDGE}" stroke-width="2"/>'
    f'<path d="M52 108 L50 124" stroke="{MINT}" stroke-width="3" stroke-linecap="round"/>'
    f'<path d="M76 108 L78 124" stroke="{MINT}" stroke-width="3" stroke-linecap="round"/>'
    f'<circle cx="50" cy="125" r="2.6" fill="{MINT}"/><circle cx="78" cy="125" r="2.6" fill="{MINT}"/>'
)

_SPIRAL = "m-1 0 a1 1 0 1 1 2 0 a2.5 2.5 0 1 1 -5 0 a4 4 0 1 1 8 0"
_SMOKE = "Q{a} 24 {x} 18 Q{b} 12 {x} 4"

# eyes, mouth and the extra sign of each mood; the dashboard picks one per state (BRAND.md, "Mascot moods")
MOODS = {
    # resting: confident smirk
    "default": (
        f'<circle cx="46" cy="71" r="5" fill="{MINT}"/><circle cx="82" cy="71" r="5" fill="{MINT}"/>'
        f'<circle cx="44.4" cy="69.2" r="1.7" fill="{WHITE}"/><circle cx="80.4" cy="69.2" r="1.7" fill="{WHITE}"/>'
        f'<path d="M58 92 Q64 95.5 71 90.5" fill="none" stroke="{INK}" stroke-width="2.4" stroke-linecap="round"/>'),
    # all clear: happy closed eyes, grin, sparkle
    "clear": (
        f'<path d="M40 73 Q46 65 52 73" fill="none" stroke="{MINT}" stroke-width="3.4" stroke-linecap="round"/>'
        f'<path d="M76 73 Q82 65 88 73" fill="none" stroke="{MINT}" stroke-width="3.4" stroke-linecap="round"/>'
        f'<path d="M57 90 Q64 99 71 90 Z" fill="{INK}"/><path d="M60.5 93.5 Q64 97 67.5 93.5 Z" fill="{CORAL}"/>'
        f'<path d="M116 6 Q117 15 126 16 Q117 17 116 26 Q115 17 106 16 Q115 15 116 6 Z" fill="{MINT}"/>'),
    # scanning: narrowed eyes looking sideways, radar arcs
    "scanning": (
        f'<path d="M40.5 71 A5.5 5.5 0 0 0 51.5 71 Z" fill="{MINT}"/><path d="M76.5 71 A5.5 5.5 0 0 0 87.5 71 Z" fill="{MINT}"/>'
        f'<circle cx="49.5" cy="72.6" r="1.5" fill="{WHITE}"/><circle cx="85.5" cy="72.6" r="1.5" fill="{WHITE}"/>'
        f'<path d="M59 92 L69 92" stroke="{INK}" stroke-width="2.4" stroke-linecap="round"/>'
        f'<path d="M112 14 Q118 22 112 30" fill="none" stroke="{MINT}" stroke-width="3" stroke-linecap="round"/>'
        f'<path d="M118 8 Q128 22 118 36" fill="none" stroke="{MINT}" stroke-width="3" stroke-linecap="round" opacity="0.55"/>'),
    # found something (HIGH): wide eyes, "o" mouth, coral exclamation mark
    "alarmed": (
        f'<circle cx="46" cy="71" r="7" fill="{MINT}"/><circle cx="82" cy="71" r="7" fill="{MINT}"/>'
        f'<circle cx="46" cy="71" r="2.6" fill="{INK}"/><circle cx="82" cy="71" r="2.6" fill="{INK}"/>'
        f'<ellipse cx="64" cy="93" rx="3.2" ry="3.8" fill="{INK}"/>'
        f'<path d="M116 8 L116 26" stroke="{CORAL}" stroke-width="6" stroke-linecap="round"/><circle cx="116" cy="36" r="3.4" fill="{CORAL}"/>'),
    # cooked (CRITICAL): spiral eyes, wobbly mouth, smoke
    "cooked": (
        f'<path d="M46 71 {_SPIRAL}" fill="none" stroke="{MINT}" stroke-width="2" stroke-linecap="round"/>'
        f'<path d="M82 71 {_SPIRAL}" fill="none" stroke="{MINT}" stroke-width="2" stroke-linecap="round"/>'
        f'<path d="M58 93 Q61 90 64 93 Q67 96 70 93" fill="none" stroke="{INK}" stroke-width="2.4" stroke-linecap="round"/>'
        f'<path d="M14 30 {_SMOKE.format(a=8, b=20, x=14)}" fill="none" stroke="{SMOKE}" stroke-width="3" stroke-linecap="round"/>'
        f'<path d="M114 30 {_SMOKE.format(a=108, b=120, x=114)}" fill="none" stroke="{SMOKE}" stroke-width="3" stroke-linecap="round"/>'
        f'<path d="M64 12 Q60 8 64 4" fill="none" stroke="{SMOKE}" stroke-width="2.6" stroke-linecap="round"/>'),
}


def mascot(mood: str) -> str:
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" role="img" aria-label="Cooked Raccoon, {mood}">'
            f'{BODY}{EARS_AND_HOOD}{FACE}{MOODS[mood]}</svg>\n')


def icon_body() -> str:
    """The face on a rounded ink square, 64 x 64 (readable at 16 px)."""
    ears = (f'<path d="M5 24 C1 15 3 4 11 3 C18 2 23 8 25 14 Z" fill="{FUR_DARK}" stroke="{EAR_RIM}" stroke-width="2.4" stroke-linejoin="round"/>'
            f'<path d="M59 24 C63 15 61 4 53 3 C46 2 41 8 39 14 Z" fill="{FUR_DARK}" stroke="{EAR_RIM}" stroke-width="2.4" stroke-linejoin="round"/>')
    return (f'<rect width="64" height="64" rx="14" fill="{INK}"/>{ears}'
            f'<g transform="translate(-18.6 -18.4) scale(0.79)">{FACE}{MOODS["default"]}</g>')


def icon() -> str:
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="Cooked Raccoon">{icon_body()}</svg>\n'


# --- wordmark: "COOKED" over "RACCOON" in Space Grotesk Bold, turned into outlines -------------

def _line(font, text: str, size: float, tracking: float) -> tuple[str, float]:
    """SVG path of text on baseline y = 0, and its width. tracking is in 1/1000 em."""
    from fontTools.pens.svgPathPen import SVGPathPen
    from fontTools.pens.transformPen import TransformPen
    glyphs, cmap = font.getGlyphSet(), font.getBestCmap()
    s = size / font["head"].unitsPerEm
    pen, x = SVGPathPen(glyphs), 0.0
    for i, ch in enumerate(text):
        g = glyphs[cmap[ord(ch)]]
        g.draw(TransformPen(pen, (s, 0, 0, -s, x, 0)))
        x += g.width * s + (tracking * size / 1000 if i < len(text) - 1 else 0)
    return pen.getCommands(), x


def wordmark(font, top: str, bottom: str) -> tuple[str, float, float]:
    """Stacked wordmark, COOKED spaced out to RACCOON's width. Returns (svg body, width, height)."""
    size = 40
    cap = font["OS/2"].sCapHeight / font["head"].unitsPerEm * size
    d2, width = _line(font, "RACCOON", size, -10)
    lo, hi = -40.0, 400.0
    for _ in range(40):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if _line(font, "COOKED", size, mid)[1] < width else (lo, mid)
    d1, _ = _line(font, "COOKED", size, lo)
    gap = 0.28 * cap
    body = (f'<path transform="translate(0 {cap:.2f})" fill="{top}" d="{d1}"/>'
            f'<path transform="translate(0 {2 * cap + gap:.2f})" fill="{bottom}" d="{d2}"/>')
    return body, width, 2 * cap + gap


def lockup(font, top: str, bottom: str) -> str:
    wm, w, h = wordmark(font, top, bottom)
    ih = h * 1.25                      # the icon is a bit taller than the two lines
    pad = 0.35 * h
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {ih + pad + w:.1f} {ih:.1f}" role="img" aria-label="Cooked Raccoon">'
            f'<g transform="scale({ih / 64:.4f})">{icon_body()}</g>'
            f'<g transform="translate({ih + pad:.2f} {(ih - h) / 2:.2f})">{wm}</g></svg>\n')


def main() -> None:
    STATIC.mkdir(parents=True, exist_ok=True)
    for mood in MOODS:
        (STATIC / f"raccoon-{mood}.svg").write_text(mascot(mood))
    (STATIC / "icon.svg").write_text(icon())
    print(f"mascot moods + icon -> {STATIC.relative_to(ROOT)}")
    if "--logos" in sys.argv:
        from fontTools.ttLib import TTFont
        font = TTFont(BOLD_FONT)
        for name, top, bottom in (("dark", MINT, WHITE), ("light", MINT_DEEP, INK)):
            wm, w, h = wordmark(font, top, bottom)
            (BRAND / f"wordmark-{name}.svg").write_text(
                f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:.1f} {h:.1f}" role="img" aria-label="Cooked Raccoon">{wm}</svg>\n')
            target = STATIC if name == "dark" else BRAND
            (target / f"logo-{name}.svg").write_text(lockup(font, top, bottom))
        print(f"logos + wordmarks -> {STATIC.relative_to(ROOT)}, {BRAND.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
