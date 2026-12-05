"""Generate a LinkedIn-ready terminal demo GIF for jlogtriage."""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

WIDTH, HEIGHT = 960, 540
FPS = 8
OUT = Path(__file__).with_name("jlogtriage-demo.gif")

BG = (18, 22, 28)
PANEL = (28, 34, 42)
BORDER = (55, 65, 78)
GREEN = (80, 220, 140)
CYAN = (110, 200, 230)
MUTED = (140, 150, 165)
WHITE = (230, 235, 240)
AMBER = (255, 190, 90)
RED = (255, 120, 120)
TITLE = (255, 255, 255)

COMMAND = "jlogtriage app.log --html report.html"
REPORT_LINES = [
    "jlogtriage report",
    "============================================================",
    "Events scanned : 1284",
    "Levels         : ERROR=42, WARN=18, INFO=1224",
    "Fail signal    : yes",
    "",
    "Top issues",
    "------------------------------------------------------------",
    " 1. [hikaricp] x18  Connection is not available...",
    " 2. [timeout]  x12  SocketTimeoutException",
    " 3. [ssl]      x5   SSLHandshakeException",
    " 4. [jvm]      x2   OutOfMemoryError: Java heap space",
    "",
    "Secrets redacted. HTML report written.",
]


def load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\lucon.ttf",
        r"C:\Windows\Fonts\cour.ttf",
    ]
    if bold:
        candidates = [
            r"C:\Windows\Fonts\consolab.ttf",
            r"C:\Windows\Fonts\courbd.ttf",
        ] + candidates
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default()


def draw_chrome(draw: ImageDraw.ImageDraw, font_sm: ImageFont.ImageFont) -> None:
    draw.rounded_rectangle([36, 70, WIDTH - 36, HEIGHT - 36], radius=16, fill=PANEL, outline=BORDER, width=2)
    # traffic lights
    for i, color in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        x = 58 + i * 22
        draw.ellipse([x, 88, x + 12, 100], fill=color)
    draw.text((140, 84), "jlogtriage — application log triage", fill=MUTED, font=font_sm)


def new_frame() -> tuple[Image.Image, ImageDraw.ImageDraw]:
    img = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(img)
    # subtle top brand bar
    draw.rectangle([0, 0, WIDTH, 52], fill=(24, 30, 38))
    return img, draw


def wrap_prompt(typed: str) -> list[tuple[str, tuple[int, int, int]]]:
    return [
        ("$ ", GREEN),
        (typed, WHITE),
    ]


def render_terminal(
    typed: str,
    report_count: int,
    *,
    cursor_on: bool,
    footer: str | None = None,
) -> Image.Image:
    font = load_font(20)
    font_sm = load_font(16)
    font_title = load_font(22, bold=True)
    img, draw = new_frame()
    draw.text((36, 14), "jlogtriage", fill=TITLE, font=font_title)
    draw.text((180, 18), "Java / Tomcat / WildFly / HikariCP app logs", fill=MUTED, font=font_sm)
    draw_chrome(draw, font_sm)

    x, y = 58, 120
    for text, color in wrap_prompt(typed):
        draw.text((x, y), text, fill=color, font=font)
        bbox = draw.textbbox((x, y), text, font=font)
        x = bbox[2]
    if cursor_on and report_count == 0:
        draw.rectangle([x + 2, y + 2, x + 10, y + 20], fill=GREEN)

    y = 160
    for line in REPORT_LINES[:report_count]:
        if line.startswith(" 1.") or "[hikaricp]" in line:
            color = AMBER
        elif line.startswith(" 2.") or "[timeout]" in line:
            color = CYAN
        elif line.startswith(" 3.") or "[ssl]" in line:
            color = RED
        elif line.startswith(" 4.") or "[jvm]" in line:
            color = RED
        elif line.startswith("Fail") or line.startswith("jlogtriage"):
            color = GREEN
        elif line.startswith("=") or line.startswith("-"):
            color = BORDER
        else:
            color = WHITE
        draw.text((58, y), line, fill=color, font=font_sm)
        y += 22

    if footer:
        draw.text((58, HEIGHT - 64), footer, fill=GREEN, font=font_sm)

    return img


def main() -> None:
    frames: list[Image.Image] = []

    # Title beat
    for i in range(6):
        frames.append(render_terminal("", 0, cursor_on=(i % 2 == 0)))

    # Type command
    for i in range(1, len(COMMAND) + 1):
        frames.append(render_terminal(COMMAND[:i], 0, cursor_on=True))
        if i % 2 == 0:
            frames.append(render_terminal(COMMAND[:i], 0, cursor_on=False))

    # Pause before output
    for i in range(4):
        frames.append(render_terminal(COMMAND, 0, cursor_on=(i % 2 == 0)))

    # Reveal report
    for n in range(1, len(REPORT_LINES) + 1):
        frames.append(render_terminal(COMMAND, n, cursor_on=False))
        frames.append(render_terminal(COMMAND, n, cursor_on=False))

    # Hold final + CTA
    for _ in range(10):
        frames.append(
            render_terminal(
                COMMAND,
                len(REPORT_LINES),
                cursor_on=False,
                footer="github.com/Roamil-Ahmad/jlogtriage",
            )
        )

    frames[0].save(
        OUT,
        save_all=True,
        append_images=frames[1:],
        duration=int(1000 / FPS),
        loop=0,
        optimize=True,
    )
    size_kb = OUT.stat().st_size / 1024
    print(f"Wrote {OUT} ({size_kb:.1f} KB, {len(frames)} frames)")


if __name__ == "__main__":
    main()
