#!/usr/bin/env python3
"""
Reproducible Tier L Executive A4 PDF Handbook Builder.

Compiles the enterprise-neutral Architecture-as-Code suite (`docs/architecture/`)
into a pure-vector A4 PDF handbook using `pandoc --no-highlight` wrapped in a
minimal custom HTML5 template and rendered via `weasyprint`.

Fail-closed guarantees:
  - Rejects Unicode U+2194 arrows anywhere in included Markdown sources.
  - Rejects any referenced SVG containing `<foreignObject>` tags.
  - Fails with non-zero exit status if WeasyPrint emits any warning/error to stderr.
  - Writes output strictly to gitignored `dist/docs/` by default.
"""

from __future__ import annotations

import argparse
import html
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Sequence, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
ARCH_DIR = ROOT_DIR / "docs" / "architecture"
DEFAULT_CSS = ARCH_DIR / "pdf" / "print.css"
DEFAULT_OUTPUT = (
    ROOT_DIR / "dist" / "docs" / "distributed_firewall_marketplace_architecture_handbook.pdf"
)

IMG_LINK_RE = re.compile(r"!\[([^\]]*)\]\(([^)]+)\)")


def discover_handbook_chapters(arch_dir: Path) -> List[Path]:
    """Return ordered list of Tier L architecture Markdown chapters."""
    chapters: List[Path] = [
        arch_dir / "arc42_architecture.md",
        arch_dir / "state_transitions_and_threats.md",
        arch_dir / "status_and_capability_summary.md",
        arch_dir / "adr" / "README.md",
    ]
    adr_dir = arch_dir / "adr"
    if adr_dir.is_dir():
        chapters.extend(sorted(adr_dir.glob("ADR-*.md")))
    return chapters


def _rewrite_images_and_validate(md_path: Path, arch_dir: Path) -> Tuple[str, List[str]]:
    """Validate typography/SVGs and rewrite relative image paths to absolute file URIs for WeasyPrint."""
    errors: List[str] = []
    text = md_path.read_text(encoding="utf-8")

    if "\u2194" in text:
        errors.append(f"{md_path}: contains WeasyPrint-unsafe Unicode U+2194 arrow")

    def _replace_img(match: re.Match[str]) -> str:
        alt_text = match.group(1)
        raw_target = match.group(2).strip()
        if raw_target.startswith(("http://", "https://", "data:", "file://")):
            return match.group(0)

        rel_target = raw_target.split()[0]
        resolved = (md_path.parent / rel_target).resolve()
        if not resolved.is_file():
            errors.append(f"{md_path}: missing image target '{raw_target}'")
            return match.group(0)

        if resolved.suffix.lower() == ".svg":
            svg_body = resolved.read_text(encoding="utf-8", errors="ignore")
            if "<foreignobject" in svg_body.lower():
                errors.append(f"{resolved}: PDF-unsafe <foreignObject> detected")

        return f"![{alt_text}]({resolved.as_uri()})"

    rewritten = IMG_LINK_RE.sub(_replace_img, text)
    return rewritten, errors


def render_markdown_fragment(markdown_text: str, *, id_prefix: str) -> str:
    """Convert Markdown to an HTML5 fragment using pandoc without standalone CSS."""
    proc = subprocess.run(
        [
            "pandoc",
            "--from=gfm",
            "--to=html5",
            "--no-highlight",
            f"--id-prefix={id_prefix}-",
        ],
        input=markdown_text,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"pandoc failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def compute_adr_range(chapters: Sequence[Path]) -> str:
    """Compute human-readable ADR range label (e.g., 'ADR-001 through ADR-007') from discovered chapters."""
    adr_ids: List[str] = []
    for ch in chapters:
        m_adr = re.match(r"^(ADR-\d{3})\b", ch.name)
        if m_adr:
            adr_ids.append(m_adr.group(1))
    if not adr_ids:
        return "none"
    if len(adr_ids) == 1:
        return adr_ids[0]
    return f"{adr_ids[0]} through {adr_ids[-1]}"


def preflight_pdf_sources(
    *,
    arch_dir: Path = ARCH_DIR,
    css_path: Path = DEFAULT_CSS,
) -> Tuple[List[Tuple[Path, str]], str]:
    """Validate chapter discovery, CSS, image existence, zero <foreignObject>, and zero U+2194."""
    chapters = discover_handbook_chapters(arch_dir)
    missing = [str(p) for p in chapters if not p.is_file()]
    if missing:
        raise FileNotFoundError(f"Missing handbook chapter(s): {', '.join(missing)}")
    if not css_path.is_file():
        raise FileNotFoundError(f"Missing print CSS: {css_path}")

    all_errors: List[str] = []
    rewritten_chapters: List[Tuple[Path, str]] = []
    for ch in chapters:
        rewritten, errs = _rewrite_images_and_validate(ch, arch_dir)
        all_errors.extend(errs)
        if not errs:
            rewritten_chapters.append((ch, rewritten))

    if all_errors:
        raise ValueError("Pre-flight PDF hygiene failed:\n  - " + "\n  - ".join(all_errors))

    return rewritten_chapters, compute_adr_range(chapters)


def build_html_document(
    chapter_fragments: Sequence[Tuple[str, str]],
    *,
    css_path: Path,
    title: str,
    subtitle: str,
    author: str,
    doc_date: str,
    adr_range: str = "ADR-001 through ADR-007",
) -> str:
    """Wrap rendered HTML5 chapter fragments in a minimal custom HTML5 shell."""
    sections = []
    for chapter_id, fragment in chapter_fragments:
        sections.append(f'<section class="chapter" id="{html.escape(chapter_id)}">\n{fragment}\n</section>')

    cover_html = f"""<div class="cover-page">
  <div class="cover-kicker">Tier L Architecture-as-Code Handbook</div>
  <h1 class="cover-title">{html.escape(title)}</h1>
  <p class="cover-subtitle">{html.escape(subtitle)}</p>
  <div class="cover-divider"></div>
  <div class="cover-summary-box">
    <strong>Included Layers:</strong> arc42 Software Architecture Document (12 sections with DDD Bounded Contexts, Qualitative H/M/L TCO, Two-Layer Support Boundary, and 4-Gate Adoption Model), Pure-Vector C4 &amp; Runtime Sequence Diagrams, Day-2 State-Transition Matrices &amp; STRIDE Sink Map, Deterministic Live Capability Summary, and MADR 4.0 Architecture Decision Records ({html.escape(adr_range)}) with Re-Check / Invalidation Triggers.
  </div>
  <div class="cover-meta">Author: {html.escape(author)} | Date: {html.escape(doc_date)}</div>
</div>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{html.escape(title)}</title>
  <link rel="stylesheet" href="{css_path.resolve().as_uri()}" />
</head>
<body>
{cover_html}
{''.join(sections)}
</body>
</html>
"""


def build_pdf(
    *,
    arch_dir: Path = ARCH_DIR,
    css_path: Path = DEFAULT_CSS,
    output_pdf: Path = DEFAULT_OUTPUT,
    author: str = "Arjan Filius",
    doc_date: str = "29 December 2026",
) -> Path:
    """Validate sources, compile HTML5, and render A4 PDF fail-closed via WeasyPrint."""
    rewritten_chapters, adr_range = preflight_pdf_sources(arch_dir=arch_dir, css_path=css_path)
    fragments: List[Tuple[str, str]] = [
        (ch.stem, render_markdown_fragment(rewritten, id_prefix=ch.stem))
        for ch, rewritten in rewritten_chapters
    ]

    html_doc = build_html_document(
        fragments,
        css_path=css_path,
        title="Distributed Firewall Marketplace",
        subtitle="Vendor-Neutral Composable Architecture Blueprint, Day-2 State & STRIDE Security Model, and MADR 4.0 Decision Catalog",
        author=author,
        doc_date=doc_date,
        adr_range=adr_range,
    )

    output_pdf.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", suffix=".html", encoding="utf-8", delete=False) as tmp:
        tmp.write(html_doc)
        tmp_html = Path(tmp.name)

    try:
        proc = subprocess.run(
            ["weasyprint", str(tmp_html), str(output_pdf)],
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"weasyprint failed ({proc.returncode}): {proc.stderr.strip()}")
        if proc.stderr.strip():
            raise RuntimeError(
                f"weasyprint emitted warnings/errors (fail-closed):\n{proc.stderr.strip()}"
            )
    finally:
        tmp_html.unlink(missing_ok=True)

    return output_pdf


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Tier L A4 Executive Architecture PDF Handbook.")
    parser.add_argument("--arch-dir", type=Path, default=ARCH_DIR)
    parser.add_argument("--css", type=Path, default=DEFAULT_CSS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--author", default="Arjan Filius")
    parser.add_argument("--date", default="29 December 2026")
    parser.add_argument(
        "--preflight-only",
        action="store_true",
        help="Run chapter discovery, image existence, zero <foreignObject>, and zero U+2194 checks without invoking WeasyPrint.",
    )
    args = parser.parse_args(argv)

    try:
        if args.preflight_only:
            rewritten_chapters, adr_range = preflight_pdf_sources(
                arch_dir=args.arch_dir,
                css_path=args.css,
            )
            print(
                f"[PASS] PDF pre-flight hygiene succeeded for {len(rewritten_chapters)} chapters ({adr_range})."
            )
            return 0

        out = build_pdf(
            arch_dir=args.arch_dir,
            css_path=args.css,
            output_pdf=args.output,
            author=args.author,
            doc_date=args.date,
        )
    except Exception as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    print(f"[PASS] Built pure-vector A4 Architecture Handbook PDF: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
