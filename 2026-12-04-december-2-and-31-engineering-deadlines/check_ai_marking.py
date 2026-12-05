#!/usr/bin/env python3
"""
check_ai_marking.py - Presence check for machine-readable AI-generation markers.

Scans image files (PNG, JPEG, WebP) and reports whether each one carries at
least one machine-readable signal that the content is AI-generated:

  - c2pa: a C2PA manifest store (JUMBF box labelled "c2pa", stored in JPEG
          APP11 segments or in a PNG 'caBX' chunk)
  - iptc: an IPTC Digital Source Type for synthetic media in the XMP packet
          (trainedAlgorithmicMedia, compositeSynthetic,
           compositeWithTrainedAlgorithmicMedia)

IMPORTANT: this is a lightweight PRESENCE check meant for CI pipelines.
It does NOT validate C2PA signatures and does NOT detect invisible
watermarks. Use the official C2PA tooling (e.g. c2patool) and your watermark
provider's detector for full verification. Compressed XMP packets are not
inspected.

Usage:
  python3 check_ai_marking.py PATH [--require any|c2pa|iptc]

Exit codes:
  0 = all files carry the required marker
  1 = at least one file is missing the required marker
  2 = no image files found or invalid input
"""

import argparse
import sys
from pathlib import Path

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
MAX_FILE_BYTES = 100 * 1024 * 1024  # skip files larger than 100 MB

IPTC_SYNTHETIC_TYPES = (
    b"digitalsourcetype/trainedAlgorithmicMedia",
    b"digitalsourcetype/compositeSynthetic",
    b"digitalsourcetype/compositeWithTrainedAlgorithmicMedia",
)


def has_c2pa_manifest(data: bytes) -> bool:
    """Heuristic: a C2PA manifest store is a JUMBF superbox labelled 'c2pa'."""
    return b"c2pa" in data and (b"jumb" in data or b"caBX" in data)


def has_iptc_synthetic_source(data: bytes) -> bool:
    """Look for an IPTC Digital Source Type value that denotes synthetic media."""
    return any(marker in data for marker in IPTC_SYNTHETIC_TYPES)


def check_file(path: Path, require: str):
    if path.stat().st_size > MAX_FILE_BYTES:
        return None, {}
    data = path.read_bytes()
    found = {
        "c2pa": has_c2pa_manifest(data),
        "iptc": has_iptc_synthetic_source(data),
    }
    ok = any(found.values()) if require == "any" else found[require]
    return ok, found


def collect_files(root: Path):
    if root.is_file():
        return [root]
    return sorted(
        p for p in root.rglob("*")
        if p.is_file() and p.suffix.lower() in IMAGE_EXTENSIONS
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check generated images for machine-readable AI markers."
    )
    parser.add_argument("path", help="Image file or directory with generated outputs")
    parser.add_argument(
        "--require",
        choices=["any", "c2pa", "iptc"],
        default="any",
        help="Marker that must be present (default: any)",
    )
    args = parser.parse_args()

    root = Path(args.path)
    if not root.exists():
        print(f"Path not found: {root}", file=sys.stderr)
        return 2

    files = collect_files(root)
    if not files:
        print("No image files found.", file=sys.stderr)
        return 2

    failures = 0
    for file_path in files:
        ok, found = check_file(file_path, args.require)
        if ok is None:
            print(f"[SKIP] {file_path} (larger than {MAX_FILE_BYTES} bytes)")
            continue
        markers = ", ".join(name for name, present in found.items() if present) or "none"
        status = "OK  " if ok else "FAIL"
        print(f"[{status}] {file_path} (markers: {markers})")
        if not ok:
            failures += 1

    checked = len(files)
    print(f"\n{checked - failures}/{checked} files carry the required marker ({args.require}).")
    if failures:
        print("Some generated outputs are not marked. Fix the generation pipeline before release.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
