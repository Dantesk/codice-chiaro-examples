#!/usr/bin/env python3
"""
check_ai_marking.py - Presence check for machine-readable AI-generation markers.

Scans image files (PNG, JPEG, WebP) and reports whether each one carries at
least one machine-readable signal that the content is AI-generated:

  - c2pa: a C2PA manifest store, detected by the signature of its JUMBF
          description box: 'jumd' followed by the C2PA manifest store UUID
          63327061-0011-0010-8000-00AA00389B71 (the first 4 bytes spell
          'c2pa'). The manifest store is embedded in JPEG APP11 segments,
          in a PNG 'caBX' chunk or in a WebP 'C2PA' chunk.
  - iptc: an IPTC Digital Source Type for synthetic media found INSIDE an
          XMP packet (<x:xmpmeta> ... </x:xmpmeta>):
          trainedAlgorithmicMedia, compositeSynthetic,
          compositeWithTrainedAlgorithmicMedia

XMP packets are removed before the C2PA search on purpose: an XMP packet may
still contain a reference such as dcterms:provenance='self#jumbf=/c2pa/...'
after some optimizers or CDNs have stripped the actual JUMBF manifest. That
reference alone must not count as a manifest.

The IPTC check only looks inside XMP packets on purpose: C2PA manifests
(c2pa.actions assertions) reuse the same IPTC digitalSourceType URIs, so a
whole-file search would report 'iptc' for files that only carry C2PA.

IMPORTANT: this is a lightweight PRESENCE check meant for CI pipelines.
It does NOT validate C2PA signatures and does NOT detect invisible
watermarks. Use the official C2PA tooling (e.g. c2patool) and your watermark
provider's detector for full verification. Compressed XMP packets and XMP
packets that do not use the standard 'x:' prefix are not inspected.

Files larger than MAX_FILE_BYTES are skipped and therefore NOT verified.
By default skipped files make the run fail; pass --allow-skip to accept them
explicitly.

Files that cannot be read (e.g. permission errors) are reported as
[ERROR] and counted as failures. If no file at all could be verified
(all skipped and/or unreadable), the run always fails with exit code 2.

Usage:
  python3 check_ai_marking.py PATH [--require any|c2pa|iptc] [--allow-skip]

Exit codes:
  0 = all checked files carry the required marker (and none were skipped,
      unless --allow-skip is set)
  1 = at least one file was verified, and at least one file is missing the
      required marker or is unreadable, or was skipped without --allow-skip
  2 = no image files found, invalid input, or no file was actually verified
      (e.g. all files skipped or unreadable), even with --allow-skip
"""

import argparse
import sys
from pathlib import Path

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
MAX_FILE_BYTES = 100 * 1024 * 1024  # skip files larger than 100 MB

XMP_START = b"<x:xmpmeta"
XMP_END = b"</x:xmpmeta>"

# JUMBF description box type ('jumd') followed by the 16-byte UUID of a
# C2PA manifest store: 63327061-0011-0010-8000-00AA00389B71.
C2PA_MANIFEST_STORE_SIGNATURE = b"jumd" + bytes.fromhex(
    "63327061" "0011" "0010" "8000" "00aa00389b71"
)

IPTC_SYNTHETIC_TYPES = (
    b"digitalsourcetype/trainedAlgorithmicMedia",
    b"digitalsourcetype/compositeSynthetic",
    b"digitalsourcetype/compositeWithTrainedAlgorithmicMedia",
)


def xmp_packet_spans(data: bytes) -> list:
    """Return (begin, end) offsets of every uncompressed XMP packet."""
    spans = []
    start = 0
    while True:
        begin = data.find(XMP_START, start)
        if begin == -1:
            break
        end = data.find(XMP_END, begin)
        if end == -1:
            break
        end += len(XMP_END)
        spans.append((begin, end))
        start = end
    return spans


def extract_xmp_packets(data: bytes) -> list:
    """Return every uncompressed XMP packet (<x:xmpmeta> ... </x:xmpmeta>)."""
    return [data[begin:end] for begin, end in xmp_packet_spans(data)]


def remove_xmp_packets(data: bytes) -> bytes:
    """Return the file bytes with every uncompressed XMP packet removed."""
    parts = []
    cursor = 0
    for begin, end in xmp_packet_spans(data):
        parts.append(data[cursor:begin])
        cursor = end
    parts.append(data[cursor:])
    return b"".join(parts)


def has_c2pa_manifest(data: bytes) -> bool:
    """Heuristic: look for the JUMBF description box of a C2PA manifest store.

    XMP packets are excluded first, so a leftover dcterms:provenance
    reference ('self#jumbf=/c2pa/...') without the actual manifest does
    not count as a C2PA manifest.
    """
    return C2PA_MANIFEST_STORE_SIGNATURE in remove_xmp_packets(data)


def has_iptc_synthetic_source(data: bytes) -> bool:
    """Look for an IPTC synthetic Digital Source Type inside XMP packets only."""
    return any(
        marker in packet
        for packet in extract_xmp_packets(data)
        for marker in IPTC_SYNTHETIC_TYPES
    )


def check_file(path: Path, require: str):
    """Return (ok, found).

    - ok is None when the file was skipped because it is too large.
    - found is None (and ok is False) when the file could not be read.
    """
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None, {}
        data = path.read_bytes()
    except OSError:  # includes PermissionError
        return False, None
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
    parser.add_argument(
        "--allow-skip",
        action="store_true",
        help="Do not fail when files are skipped because they are too large",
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
    skipped = 0
    unreadable = 0
    for file_path in files:
        ok, found = check_file(file_path, args.require)
        if ok is None:
            skipped += 1
            print(f"[SKIP] {file_path} (larger than {MAX_FILE_BYTES} bytes, NOT verified)")
            continue
        if found is None:
            unreadable += 1
            failures += 1
            print(f"[ERROR] {file_path} (unreadable)")
            continue
        markers = ", ".join(name for name, present in found.items() if present) or "none"
        status = "OK  " if ok else "FAIL"
        print(f"[{status}] {file_path} (markers: {markers})")
        if not ok:
            failures += 1

    checked = len(files) - skipped
    verified = checked - unreadable
    if verified == 0:
        if skipped:
            print(f"{skipped} file(s) skipped and NOT verified.")
        if unreadable:
            print(f"{unreadable} file(s) could not be read.")
        print("No file was actually verified.", file=sys.stderr)
        return 2

    print(f"\n{checked - failures}/{checked} checked files carry the required marker ({args.require}).")
    if unreadable:
        print(f"{unreadable} file(s) could not be read and are counted as failures.")
    if skipped:
        print(f"{skipped} file(s) skipped and NOT verified.")
    if failures:
        print("Some generated outputs are not marked or could not be verified. "
              "Fix the generation pipeline (or file permissions) before release.")
        return 1
    if skipped and not args.allow_skip:
        print("Skipped files are treated as failures. Verify them with another tool "
              "or re-run with --allow-skip to accept them explicitly.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
