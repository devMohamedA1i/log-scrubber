"""CLI for sec-log-scrubber."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .core import scrub_lines


def build_parser():
    p = argparse.ArgumentParser(
        prog="sec-log-scrubber", description="Scrub secrets from JSON logs."
    )
    p.add_argument("input", nargs="?", default="-", help="log file, or - for stdin")
    p.add_argument("--output", "-o", type=Path)
    p.add_argument("--extra-key", action="append", default=[], help="additional sensitive key name")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    text = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
    out = "\n".join(scrub_lines(text.splitlines(), extra_keys=args.extra_key))
    if out:
        out += "\n"
    if args.output:
        args.output.write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
