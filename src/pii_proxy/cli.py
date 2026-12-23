"""Command-line interface for pii-masking-proxy."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from pii_proxy import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pii-proxy",
        description="Deterministic RE2 PII masking, benchmark, and bundle verification CLI.",
    )
    parser.add_argument("--version", action="version", version=f"pii-proxy {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args_list = list(argv) if argv is not None else None
    if args_list is not None and len(args_list) == 0:
        return 0
    parser.parse_args(args_list)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
