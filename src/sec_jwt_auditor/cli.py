"""CLI for sec-jwt-auditor."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .core import audit_token


def build_parser():
    p = argparse.ArgumentParser(
        prog="sec-jwt-auditor", description="Audit JWT structure and common misconfigurations."
    )
    p.add_argument("token", nargs="?", help="JWT to audit (or stdin with -)")
    p.add_argument("--secret", action="append", default=[], help="candidate HMAC secret to test")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on-findings", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        token = sys.stdin.read().strip() if args.token in (None, "-") else args.token
        audit = audit_token(token, weak_secrets=set(args.secret) or None)
        if args.json:
            print(json.dumps(audit.to_dict(), indent=2))
        else:
            print(f"alg={audit.header.get('alg')} findings={list(audit.findings)}")
        return 1 if args.fail_on_findings and not audit.ok else 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
