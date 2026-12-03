"""Generate an offline 32-byte shared secret file."""

import argparse
import os
import secrets
from pathlib import Path

from interfaces import SHARED_SECRET_BYTES


def save_shared_secret(path: str | Path) -> bytes:
    secret = secrets.token_bytes(SHARED_SECRET_BYTES)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)

    # Restrict access at creation rather than changing permissions afterward.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(destination, flags, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(secret)
        handle.flush()
    return secret


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a 32-byte offline shared secret")
    parser.add_argument("path", help="new binary secret file")
    args = parser.parse_args()
    try:
        save_shared_secret(args.path)
    except FileExistsError:
        parser.error(f"refusing to overwrite existing file: {args.path}")
        return 1
    print(f"Created shared secret file: {args.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
