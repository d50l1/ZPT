"""Backward-compatible launcher. Prefer the installed `zpt` command."""

from zpt import main


if __name__ == "__main__":
    raise SystemExit(main())
