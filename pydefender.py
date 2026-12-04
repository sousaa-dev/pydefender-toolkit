"""Compatibility entry point for existing scripts."""
from pydefender.cli import main
from pydefender.modules.integrity import fingerprint, inventory
from pydefender.modules.log_analyzer import summarize

if __name__ == "__main__":
    raise SystemExit(main())
