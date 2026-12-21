"""Shared guest-only file reader used by the legacy local console and Go gateway."""
from pathlib import Path

FILES_SCRIPT = (Path(__file__).resolve().parents[1] / 'internal/guestfiles/files.py').read_text()
