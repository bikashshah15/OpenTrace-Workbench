"""Synthetic helper of the controlled fixture (never executed)."""
import hashlib


def file_digest(path):
    with open(path, "rb") as handle:
        return hashlib.md5(handle.read()).hexdigest()
