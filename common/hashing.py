"""SHA-256 of a file."""
import hashlib
from pathlib import Path


def sha256_file(path: Path) -> str:
    """Read the file in blocks, so that large files do not fill the memory."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()
