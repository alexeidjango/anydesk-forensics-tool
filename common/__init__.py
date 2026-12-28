"""Code used by both programs."""
import sys

if sys.version_info < (3, 11):
    sys.exit(f"Python 3.11 or newer is needed. This is Python {sys.version_info[0]}.{sys.version_info[1]}.")

VERSION = "1.0.0"
