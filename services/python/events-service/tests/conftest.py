"""Test environment: embedded PostgreSQL, no SQLite anywhere."""
import os

import sys as _sys

_sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 "..", "..", "integration"))

os.environ.setdefault("INTERNAL_API_TOKEN", "test-internal-token")
