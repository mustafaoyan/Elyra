"""Public AI package entry point.

The implementation remains in ``elyra.ai`` during the compatibility
migration. This namespace gives new callers a stable AI-owned import path
without breaking the existing Linux and Windows packages.
"""

from __future__ import annotations

__all__ = ["PACKAGE_NAME"]

PACKAGE_NAME = "elyra_ai"
