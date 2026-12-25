"""Protocol-level error shared by the server core and the resource/prompt handlers (avoids an import cycle)."""
from __future__ import annotations


class RpcError(Exception):
    def __init__(self, code: int, message: str, data=None):
        self.code, self.message, self.data = code, message, data
