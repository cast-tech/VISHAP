from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

_CHUNK_SIZE = 1 << 20

def iter_json_array(path: Path) -> Iterator[dict[str, Any]]:
    decoder = json.JSONDecoder()
    with open(path, encoding="utf-8") as f:
        buf = ""
        while True:
            chunk = f.read(_CHUNK_SIZE)
            buf += chunk
            idx = buf.find("[")
            if idx != -1:
                buf = buf[idx + 1 :]
                break
            if not chunk:
                return

        pos = 0
        while True:
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos >= len(buf):
                chunk = f.read(_CHUNK_SIZE)
                if not chunk:
                    return
                buf = buf[pos:] + chunk
                pos = 0
                continue
            if buf[pos] == "]":
                return

            try:
                obj, end = decoder.raw_decode(buf, pos)
            except json.JSONDecodeError:
                chunk = f.read(_CHUNK_SIZE)
                if not chunk:
                    raise
                buf = buf[pos:] + chunk
                pos = 0
                continue

            yield obj
            pos = end
            if pos > _CHUNK_SIZE:
                buf = buf[pos:]
                pos = 0
