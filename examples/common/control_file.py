# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""The demo consoles' control file, written so that every version has the same size.

On macOS, Docker Desktop's shared folder can keep a file's size for several seconds after the file is replaced. A
console that replaced control/demo.json with a document of another length left the readers in the containers reading
the new bytes up to the old length: the JSON ended in the middle and the instruction was missed for seconds. Every
version is therefore padded with spaces to a multiple of BLOCK bytes and ends with a newline; JSON allows the trailing
whitespace, so the file stays plain JSON and readers need no change. A document longer than BLOCK takes the next
multiple, so its size changes only when it crosses a block.
"""
import json
import os
from pathlib import Path

BLOCK = 4096


def encode(doc):
    raw = json.dumps(doc).encode('utf-8')
    size = (len(raw) // BLOCK + 1) * BLOCK   # room for at least the final newline
    return raw + b' ' * (size - len(raw) - 1) + b'\n'


def write(path, doc, mode=0o644):
    """Replace path atomically with the padded document (temporary file beside it, fsync, rename)."""
    path = Path(path)
    tmp = path.with_name(path.stem + '.next')
    with tmp.open('wb') as f:
        f.write(encode(doc)); f.flush(); os.fsync(f.fileno())
    tmp.chmod(mode)
    tmp.replace(path)
