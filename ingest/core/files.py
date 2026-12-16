"""Writing downloads: a file is either complete or keeps its old content."""
import io
import json
import os
import zipfile
from pathlib import Path


def write_atomic(path, data) -> None:
    """Write `data` (bytes or str) beside `path`, then rename over it. A .json or .zip payload that cannot
    be read raises ValueError and leaves the old file in place."""
    path = Path(path)
    raw = data.encode() if isinstance(data, str) else data
    if path.suffix == ".json":
        json.loads(raw)
    elif path.suffix == ".zip" and not zipfile.is_zipfile(io.BytesIO(raw)):
        raise ValueError(f"{path.name}: not a complete zip file")
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, path)


def readable_json(path) -> bool:
    try:
        json.loads(Path(path).read_bytes())
        return True
    except (OSError, ValueError):
        return False
