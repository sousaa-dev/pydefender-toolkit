import hashlib
import json
import re
from datetime import datetime, timezone

from pydefender.core.results import files, finding, result


def fingerprint(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def inventory(path):
    if not path.is_dir():
        raise ValueError("Expected a directory")
    results = []
    for item in sorted(path.iterdir()):
        if item.is_symlink() or not item.is_file():
            continue
        stat = item.stat()
        results.append({"name": item.name, "size_bytes": stat.st_size,
                        "modified_utc": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()})
    return results




def snapshot(root, exclude=None):
    if not root.is_dir():
        raise ValueError("Expected a directory")
    return {
        path.relative_to(root).as_posix(): fingerprint(path)
        for path in files(root)
        if exclude is None or path.resolve() != exclude.resolve()
    }


def baseline(root, output):
    return result("baseline", [], sha256=snapshot(root, output))


def integrity(root, reference):
    document = json.loads(reference.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("tool") != "baseline" or document.get("schema_version") != 1:
        raise ValueError("Expected a baseline JSON report with schema version 1")
    data = document.get("data")
    expected = data.get("sha256") if isinstance(data, dict) else None
    if not isinstance(expected, dict) or any(
        not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
        for value in expected.values()
    ):
        raise ValueError("Invalid SHA-256 baseline")
    current = snapshot(root, reference)
    changes = []
    for name in sorted(expected.keys() | current.keys()):
        before, after = expected.get(name), current.get(name)
        if before == after:
            continue
        change = "added" if before is None else "removed" if after is None else "modified"
        changes.append(finding(f"file-{change}", "medium", name, f"File {change}",
                               expected=before, observed=after))
    return result("integrity", changes, files_checked=len(current))
