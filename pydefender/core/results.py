import os
import stat
from datetime import datetime, timezone
from pathlib import Path

RISKS = ("info", "low", "medium", "high", "critical")


def finding(rule, risk, target, message, **details):
    return dict(rule=rule, risk=risk, target=str(target), message=message, details=details)


def result(tool, findings, **data):
    return dict(schema_version=1, tool=tool, created_utc=datetime.now(timezone.utc).isoformat(),
                findings=findings, data=data)


def files(root):
    """Yield regular files, skip links, and surface traversal failures."""
    if root.is_symlink():
        raise ValueError("Expected a regular file or directory, without symbolic links")
    if stat.S_ISREG(root.stat().st_mode):
        yield root
        return
    if not root.is_dir():
        raise ValueError("Expected a regular file or directory")

    def fail(error):
        raise error

    for directory, folders, names in os.walk(root, onerror=fail):
        folders.sort()
        for name in sorted(names):
            path = Path(directory, name)
            if stat.S_ISREG(path.lstat().st_mode):
                yield path
