import re

from pydefender.core.results import files, finding, result

RULES = {
    "private-key": re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,})\b"),
    "aws-access-id": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "credential-assignment": re.compile(
        r"""\b(?:[\w-]*[-_])?(?:password|passwd|api[-_]?key|token|secret)["']?\s*[:=]\s*["']([^"'\s]{8,})["']""",
        re.I),
}


def scan(root, max_bytes):
    findings, skipped = [], 0
    for path in files(root):
        if ".git" in path.parts:
            continue
        with path.open("rb") as stream:
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes or b"\0" in raw:
            skipped += 1
            continue
        for number, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
            for rule, pattern in RULES.items():
                if pattern.search(line):
                    findings.append(finding(rule, "high" if rule == "private-key" else "medium",
                                            path, "Potential exposed credential", line=number))
    return result("secret-scan", findings, files_skipped=skipped)
