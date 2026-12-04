import json
import re
from collections import Counter

from pydefender.core.results import finding, result


def summarize(path):
    counts = Counter()
    invalid = 0
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError("Expected object")
                level = str(event.get("level", "unknown")).lower()
                counts[level if level in {"debug", "info", "warning", "error", "critical"} else "unknown"] += 1
            except ValueError:
                invalid += 1
    return {"levels": dict(sorted(counts.items())), "invalid_lines": invalid}




FAILED = re.compile(r"Failed (?:password|publickey) for .+? from ([\w:.]+)", re.I)
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for .+? from ([\w:.]+)", re.I)


def analyze(path, threshold, log_format):
    failed = Counter()
    first_followup = {}
    invalid = 0
    with path.open(encoding="utf-8", errors="replace") as stream:
        for number, line in enumerate(stream, 1):
            if log_format == "jsonl":
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    line = event["message"]
                    if not isinstance(line, str):
                        raise TypeError
                except (ValueError, KeyError, TypeError):
                    invalid += 1
                    continue
            match = FAILED.search(line)
            if match:
                failed[match[1]] += 1
            match = ACCEPTED.search(line)
            if match and failed[match[1]] >= threshold:
                first_followup.setdefault(match[1], number)
    findings = [
        finding("ssh-failed-logins", "medium", path, "Repeated SSH authentication failures",
                source=source, count=count)
        for source, count in sorted(failed.items()) if count >= threshold
    ]
    findings.extend(finding("ssh-success-after-failures", "high", path,
                            "SSH success after repeated failures", source=source, line=line)
                    for source, line in sorted(first_followup.items()))
    return result("log-analyze", findings, invalid_lines=invalid, threshold=threshold)
