import csv
import io
import json
import os
import tempfile
from collections import Counter

from pydefender.core.results import RISKS, result

FIELDS = ("tool", "rule", "risk", "target", "message", "details")
CSV_FIELDS = (*FIELDS, "data")


def safe_cell(value):
    if isinstance(value, str) and (value.lstrip().startswith(("=", "+", "-", "@"))
                                   or value.startswith(("\r", "\n", "\t"))):
        return "'" + value
    return value


def render(document, format_name):
    if format_name == "json":
        return json.dumps(document, ensure_ascii=True, indent=2) + "\n"
    if format_name == "text":
        lines = [f"{document['tool']} | {len(document['findings'])} finding(s)"]
        for row in document["findings"]:
            lines.append(f"[{row['risk'].upper()}] {row['rule']} {row['target']!r} | {row['message']!r}")
            if row["details"]:
                lines.append("  " + json.dumps(row["details"], ensure_ascii=True))
        if document["data"]:
            lines.append(json.dumps(document["data"], ensure_ascii=True, indent=2))
        return "\n".join(lines) + "\n"

    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
    writer.writeheader()
    writer.writerow({"tool": safe_cell(document["tool"]),
                     "data": json.dumps(document["data"], ensure_ascii=True)})
    for row in document["findings"]:
        writer.writerow({
            **{key: safe_cell(row[key]) for key in ("rule", "risk", "target", "message")},
            "tool": safe_cell(row.get("tool", document["tool"])),
            "details": json.dumps(row["details"], ensure_ascii=True),
        })
    return stream.getvalue()


def save(path, content):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="",
                                         dir=path.parent, delete=False) as stream:
            temporary = stream.name
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)


def consolidate(paths):
    findings, sources = [], []
    for path in paths:
        document = json.loads(path.read_text(encoding="utf-8"))
        if (not isinstance(document, dict) or document.get("schema_version") != 1
                or not isinstance(document.get("tool"), str)
                or not isinstance(document.get("findings"), list)):
            raise ValueError(f"Invalid report: {path}")
        sources.append({"path": str(path), "tool": document["tool"], "data": document.get("data", {})})
        for row in document["findings"]:
            if (not isinstance(row, dict)
                    or any(not isinstance(row.get(key), str) for key in FIELDS[1:-1])
                    or row["risk"] not in RISKS or not isinstance(row.get("details"), dict)):
                raise ValueError(f"Invalid finding: {path}")
            tool = row.get("tool", document["tool"])
            if not isinstance(tool, str):
                raise ValueError(f"Invalid finding tool: {path}")
            findings.append({**row, "tool": tool})
    counts = Counter(row["risk"] for row in findings)
    findings.sort(key=lambda row: -RISKS.index(row["risk"]))
    return result("report", findings, sources=sources, by_risk={risk: counts[risk] for risk in RISKS})
