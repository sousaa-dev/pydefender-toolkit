import ipaddress
import json
import re

from pydefender.core.results import files, finding, result
from pydefender.modules.integrity import fingerprint

DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I)
TOKEN = re.compile(r"[0-9a-z_.:%-]+", re.I)


def scan(root, indicators, max_bytes):
    document = json.loads(indicators.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not document or document.keys() - {"sha256", "ips", "domains"}:
        raise ValueError("IOC JSON requires sha256, ips or domains arrays")
    for values in document.values():
        if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
            raise ValueError("IOC arrays must contain strings")
    hashes = {value.lower() for value in document.get("sha256", [])}
    if any(not re.fullmatch(r"[0-9a-f]{64}", value) for value in hashes):
        raise ValueError("Invalid SHA-256 indicator")
    ips = {ipaddress.ip_address(value) for value in document.get("ips", [])}
    domains = {value.lower().rstrip(".") for value in document.get("domains", [])}
    if any(not DOMAIN.fullmatch(value) for value in domains):
        raise ValueError("Invalid domain indicator")
    findings, skipped = [], 0
    for path in files(root):
        if path.resolve() == indicators.resolve():
            continue
        if hashes and (digest := fingerprint(path)) in hashes:
            findings.append(finding("ioc-sha256", "high", path, "File hash matches an IOC", indicator=digest))
        if not (ips or domains):
            continue
        with path.open("rb") as stream:
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes or b"\0" in raw:
            skipped += 1
            continue
        for number, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
            matched = set()
            for match in TOKEN.finditer(line):
                token = match[0].lower().rstrip(".")
                host, _, port = token.partition(":")
                if port.isdecimal() and (DOMAIN.fullmatch(host) or "." in host):
                    token = host
                if token in domains:
                    matched.add(("domain", token))
                if ips and ("." in token or ":" in token):
                    try:
                        address = ipaddress.ip_address(token)
                    except ValueError:
                        continue
                    if address in ips:
                        matched.add(("ip", str(address)))
            findings.extend(finding(f"ioc-{kind}", "medium", path, "Text matches an IOC",
                                    indicator=value, line=number) for kind, value in sorted(matched))
    return result("ioc-scan", findings, text_files_skipped=skipped)
