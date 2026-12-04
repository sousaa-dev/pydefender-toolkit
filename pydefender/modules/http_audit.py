import http.client
from urllib.parse import urlsplit

from pydefender.core.results import finding, result

HEADERS = {
    "content-security-policy": "medium",
    "x-content-type-options": "low",
    "referrer-policy": "low",
}


def audit(url, timeout):
    parsed = urlsplit(url)
    secure = parsed.scheme == "https"
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None:
        raise ValueError("Expected an HTTP(S) URL without embedded credentials")
    transport = http.client.HTTPSConnection if secure else http.client.HTTPConnection
    connection = transport(parsed.hostname, parsed.port, timeout=timeout)
    endpoint = parsed.path or "/"
    target = f"{parsed.scheme}://{parsed.netloc}"
    try:
        connection.request("GET", endpoint + ("?" + parsed.query if parsed.query else ""),
                           headers={"User-Agent": "PyDefender-Toolkit"})
        response = connection.getresponse()
        status = response.status
        headers = {name.lower(): value for name, value in response.getheaders()}
    finally:
        connection.close()
    findings = []
    if not secure:
        findings.append(finding("http-cleartext", "medium", target, "HTTP transport is unencrypted"))
    required = {**HEADERS}
    if secure:
        required["strict-transport-security"] = "medium"
    for name, risk in required.items():
        if not headers.get(name, "").strip():
            findings.append(finding("http-missing-header", risk, target, "Security header missing", header=name))
    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", "").lower():
        findings.append(finding("http-framing", "medium", target, "No framing policy observed"))
    if headers.get("x-content-type-options", "").lower().strip() not in {"", "nosniff"}:
        findings.append(finding("http-nosniff", "low", target, "Unexpected X-Content-Type-Options value"))
    if not 200 <= status < 300:
        findings.append(finding("http-status", "info", target, "Review status before interpreting headers", status=status))
    return result("http-audit", findings, status=status, origin=target,
                  observed_security_headers=sorted(set(headers) & (set(required) | {"x-frame-options"})))
