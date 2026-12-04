import socket
import ssl
from datetime import datetime, timezone

from pydefender.core.results import finding, result


def inspect(host, port, timeout, warn_days, ca_file):
    context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
    findings = []
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    with socket.create_connection((host, port), timeout=timeout) as connection:
        try:
            with context.wrap_socket(connection, server_hostname=host) as session:
                cert = session.getpeercert()
                protocol = session.version()
        except ssl.SSLCertVerificationError as exc:
            findings.append(finding("tls-verification", "high", target,
                                    "Certificate validation failed", verify_code=exc.verify_code,
                                    reason=exc.verify_message))
            return result("tls-inspect", findings, verified=False)
    expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    remaining = (expiry - datetime.now(timezone.utc)).total_seconds() / 86400
    if remaining <= warn_days:
        findings.append(finding("tls-expiry", "medium", target, "Certificate expires soon",
                                days_remaining=round(remaining, 2), threshold=warn_days))
    return result("tls-inspect", findings, verified=True, negotiated_protocol=protocol,
                  expires_utc=expiry.isoformat(), subject=cert["subject"], issuer=cert["issuer"],
                  days_remaining=round(remaining, 2))
