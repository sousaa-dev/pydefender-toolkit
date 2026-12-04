import shlex
import subprocess

from pydefender.core.results import finding, result

RULES = {
    "permitrootlogin": ({"yes"}, "high", "Direct root login is allowed"),
    "passwordauthentication": ({"yes"}, "medium", "Password authentication is enabled"),
    "permitemptypasswords": ({"yes"}, "high", "Empty passwords are allowed"),
    "hostbasedauthentication": ({"yes"}, "medium", "Host-based authentication is enabled"),
    "x11forwarding": ({"yes"}, "low", "X11 forwarding is enabled"),
}


def audit(path, effective):
    if effective:
        command = ["sshd", "-T"]
        if path:
            command += ["-f", str(path.resolve())]
        check = subprocess.run(command, capture_output=True, text=True, timeout=10, check=True)
        lines = check.stdout.splitlines()
    else:
        lines = path.read_text(encoding="utf-8").splitlines()
    target = path or "sshd"
    findings = []
    seen = set()
    for number, line in enumerate(lines, 1):
        parts = shlex.split(line, comments=True)
        if not parts:
            continue
        key, _, inline = parts[0].lower().partition("=")
        value = (inline or (parts[1] if len(parts) > 1 else "")).lower()
        if key == "match":
            findings.append(finding("ssh-match", "info", target, "Conditional block requires context", line=number))
            break
        if key == "include":
            findings.append(finding("ssh-include", "info", target, "Included file requires effective audit", line=number))
        if key in seen or key not in RULES:
            continue
        seen.add(key)
        risky, risk, message = RULES[key]
        if value in risky:
            findings.append(finding(f"ssh-{key}", risk, target, message, value=value, line=number))
    return result("ssh-audit", findings, effective=effective)
