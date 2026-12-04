import stat
import subprocess
import sys
from pathlib import Path

from pydefender.core.results import finding, result


def audit(root):
    if not root.is_dir():
        raise ValueError("Expected a Linux root directory")
    findings = []
    for name in ("etc/passwd", "etc/shadow", "etc/group", "etc/sudoers"):
        path = root / name
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
        except FileNotFoundError:
            findings.append(finding("linux-missing-file", "info", path, "File missing"))
            continue
        prohibited = 0o022 | (0o007 if name.endswith(("shadow", "sudoers")) else 0)
        if mode & prohibited:
            findings.append(finding("linux-file-mode", "high", path,
                                    "Sensitive file has permissive mode", mode=oct(mode)))
    for name, expected in (("kernel/randomize_va_space", "2"), ("net/ipv4/ip_forward", "0")):
        path = root / "proc/sys" / name
        try:
            value = path.read_text().strip()
        except FileNotFoundError:
            findings.append(finding("linux-missing-setting", "info", path, "Kernel setting unavailable"))
            continue
        if value != expected:
            findings.append(finding("linux-kernel-setting", "medium", path,
                                    "Setting differs from workstation baseline", value=value, expected=expected))
    services = []
    if sys.platform.startswith("linux") and root.resolve() == Path("/"):
        try:
            status = subprocess.run(["systemctl", "list-units", "--type=service", "--state=running",
                                     "--no-pager", "--no-legend", "--plain"],
                                    capture_output=True, text=True, timeout=10, check=True)
            services = [line.split()[0] for line in status.stdout.splitlines() if line.strip()]
        except (OSError, subprocess.SubprocessError):
            findings.append(finding("linux-services-unavailable", "info", root, "systemd inventory unavailable"))
    else:
        findings.append(finding("linux-services-offline", "info", root, "Live services require the Linux host root"))
    return result("linux-audit", findings, running_services=services)
