"""Read system inventory without transmitting network traffic."""
import subprocess
import sys

from pydefender.core.results import result


def inspect():
    if not sys.platform.startswith("linux"):
        raise ValueError("network-inspect requires Linux with iproute2")
    records = {}
    for key, command in {
        "interfaces": ["ip", "-brief", "address"],
        "neighbors": ["ip", "neighbor", "show"],
        "listeners": ["ss", "-H", "-lntu"],
    }.items():
        completed = subprocess.run(command, capture_output=True, text=True, timeout=10, check=True)
        records[key] = completed.stdout.splitlines()
    return result("network-inspect", [], **records)
