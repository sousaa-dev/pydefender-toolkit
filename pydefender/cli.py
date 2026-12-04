import argparse
import hmac
import http.client
import json
import re
import subprocess
import sys
from pathlib import Path

from pydefender.core.results import RISKS, result
from pydefender.modules import (http_audit, integrity, ioc_scanner, linux_audit, log_analyzer,
                                network, secret_scanner, ssh_audit, tls_inspector)
from pydefender.reporting import consolidate, render, save


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def port_number(value):
    number = positive(value)
    if number > 65535:
        raise argparse.ArgumentTypeError("expected a TCP port up to 65535")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description="PyDefender Toolkit — defensive security utilities")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, help_text, handler, default_format="text"):
        sub = commands.add_parser(name, help=help_text)
        formats = ("json",) if name == "baseline" else ("text", "json", "csv")
        sub.add_argument("--format", choices=formats, default=default_format)
        sub.add_argument("--output", type=Path, help="Write output atomically to a file")
        sub.add_argument("--fail-on", choices=RISKS, help="Return 1 at or above this risk")
        sub.set_defaults(handler=handler)
        return sub

    for name, help_text in {
        "hash": "Calculate a SHA-256 digest", "verify": "Compare a file with a SHA-256 digest",
        "log-summary": "Count JSONL log levels", "inventory": "List immediate regular files",
    }.items():
        sub = command(name, help_text, legacy, None)
        sub.add_argument("path", type=Path)
        if name == "verify":
            sub.add_argument("expected")
    sub = command("baseline", "Record file digests", lambda a: integrity.baseline(a.path, a.output), "json")
    sub.add_argument("path", type=Path)
    sub = command("integrity", "Compare files with a baseline", lambda a: integrity.integrity(a.path, a.reference))
    sub.add_argument("path", type=Path)
    sub.add_argument("reference", type=Path)
    sub = command("log-analyze", "Find SSH authentication patterns",
                  lambda a: log_analyzer.analyze(a.path, a.threshold, a.log_format))
    sub.add_argument("path", type=Path)
    sub.add_argument("--threshold", type=positive, default=5)
    sub.add_argument("--log-format", choices=("text", "jsonl"), default="text")
    sub = command("ssh-audit", "Review server-side SSH settings", lambda a: ssh_audit.audit(a.path, a.effective))
    sub.add_argument("path", nargs="?", type=Path)
    sub.add_argument("--effective", action="store_true", help="Use installed sshd -T")
    sub = command("linux-audit", "Review Linux files, settings and services", lambda a: linux_audit.audit(a.path))
    sub.add_argument("path", nargs="?", default=Path("/"), type=Path)
    command("network-inspect", "Read Linux interfaces, neighbors and listeners", lambda a: network.inspect())
    sub = command("ioc-scan", "Match local files against a JSON IOC list",
                  lambda a: ioc_scanner.scan(a.path, a.indicators, a.max_bytes))
    sub.add_argument("path", type=Path)
    sub.add_argument("indicators", type=Path)
    sub.add_argument("--max-bytes", type=positive, default=2 * 1024 * 1024)
    sub = command("secret-scan", "Find possible secrets without printing their values",
                  lambda a: secret_scanner.scan(a.path, a.max_bytes))
    sub.add_argument("path", type=Path)
    sub.add_argument("--max-bytes", type=positive, default=2 * 1024 * 1024)
    sub = command("http-audit", "Read security headers from one URL", lambda a: http_audit.audit(a.url, a.timeout))
    sub.add_argument("url")
    sub.add_argument("--timeout", type=positive, default=5)
    sub = command("tls-inspect", "Validate a TLS server certificate",
                  lambda a: tls_inspector.inspect(a.host, a.port, a.timeout, a.warn_days, a.ca_file))
    sub.add_argument("host")
    sub.add_argument("--port", type=port_number, default=443)
    sub.add_argument("--timeout", type=positive, default=5)
    sub.add_argument("--warn-days", type=positive, default=30)
    sub.add_argument("--ca-file", type=Path)
    sub = command("report", "Consolidate JSON reports by risk", lambda a: consolidate(a.inputs))
    sub.add_argument("inputs", nargs="+", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "ssh-audit" and not (args.path or args.effective):
            raise ValueError("Supply a configuration path or --effective")
        if args.output:
            output = args.output.resolve()
            for key in ("path", "reference", "indicators", "ca_file", "inputs"):
                value = getattr(args, key, None)
                if value and output in [item.resolve() for item in (value if isinstance(value, list) else [value])]:
                    raise ValueError("Output must differ from input")
        if args.format is None:
            data, code = args.handler(args)
            content = (data if isinstance(data, str) else json.dumps(data, indent=2, ensure_ascii=False)) + "\n"
        else:
            code = 0
            if args.handler is legacy:
                data, code = legacy(args)
                document = result(args.command, [], value=data)
            else:
                document = args.handler(args)
            content = render(document, args.format)
            if args.fail_on and any(RISKS.index(row["risk"]) >= RISKS.index(args.fail_on)
                                    for row in document["findings"]):
                code = 1
        if args.output:
            save(args.output, content)
        else:
            sys.stdout.write(content)
        return code
    except subprocess.CalledProcessError as exc:
        print(f"Error: {exc.cmd[0]} exited with status {exc.returncode}: {exc.stderr.strip()}", file=sys.stderr)
    except (OSError, ValueError, subprocess.TimeoutExpired, http.client.HTTPException) as exc:
        print(f"Error: {exc}", file=sys.stderr)
    return 2


def legacy(args):
    if args.command == "hash":
        return integrity.fingerprint(args.path), 0
    if args.command == "verify":
        if not re.fullmatch(r"[0-9a-fA-F]{64}", args.expected):
            raise ValueError("Expected a 64-character SHA-256")
        matches = hmac.compare_digest(integrity.fingerprint(args.path), args.expected.lower())
        return ("MATCH" if matches else "MISMATCH"), int(not matches)
    if args.command == "log-summary":
        return log_analyzer.summarize(args.path), 0
    return integrity.inventory(args.path), 0
