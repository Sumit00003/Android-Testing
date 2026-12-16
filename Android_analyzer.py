#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Android Security Analyzer
=========================
Static + runtime security audit for Android apps.

Usage:
    python Android_analyzer.py --apk app.apk
    python Android_analyzer.py --package com.example.app --run --watch 60 --report out.txt
    python Android_analyzer.py --package com.example.app --run          # Ctrl+C to stop

Console shows only: summary + CRITICAL/HIGH findings + live runtime alerts.
Full details go to the report file.
"""

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from datetime import datetime
from pathlib import Path

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.box import ROUNDED, SIMPLE
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.live import Live
    from rich.text import Text
except ImportError:
    print("Install rich:  pip install rich")
    sys.exit(1)

console = Console()

# ---------------------------------------------------------------------------
# Sensitive-data patterns (logcat monitor)
# ---------------------------------------------------------------------------
# NOTE: tune the region-specific ones for your audience
SENSITIVE_PATTERNS = {
    "Credit card":      r"\b(?:\d[ -]?){13,19}\b",
    "IBAN":             r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b",
    "Password":         r"(?i)(?:password|passwd|pwd|pass|secret)\s*[=:]\s*(\S+)",
    "API key / token":  r"(?i)(?:api[_-]?key|token|auth|bearer|jwt)\s*[=:]\s*([A-Za-z0-9._\-]{8,})",
    "Private key":      r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
    "Email":            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "Phone":            r"(?<!\d)(?:\+?\d{1,3}[\s-]?)?\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{4}(?!\d)",
    "SSN (US)":         r"\b\d{3}-\d{2}-\d{4}\b",
    "Aadhaar (IN)":     r"\b\d{4}\s?\d{4}\s?\d{4}\b",
    "PAN (IN)":         r"\b[A-Z]{5}\d{4}[A-Z]\b",
    "CPF (BR)":         r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b",
}

# Findings -> plain-English description + suggested test case
FINDING_DESCRIPTIONS = {
    "Application is debuggable": (
        "The app can be attached to a debugger, letting an attacker inspect memory, "
        "modify logic, or dump secrets.",
        "Run `adb shell am set-debug-app -w <package>` and attach Android Studio / jdb."
    ),
    "Backup allowed": (
        "Users (or attackers with adb) can pull the app's private data with `adb backup`.",
        "Run `adb backup -f backup.ab <package>` and unpack with `abe`."
    ),
    "Exported Activity": (
        "Other apps on the device can start this screen without permission.",
        "Launch with `adb shell am start -n <pkg>/<activity>` from another app context."
    ),
    "Exported Service": (
        "Other apps can bind/start this service.",
        "Try `adb shell am startservice -n <pkg>/<service>`."
    ),
    "Exported Receiver": (
        "Other apps can send it arbitrary broadcasts.",
        "Send an intent with `adb shell am broadcast -a <action>`."
    ),
    "Exported Provider": (
        "Any app can read/write data exposed by this content provider.",
        "Query it: `adb shell content query --uri content://<authority>/<path>`."
    ),
    "Cleartext traffic allowed": (
        "The app may transmit data over plain HTTP; credentials can be sniffed on Wi‑Fi.",
        "Intercept traffic with Burp/mitmproxy and look for HTTP requests."
    ),
    "Dangerous permission": (
        "The app requests a permission that grants access to sensitive user data.",
        "Check the manifest and confirm the feature that needs it."
    ),
    "Weak signing scheme (v1 only)": (
        "Only the legacy v1 signature is present; the app is vulnerable to the Janus attack (CVE-2017-13156).",
        "Replace the APK with a signed Janus payload on a vulnerable device."
    ),
    "Debug certificate": (
        "The APK is signed with the Android debug key – not for production.",
        "Check `keytool -printcert -jarfile app.apk`."
    ),
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def which(cmd):
    return shutil.which(cmd) or (shutil.which(cmd + ".exe") if os.name == "nt" else None)

def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 1, "", "timeout"
    except FileNotFoundError:
        return 1, "", f"not found: {cmd[0]}"

def adb_cmd(serial, *args):
    base = ["adb"]
    if serial:
        base += ["-s", serial]
    return base + list(args)

def adb_run(serial, *args, timeout=60):
    return run(adb_cmd(serial, *args), timeout=timeout)

def luhn_check(number: str) -> bool:
    digits = [int(c) for c in re.sub(r"\D", "", number)]
    if len(digits) < 13 or len(digits) > 19:
        return False
    total, alt = 0, False
    for d in reversed(digits):
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

# ---------------------------------------------------------------------------
# Findings container
# ---------------------------------------------------------------------------
class Finding:
    __slots__ = ("severity", "section", "title", "detail", "file")
    def __init__(self, severity, section, title, detail="", file=None):
        self.severity = severity
        self.section = section
        self.title = title
        self.detail = detail
        self.file = file

    def as_dict(self):
        return {
            "severity": self.severity, "section": self.section,
            "title": self.title, "detail": self.detail, "file": self.file,
        }

# ---------------------------------------------------------------------------
# Runtime logcat monitor
# ---------------------------------------------------------------------------
def get_pid(serial, package):
    rc, out, _ = adb_run(serial, "shell", "pidof", package, timeout=15)
    out = out.strip()
    return out if rc == 0 and out else None

def monitor_logcat(serial, package, duration=None, on_alert=None):
    """
    Runs `adb logcat` in a background thread and calls on_alert(alert_dict)
    whenever a sensitive pattern matches. Blocks until duration elapses or
    Ctrl+C.
    """
    alerts = []
    stop = threading.Event()

    pid = get_pid(serial, package)
    cmd = adb_cmd(serial, "logcat", "-v", "time", "-T", "1")
    if pid:
        cmd += ["--pid", pid]
    else:
        # Fallback: dump everything and filter by package name in the line
        cmd += ["*:V"]

    console.print(Panel.fit(
        "[bold yellow]Runtime monitoring active[/]\n\n"
        f"  Package : [cyan]{package}[/]\n"
        f"  PID     : [cyan]{pid or 'unknown'}[/]\n"
        f"  Mode    : {'timed (' + str(duration) + 's)' if duration else 'until Ctrl+C'}\n\n"
        "Please interact with the app now (login, payments, profile, etc.).\n"
        "Sensitive data in logs will be flagged live below.",
        box=ROUNDED, border_style="yellow"
    ))

    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, bufsize=1, errors="replace"
    )

    def _classify(line):
        for label, pat in SENSITIVE_PATTERNS.items():
            m = re.search(pat, line)
            if not m:
                continue
            value = m.group(1) if m.groups() else m.group(0)
            if label == "Credit card" and not luhn_check(value):
                continue
            # Package-name filter only when we couldn't get PID
            if not pid and package and package not in line:
                continue
            return label, value
        return None

    def _reader():
        try:
            for line in proc.stdout:
                if stop.is_set():
                    break
                hit = _classify(line)
                if hit:
                    label, value = hit
                    # Mask most of the value in the alert
                    masked = value if len(value) <= 6 else value[:3] + "•" * (len(value) - 6) + value[-3:]
                    alert = {
                        "type": label, "value": value, "masked": masked,
                        "line": line.strip()[:250],
                        "time": datetime.now().strftime("%H:%M:%S"),
                    }
                    alerts.append(alert)
                    if on_alert:
                        on_alert(alert)
        except Exception:
            pass

    t = threading.Thread(target=_reader, daemon=True)
    t.start()

    try:
        if duration:
            end = time.time() + duration
            while time.time() < end:
                time.sleep(0.5)
        else:
            while True:
                time.sleep(0.5)
    except KeyboardInterrupt:
        console.print("\n[bold]Stopping monitor…[/]")
    finally:
        stop.set()
        try:
            proc.terminate()
        except Exception:
            pass
        t.join(timeout=2)

    return alerts

# ---------------------------------------------------------------------------
# Static analysis (kept concise; fill in your existing logic if needed)
# ---------------------------------------------------------------------------
def analyze_manifest(apk_path):
    """Very small manifest parser – replace with your existing section A if you have one."""
    findings = []
    try:
        with zipfile.ZipFile(apk_path) as z:
            names = z.namelist()
            if "AndroidManifest.xml" in names:
                raw = z.read("AndroidManifest.xml")
                # binary AXML: strings are inline; crude scan
                text = raw.decode("utf-8", "ignore")
                if "android:debuggable" in text:
                    findings.append(Finding("HIGH", "A", "Application is debuggable",
                                            "android:debuggable is set"))
                if "android:allowBackup" in text and 'allowBackup="true"' in text:
                    findings.append(Finding("HIGH", "A", "Backup allowed",
                                            "android:allowBackup=true"))
                if "usesCleartextTraffic" in text and 'usesCleartextTraffic="true"' in text:
                    findings.append(Finding("HIGH", "A", "Cleartext traffic allowed",
                                            "network_security_config permits HTTP"))
    except Exception as e:
        findings.append(Finding("INFO", "A", "Manifest parse failed", str(e)))
    return findings

def analyze_cert(apk_path):
    findings = []
    keytool = which("keytool")
    if not keytool:
        findings.append(Finding("INFO", "D", "keytool not found",
                                "Install a JDK to check signing schemes"))
        return findings
    rc, out, _ = run([keytool, "-printcert", "-jarfile", apk_path], timeout=30)
    if "CN=Android Debug" in out:
        findings.append(Finding("HIGH", "D", "Debug certificate",
                                "Signed with the Android debug key"))
    return findings

# ---------------------------------------------------------------------------
# Report writer
# ---------------------------------------------------------------------------
def write_report(path, package, findings, runtime_alerts, apk=None):
    lines = []
    bar = "=" * 70
    lines.append(bar)
    lines.append("ANDROID SECURITY AUDIT REPORT")
    lines.append(bar)
    lines.append(f"Generated : {datetime.now().isoformat(timespec='seconds')}")
    lines.append(f"Package   : {package or 'n/a'}")
    if apk:
        lines.append(f"APK       : {apk}")
        lines.append(f"SHA-256   : {sha256_file(apk)}")
    lines.append("")

    # Summary
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    lines.append("[SUMMARY]")
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        lines.append(f"  {s:<9}: {counts.get(s, 0)}")
    lines.append(f"  Runtime sensitive alerts: {len(runtime_alerts)}")
    lines.append("")

    # Critical + High findings with simple descriptions
    hot = sorted([f for f in findings if f.severity in ("CRITICAL", "HIGH")],
                 key=lambda x: SEVERITY_ORDER[x.severity])
    if hot:
        lines.append(bar)
        lines.append("CRITICAL / HIGH FINDINGS")
        lines.append(bar)
        for i, f in enumerate(hot, 1):
            lines.append(f"{i}. [{f.severity}] {f.title}")
            if f.detail:
                lines.append(f"   Detail     : {f.detail}")
            desc = FINDING_DESCRIPTIONS.get(f.title)
            if desc:
                what, test = desc
                lines.append(f"   What it is : {what}")
                lines.append(f"   Test it    : {test}")
            lines.append("")

    # Runtime alerts
    if runtime_alerts:
        lines.append(bar)
        lines.append("RUNTIME SENSITIVE DATA (from logcat)")
        lines.append(bar)
        for i, a in enumerate(runtime_alerts, 1):
            lines.append(f"{i}. [{a['type']}] {a['masked']}  @ {a['time']}")
            lines.append(f"   Source line: {a['line']}")
            lines.append("")

    # Everything else
    rest = [f for f in findings if f.severity not in ("CRITICAL", "HIGH")]
    if rest:
        lines.append(bar)
        lines.append("OTHER FINDINGS")
        lines.append(bar)
        for f in rest:
            lines.append(f"  [{f.severity}] {f.title}")
            if f.detail:
                lines.append(f"     {f.detail}")
        lines.append("")

    Path(path).write_text("\n".join(lines), encoding="utf-8")

# ---------------------------------------------------------------------------
# Console summary
# ---------------------------------------------------------------------------
def show_summary(package, findings, alerts):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    table = Table(title="[bold]Android Security Audit Summary[/]",
                  box=SIMPLE, show_header=False)
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="bold magenta")
    table.add_row("Package", package or "unknown")
    table.add_row("CRITICAL", str(counts.get("CRITICAL", 0)))
    table.add_row("HIGH",     str(counts.get("HIGH", 0)))
    table.add_row("MEDIUM",   str(counts.get("MEDIUM", 0)))
    table.add_row("LOW/INFO", str(counts.get("LOW", 0) + counts.get("INFO", 0)))
    table.add_row("Runtime alerts", str(len(alerts)))
    console.print(table)

    hot = sorted([f for f in findings if f.severity in ("CRITICAL", "HIGH")],
                 key=lambda x: SEVERITY_ORDER[x.severity])
    if hot:
        console.print(Panel.fit(
            "\n".join(f"[bold red]{f.severity}[/] — {f.title}" for f in hot),
            title="[bold]Critical / High Findings[/]",
            border_style="red", box=ROUNDED
        ))

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(
        description="Android Security Analyzer – static + runtime logcat monitor",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--apk", help="Path to APK (enables static analysis)")
    ap.add_argument("--package", help="Package name (required for --run)")
    ap.add_argument("--serial", help="adb device serial (if multiple devices)")
    ap.add_argument("--run", action="store_true",
                    help="Enable runtime logcat monitoring")
    ap.add_argument("--watch", type=int, default=0,
                    help="Seconds to monitor logs (0 = until Ctrl+C)")
    ap.add_argument("--report", help="Write structured report to this file")
    args = ap.parse_args()

    if not args.apk and not args.run:
        ap.error("Provide --apk and/or --run --package <pkg>")

    findings = []

    # ---- Static analysis ----
    if args.apk:
        if not os.path.isfile(args.apk):
            console.print(f"[red]APK not found: {args.apk}[/]")
            sys.exit(1)
        with console.status("[bold cyan]Analyzing APK…[/]", spinner="dots"):
            findings += analyze_manifest(args.apk)
            findings += analyze_cert(args.apk)
            # TODO: drop your existing sections (B, C, E, F, G, H, I, J, K) here,
            #       appending to `findings`.

    # ---- Runtime monitoring ----
    alerts = []
    if args.run:
        if not args.package:
            console.print("[red]--run requires --package[/]")
            sys.exit(1)
        if not which("adb"):
            console.print("[red]adb not found in PATH[/]")
            sys.exit(1)

        def on_alert(a):
            console.print(
                f"[bold red]⚠ {a['type']}[/] → [yellow]{a['masked']}[/] "
                f"[dim]({a['time']})[/]"
            )
            console.print(f"[dim]   {a['line']}[/]")

        alerts = monitor_logcat(
            args.serial, args.package,
            duration=args.watch or None,
            on_alert=on_alert
        )

    # ---- Summary + report ----
    show_summary(args.package, findings, alerts)

    if args.report:
        write_report(args.report, args.package, findings, alerts, apk=args.apk)
        console.print(f"\n[green]✓[/] Report saved → [cyan]{args.report}[/]")
    else:
        default = f"report_{args.package or 'apk'}_{datetime.now():%Y%m%d_%H%M%S}.txt"
        write_report(default, args.package, findings, alerts, apk=args.apk)
        console.print(f"\n[green]✓[/] Report saved → [cyan]{default}[/]")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/]")
        sys.exit(130)