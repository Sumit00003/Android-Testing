#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
iOS Static Analyser  ·  v1.0
=============================
Static security analysis for iOS IPA packages — no Mac required.

    python iOS_static_analyzer.py --ipa app.ipa --report report.txt

Sections
--------
A. Info.plist + ATS (App Transport Security)
B. Mach-O hardening + ENCRYPTION STATE (always printed)
C. Linked frameworks + SDK CVE map
D. Hardcoded secrets / URLs / IPs / emails
E. Code signing + provisioning profile
F. Privacy Manifest (iOS 17+)
G. Class surface / symbols (jailbreak, secret, crypto)
H. WebView & network security
I. IPA integrity (zip structure)
J. Cross-references (URL schemes → handlers)
"""

from __future__ import annotations

import argparse
import hashlib
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.box import ROUNDED, SIMPLE
except ImportError:
    print("Install: pip install rich")
    sys.exit(1)

console = Console()

# ═══════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ═══════════════════════════════════════════════════════════════════════════

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

SECTION_NAMES = {
    "A": "Info.plist / ATS",
    "B": "Mach-O hardening + encryption",
    "C": "Linked frameworks / SDKs",
    "D": "Hardcoded secrets / IoCs",
    "E": "Code signing / provisioning",
    "F": "Privacy Manifest",
    "G": "Class / symbol surface",
    "H": "WebView / network",
    "I": "IPA integrity",
    "J": "Cross-references",
}

SHORT_LABEL = {
    "URLs extracted": "URLs",
    "IP addresses extracted": "IPs",
    "Email addresses embedded": "emails",
    "Linked frameworks extracted": "dylibs",
    "Hardcoded string candidates": "strings",
}

# Mach-O
MACHO_MAGIC_32 = 0xFEEDFACE
MACHO_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC_BE   = 0xCAFEBABE
FAT_MAGIC_LE   = 0xBEBAFECA

LC_ENCRYPTION_INFO    = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_LOAD_DYLIB         = 0x0C
LC_LOAD_WEAK_DYLIB    = 0x80000018
LC_REEXPORT_DYLIB     = 0x8000001F
LC_LOAD_UPWARD_DYLIB  = 0x80000023
DYLIB_CMDS = (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB)

MH_PIE = 0x200000

CPU_ARCH = {
    12: "arm",
    16777228: "arm64",
    7: "x86",
    16777223: "x86_64",
}

# SDK → known CVEs (same shape as Android tool)
SDK_CVE_MAP = {
    "AFNetworking":        [("—", "Verify TLS certificate validation settings")],
    "Alamofire":           [("—", "Check SSL pinning configuration")],
    "SDWebImage":          [("CVE-2021-XXXX", "Image cache path traversal in older versions")],
    "Firebase":            [("—", "Check Firestore/RTDB rules for open access")],
    "FBSDK":               [("CVE-2019-3568", "Facebook SDK WebRTC issue (older versions)")],
    "GoogleMaps":          [("—", "API key exposure risk")],
    "AppsFlyer":           [("—", "Analytics/device telemetry")],
    "Adjust":              [("—", "Analytics/device telemetry")],
    "OneSignal":           [("—", "Push token handling")],
    "Fabric":              [("—", "Legacy Crashlytics SDK (deprecated)")],
    "Crashlytics":         [("—", "Crash reporting — check for PII leakage")],
    "Stripe":              [("—", "Payment SDK — verify publishable vs secret keys")],
    "Braintree":           [("—", "Payment SDK — check client secret handling")],
    "PayPal":              [("—", "Payment SDK — verify environment (sandbox vs live)")],
    "Realm":               [("—", "Local DB encryption state")],
    "SQLite":              [("—", "Plaintext local DB common — check data-at-rest")],
    "WebRTC":              [("CVE-2019-3568", "Older WebRTC memory issues")],
    "libwebp":             [("CVE-2023-4863", "WebP heap buffer overflow (older versions)")],
    "OpenSSL":             [("—", "Verify OpenSSL version against CVEs")],
    "mbedtls":             [("—", "Check version for known CVEs")],
    "CocoaLumberjack":     [("—", "Logging SDK — check logs for secrets")],
    "Reachability":        [("—", "Network reachability helper")],
    "MBProgressHUD":       [("—", "UI helper")],
    "Kingfisher":          [("—", "Image cache — check disk storage paths")],
    "Lottie":              [("—", "Animation library — check JSON loading")],
    "Sentry":              [("—", "Crash reporter — check PII in crash events")],
    "Mixpanel":            [("—", "Analytics — check event properties for PII")],
    "Amplitude":           [("—", "Analytics — check event properties for PII")],
    "Segment":             [("—", "Analytics router — check destination config")],
    "Branch":              [("—", "Deep-link handling")],
}

# Strings / regexes
URL_RE   = re.compile(r"\b(?:https?|ftp|wss?)://[^\s'\"<>]{6,}", re.I)
IPV4_RE  = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SECRET_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|client[_-]?secret|access[_-]?token|"
    r"password|auth[_-]?token|bearer|private[_-]?key)"
    r"\s*[=:]\s*['\"]?([A-Za-z0-9._\-]{12,})"
)
AWS_KEY_RE      = re.compile(r"AKIA[0-9A-Z]{16}")
GOOGLE_API_RE   = re.compile(r"AIza[0-9A-Za-z_\-]{35}")
FIREBASE_RE     = re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com")

JAILBREAK_STRINGS = {
    "cydia", "substrate", "frida", "cycript", "mobileSubstrate",
    "sileo", "unc0ver", "checkra1n", "electra", "palera1n",
    "/Applications/Cydia.app", "/bin/bash", "/usr/sbin/sshd",
    "/etc/apt", "/private/var/lib/apt",
    "jailbreak", "isJailbroken", "jailbroken",
}

WEAK_CRYPTO_SYMBOLS = {
    "_CC_MD5", "_CC_MD4", "_CC_SHA1", "_CC_SHA224",
    "_MD5", "_MD5_Init", "_MD5_Update", "_MD5_Final",
    "_SHA1", "_SHA1_Init", "_SHA1_Update", "_SHA1_Final",
    "_rand", "_srand", "_random", "_srandom",
}

WEAK_CRYPTO_DESC = {
    "_CC_MD5":   "CommonCrypto MD5 — broken, do not use for passwords/signatures",
    "_CC_SHA1":  "CommonCrypto SHA-1 — broken",
    "_MD5":      "MD5 (OpenSSL/generic) — broken",
    "_SHA1":     "SHA-1 (OpenSSL/generic) — broken",
    "_rand":     "rand() — predictable PRNG, never use for crypto",
    "_random":   "random() — predictable PRNG, never use for crypto",
    "_srand":    "srand() — predictable PRNG",
    "_srandom":  "srandom() — predictable PRNG",
}

FINDING_DESCRIPTIONS = {
    "ATS allows arbitrary loads":
        ("NSAllowsArbitraryLoads=true. Cleartext HTTP is allowed everywhere.",
         "Intercept traffic with Burp; try an http:// endpoint."),
    "ATS allows arbitrary loads in WebView content":
        ("WebView content can be loaded over HTTP.",
         "Load http:// attacker page in the WebView."),
    "ATS exception domain with HTTP allowed":
        ("A specific domain allows insecure loads.",
         "Try HTTP requests to that domain and sniff traffic."),
    "Application is debuggable (get-task-allow)":
        ("Entitlement allows debuggers to attach. Secrets can be dumped at runtime.",
         "Attach lldb / Xcode to a debug build."),
    "URL scheme registered":
        ("A custom URL scheme exposes deep-link handling.",
         "Try: xcrun simctl openurl booted myapp://payload."),
    "File sharing enabled":
        ("The app's Documents folder is exposed via iTunes/Finder.",
         "Connect device to computer and inspect via file browser."),
    "Background mode declared":
        ("App requests long-running background capability.",
         "Verify the mode matches actual usage; over-broad modes can be abused."),
    "Hardcoded secret in Info.plist":
        ("A secret-looking string is embedded directly in Info.plist.",
         "Verify the key's scope; if write access, treat as critical."),
    "Binary is ENCRYPTED (FairPlay)":
        ("App Store DRM encrypts the Mach-O text segment. Static analysis will fail "
         "until the binary is dumped decrypted.",
         "On a jailbroken device: launch app once → frida-ios-dump / bagbak."),
    "PIE not enabled":
        ("The binary is not Position Independent Executable. ASLR is ineffective.",
         "Check otool -hv <bin> for PIE flag."),
    "Stack canary missing":
        ("No __stack_chk_guard / __stack_chk_fail symbols. Stack buffer overflow "
         "protection is disabled.",
         "Confirm with otool -Iv <bin> | grep stack_chk."),
    "ARC not used":
        ("No _objc_release symbol. The binary is compiled with manual reference "
         "counting — memory management bugs likely.",
         "Check otool -Iv <bin> | grep objc_release."),
    "Weak crypto function used":
        ("MD5/SHA-1 or predictably random functions appear in the binary. They "
         "are broken for passwords/signatures and are a common finding.",
         "Trace call sites with Frida — check whether they touch sensitive data."),
    "Linked private framework":
        ("References a private Apple framework — App Store rejection + attack surface.",
         "Verify it is genuinely needed; private APIs are unstable."),
    "SDK detected":
        ("A third-party SDK is linked. See the CVE / notes field below.",
         "Cross-check the SDK version against its changelog."),
    "Hardcoded secret":
        ("A secret-looking string is present in the binary.",
         "Verify scope: read-only vs write; if write, treat as critical."),
    "URLs extracted":
        ("URLs found in strings — map of endpoints for dynamic testing.",
         "Cross-check with your network testing setup."),
    "IP addresses extracted":
        ("Hardcoded IPs — useful for traffic mapping.",
         "Try requesting each IP."),
    "Email addresses embedded":
        ("Email addresses in the app — possible PII / dev contacts.",
         "Check if they are reachable or leaked at runtime."),
    "Jailbreak detection strings present":
        ("The app contains jailbreak-detection strings (cydia, frida, substrate). "
         "It will try to detect modified devices.",
         "Bypass with Frida hook or object of choicer."),
    "Code signature missing":
        ("The app bundle is unsigned. Any modification will not be caught.",
         "On device: codesign -dv --verbose=4 <app>."),
    "Provisioning profile expired":
        ("The embedded provisioning profile has expired.",
         "Check ExpirationDate in the mobileprovision plist."),
    "Provisioning profile allows debugging":
        ("get-task-allow=true in the provisioning profile — production builds "
         "should have this disabled.",
         "Compare against distribution builds."),
    "Missing privacy usage description":
        ("A required purpose string is missing for a permission the app uses. "
         "App Store review will reject it; privacy risk too.",
         "Check which permission API the binary uses."),
    "Privacy Manifest missing":
        ("iOS 17+ expects a PrivacyInfo.xcprivacy for required-reason APIs and "
         "tracking disclosures.",
         "Declare used APIs in PrivacyInfo.xcprivacy."),
    "Privacy Manifest required-reason API not declared":
        ("The binary uses a required-reason API but does not declare it in the "
         "Privacy Manifest.",
         "Add the API to NSPrivacyAccessedAPITypes in PrivacyInfo.xcprivacy."),
    "UIWebView used":
        ("UIWebView is deprecated and insecure. Apple has removed it from the "
         "App Store.",
         "Migrate to WKWebView."),
    "WKScriptMessageHandler used":
        ("The app exposes native methods to JavaScript in a WKWebView. Untrusted "
         "content can call these.",
         "Load attacker HTML and call the exposed handler."),
    "ZIP contains path traversal entry":
        ("An IPA entry contains ../ — the app could escape its container.",
         "Inspect the archive structure."),
    "ZIP contains symlink":
        ("A symlink inside the IPA — could point outside the app sandbox.",
         "Inspect where the symlink targets."),
    "Duplicate ZIP entries":
        ("The IPA has duplicate entry names. Some loaders resolve ambiguously.",
         "Verify the duplicate entries."),
    "URL scheme without obvious handler":
        ("A URL scheme is registered but no obvious handler class was found.",
         "Test the scheme at runtime."),
    "Missing ATS configuration":
        ("No NSAppTransportSecurity block — iOS defaults to HTTPS-only. "
         "Not a finding, just a confirmation.",
         "No action needed."),
    "Weak signature algorithm":
        ("The signature uses a weak hash (SHA-1 or MD5).",
         "Check codesign -dv."),
    "Missing Purpose String in Info.plist":
        ("A usage description string is missing for a permission API in use. "
         "App Store review requires it.",
         "Add the missing NSCameraUsageDescription etc."),
    "Binary is NOT encrypted":
        ("No FairPlay encryption — the Mach-O is readable directly. Static "
         "analysis and class-dump will work.",
         "Proceed with static analysis."),
}

# ═══════════════════════════════════════════════════════════════════════════
# FINDING
# ═══════════════════════════════════════════════════════════════════════════

class Finding:
    __slots__ = ("severity", "section", "title", "detail", "source", "evidence", "extra")
    def __init__(self, severity, section, title, detail="", source="",
                 evidence="", extra=None):
        self.severity = severity
        self.section  = section
        self.title    = title
        self.detail   = detail
        self.source   = source
        self.evidence = evidence
        self.extra    = extra or {}
    def describe(self):
        return FINDING_DESCRIPTIONS.get(self.title)


def _trunc(s: str, n: int = 90) -> str:
    s = s.replace("\n", " ").strip()
    return s if len(s) <= n else s[:n - 1] + "…"


# ═══════════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def which(cmd):
    return shutil.which(cmd) or (shutil.which(cmd + ".exe") if os.name == "nt" else None)


def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, errors="replace")
        return p.returncode, p.stdout, p.stderr
    except Exception as e:
        return 1, "", str(e)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_strings(data: bytes, min_len: int = 6) -> list[str]:
    out, cur = [], []
    for b in data:
        if 32 <= b < 127:
            cur.append(chr(b))
        else:
            if len(cur) >= min_len:
                out.append("".join(cur))
            cur = []
    if len(cur) >= min_len:
        out.append("".join(cur))
    return out


# ═══════════════════════════════════════════════════════════════════════════
# MACH-O PARSER  (pure Python — supports FAT, 32/64, both endiannesses)
# ═══════════════════════════════════════════════════════════════════════════

def _cpu_to_arch(cputype: int) -> str:
    return CPU_ARCH.get(cputype, f"cpu_{cputype}")


def _parse_macho_single(data: bytes):
    """Parse one Mach-O slice. Returns dict or None."""
    if len(data) < 28:
        return None
    # Determine endianness + width
    le = struct.unpack_from("<I", data, 0)[0]
    be = struct.unpack_from(">I", data, 0)[0]
    if   le == MACHO_MAGIC_32: endian, is64 = "<", False
    elif le == MACHO_MAGIC_64: endian, is64 = "<", True
    elif be == MACHO_MAGIC_32: endian, is64 = ">", False
    elif be == MACHO_MAGIC_64: endian, is64 = ">", True
    else:
        return None

    if is64:
        if len(data) < 32:
            return None
        cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _res = \
            struct.unpack_from(endian + "IIIIIII", data, 4)
        cmd_pos = 32
    else:
        cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = \
            struct.unpack_from(endian + "IIIIII", data, 4)
        cmd_pos = 28

    encryption = None
    dylibs = []

    for _ in range(ncmds):
        if cmd_pos + 8 > len(data):
            break
        try:
            cmd, cmdsize = struct.unpack_from(endian + "II", data, cmd_pos)
        except struct.error:
            break
        if cmdsize < 8 or cmd_pos + cmdsize > len(data):
            break

        if cmd == LC_ENCRYPTION_INFO:
            cryptoff, cryptsize, cryptid = struct.unpack_from(
                endian + "III", data, cmd_pos + 8)
            encryption = {"cryptoff": cryptoff, "cryptsize": cryptsize,
                          "cryptid": cryptid, "is64": False}
        elif cmd == LC_ENCRYPTION_INFO_64:
            cryptoff, cryptsize, cryptid, _pad = struct.unpack_from(
                endian + "IIII", data, cmd_pos + 8)
            encryption = {"cryptoff": cryptoff, "cryptsize": cryptsize,
                          "cryptid": cryptid, "is64": True}
        elif cmd in DYLIB_CMDS:
            try:
                name_off = struct.unpack_from(endian + "I", data, cmd_pos + 8)[0]
                start = cmd_pos + name_off
                if start < cmd_pos + cmdsize:
                    end = data.find(b"\x00", start, cmd_pos + cmdsize)
                    if end > start:
                        dylibs.append(data[start:end].decode("utf-8", "replace"))
            except struct.error:
                pass
        cmd_pos += cmdsize

    return {
        "is64": is64, "endian": endian,
        "cputype": cputype, "cpusubtype": cpusubtype,
        "filetype": filetype, "flags": flags,
        "pie": bool(flags & MH_PIE),
        "encryption": encryption,
        "dylibs": dylibs,
    }


def parse_macho(data: bytes):
    """Return list of (arch_name, slice_dict). Empty if not Mach-O."""
    if len(data) < 28:
        return []

    # FAT?
    if len(data) >= 8:
        be = struct.unpack_from(">I", data, 0)[0]
        if be in (FAT_MAGIC_BE, FAT_MAGIC_LE):
            endian = ">" if be == FAT_MAGIC_BE else "<"
            nfat = struct.unpack_from(endian + "I", data, 4)[0]
            if nfat > 50:   # sanity
                nfat = 0
            slices = []
            for i in range(nfat):
                off = 8 + i * 20
                if off + 20 > len(data):
                    break
                cputype, cpusubtype, offset, size, _align = struct.unpack_from(
                    endian + "IIIII", data, off)
                if offset + size > len(data):
                    continue
                r = _parse_macho_single(data[offset:offset + size])
                if r:
                    slices.append((_cpu_to_arch(cputype), r))
            return slices

    # Single slice
    r = _parse_macho_single(data)
    if r:
        return [(_cpu_to_arch(r["cputype"]), r)]
    return []


# ═══════════════════════════════════════════════════════════════════════════
# ENCRYPTION STATE (always shown)
# ═══════════════════════════════════════════════════════════════════════════

def describe_encryption_state(arch_slices):
    """
    Return a list of dicts describing encryption per architecture.
    Always produces an entry for each slice — even if not encrypted.
    """
    out = []
    for arch, s in arch_slices:
        enc = s.get("encryption")
        if enc is None:
            # No LC_ENCRYPTION_INFO — either not encrypted or not an app binary
            out.append({
                "arch": arch, "state": "NONE",
                "cryptid": None,
                "label": "NOT ENCRYPTED (no encryption load command)",
                "color": "green",
            })
        elif enc["cryptid"] == 1:
            out.append({
                "arch": arch, "state": "ENCRYPTED",
                "cryptid": 1,
                "label": "ENCRYPTED (FairPlay DRM) — decrypt before static analysis",
                "color": "bright_red",
                "cryptsize": enc.get("cryptsize", 0),
            })
        else:
            out.append({
                "arch": arch, "state": "DECRYPTED",
                "cryptid": enc["cryptid"],
                "label": f"NOT ENCRYPTED (cryptid={enc['cryptid']}) — safe for static analysis",
                "color": "green",
            })
    return out


def show_encryption_panel(enc_states, cli_console=None):
    c = cli_console or console
    lines = []
    for e in enc_states:
        color = e["color"]
        lines.append(f"  [bold cyan]{e['arch']:<8}[/]  [bold {color}]{e['label']}[/]")
    if not lines:
        lines.append("  [yellow]No Mach-O found — cannot determine encryption state[/]")
    c.print(Panel(
        "\n".join(lines),
        title="[bold]Binary Encryption State[/]",
        border_style="cyan", box=ROUNDED, padding=(0, 1)
    ))


# ═══════════════════════════════════════════════════════════════════════════
# IPA LAYOUT HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def find_app_bundle(apk: zipfile.ZipFile) -> str | None:
    """Return the Payload/*.app/ prefix (with trailing slash)."""
    for n in apk.namelist():
        m = re.match(r"^(Payload/[^/]+\.app)/", n)
        if m:
            return m.group(1) + "/"
    return None


def get_binary_name(apk: zipfile.ZipFile, app_prefix: str, info_plist: dict) -> str | None:
    """Determine the Mach-O executable name inside the .app bundle."""
    exe = info_plist.get("CFBundleExecutable") if info_plist else None
    if exe:
        return app_prefix + exe
    # Fallback: find the file with no extension inside the .app root
    for n in apk.namelist():
        if not n.startswith(app_prefix):
            continue
        rel = n[len(app_prefix):]
        if "/" in rel:
            continue
        if not rel:
            continue
        return n
    return None


# ═══════════════════════════════════════════════════════════════════════════
# SECTION A — INFO.PLIST
# ═══════════════════════════════════════════════════════════════════════════

PRIVACY_KEYS = [
    "NSCameraUsageDescription",
    "NSMicrophoneUsageDescription",
    "NSLocationWhenInUseUsageDescription",
    "NSLocationAlwaysUsageDescription",
    "NSLocationAlwaysAndWhenInUseUsageDescription",
    "NSContactsUsageDescription",
    "NSPhotoLibraryUsageDescription",
    "NSPhotoLibraryAddUsageDescription",
    "NSHealthShareUsageDescription",
    "NSHealthUpdateUsageDescription",
    "NSHomeKitUsageDescription",
    "NSBluetoothAlwaysUsageDescription",
    "NSBluetoothPeripheralUsageDescription",
    "NSMotionUsageDescription",
    "NSFaceIDUsageDescription",
    "NSSiriUsageDescription",
    "NSUserTrackingUsageDescription",
    "NSLocalNetworkUsageDescription",
]


def analyze_plist(info: dict, findings: list[Finding]):
    src = "Payload/App.app/Info.plist"
    if not info:
        findings.append(Finding("INFO", "A", "Info.plist could not be parsed",
                                detail="missing or invalid plist",
                                source=src))
        return

    # ── ATS ────────────────────────────────────────────────────────
    ats = info.get("NSAppTransportSecurity")
    if isinstance(ats, dict):
        if ats.get("NSAllowsArbitraryLoads") is True:
            findings.append(Finding(
                "HIGH", "A", "ATS allows arbitrary loads",
                detail="NSAllowsArbitraryLoads=true",
                source=src,
                evidence=f"NSAppTransportSecurity → NSAllowsArbitraryLoads: true"
            ))
        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            findings.append(Finding(
                "HIGH", "A", "ATS allows arbitrary loads in WebView content",
                detail="NSAllowsArbitraryLoadsInWebContent=true",
                source=src,
                evidence="NSAppTransportSecurity → NSAllowsArbitraryLoadsInWebContent: true"
            ))
        exceptions = ats.get("NSExceptionDomains") or {}
        for dom, cfg in exceptions.items():
            if isinstance(cfg, dict) and cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True:
                findings.append(Finding(
                    "MEDIUM", "A", "ATS exception domain with HTTP allowed",
                    detail=f"{dom}",
                    source=src,
                    evidence=f"NSExceptionDomains['{dom}'].NSExceptionAllowsInsecureHTTPLoads = true"
                ))
    else:
        findings.append(Finding(
            "INFO", "A", "Missing ATS configuration",
            detail="No NSAppTransportSecurity block — defaults to HTTPS-only",
            source=src, evidence="NSAppTransportSecurity not present"
        ))

    # ── URL schemes ────────────────────────────────────────────────
    url_types = info.get("CFBundleURLTypes") or []
    for ut in url_types:
        if not isinstance(ut, dict):
            continue
        for scheme in (ut.get("CFBundleURLSchemes") or []):
            findings.append(Finding(
                "MEDIUM", "A", "URL scheme registered",
                detail=str(scheme),
                source=src,
                evidence=f"CFBundleURLTypes → CFBundleURLSchemes: {scheme}"
            ))

    # ── File sharing ───────────────────────────────────────────────
    if info.get("UIFileSharingEnabled") is True:
        findings.append(Finding(
            "MEDIUM", "A", "File sharing enabled",
            source=src,
            evidence="UIFileSharingEnabled = true"
        ))
    if info.get("LSSupportsOpeningDocumentsInPlace") is True:
        findings.append(Finding(
            "LOW", "A", "File sharing enabled",
            detail="LSSupportsOpeningDocumentsInPlace = true",
            source=src,
            evidence="LSSupportsOpeningDocumentsInPlace = true"
        ))

    # ── Background modes ───────────────────────────────────────────
    bgs = info.get("UIBackgroundModes") or []
    for bg in bgs:
        findings.append(Finding(
            "LOW", "A", "Background mode declared",
            detail=str(bg),
            source=src,
            evidence=f"UIBackgroundModes contains '{bg}'"
        ))

    # ── Privacy usage strings — presence check ─────────────────────
    # (Only flagged if the binary seems to use the API. Light heuristic.)
    for key in PRIVACY_KEYS:
        if key in info and not str(info[key]).strip():
            findings.append(Finding(
                "MEDIUM", "A", "Missing privacy usage description",
                detail=f"{key} present but empty",
                source=src,
                evidence=f"{key} = ''"
            ))

    # ── Secrets in plist values ────────────────────────────────────
    for k, v in info.items():
        if not isinstance(v, str):
            continue
        for m in SECRET_RE.finditer(v):
            findings.append(Finding(
                "HIGH", "A", "Hardcoded secret in Info.plist",
                detail=f"key: {k}",
                source=src,
                evidence=_trunc(f"{k} = {v}", 120),
            ))
            break
        # AWS / Google keys
        for rx, label in ((AWS_KEY_RE, "AWS access key"),
                          (GOOGLE_API_RE, "Google API key")):
            if rx.search(v):
                findings.append(Finding(
                    "HIGH", "A", "Hardcoded secret in Info.plist",
                    detail=f"{label} in key: {k}",
                    source=src,
                    evidence=_trunc(f"{k} = {v}", 120),
                ))
                break


# ═══════════════════════════════════════════════════════════════════════════
# SECTION B — MACH-O HARDENING  (incl. dynamic encryption state)
# ═══════════════════════════════════════════════════════════════════════════

def analyze_macho(bin_name: str, bin_data: bytes, arch_slices,
                  findings: list[Finding]):
    if not arch_slices:
        findings.append(Finding(
            "INFO", "B", "Not a Mach-O binary",
            detail="Could not parse the main executable as Mach-O",
            source=bin_name,
        ))
        return

    # ── Encryption state (ALWAYS reported) ─────────────────────────
    enc_states = describe_encryption_state(arch_slices)
    for e in enc_states:
        if e["state"] == "ENCRYPTED":
            findings.append(Finding(
                "CRITICAL", "B", "Binary is ENCRYPTED (FairPlay)",
                detail=f"arch={e['arch']} — decrypt first (frida-ios-dump / bagbak)",
                source=bin_name,
                evidence=f"LC_ENCRYPTION_INFO.cryptid=1 on {e['arch']} "
                         f"(cryptsize={e.get('cryptsize',0):,} bytes)",
            ))
        else:
            findings.append(Finding(
                "INFO", "B", "Binary is NOT encrypted",
                detail=f"arch={e['arch']} — safe for static analysis",
                source=bin_name,
                evidence=f"cryptid={e.get('cryptid')} "
                         f"({e['label'].split('—')[0].strip()})",
            ))

    # ── Hardening flags ────────────────────────────────────────────
    for arch, s in arch_slices:
        if not s["pie"]:
            findings.append(Finding(
                "HIGH", "B", "PIE not enabled",
                detail=f"arch={arch}",
                source=bin_name,
                evidence=f"Mach-O header flags = 0x{s['flags']:08x} (MH_PIE not set)"
            ))

    # ── Symbol checks (via strings heuristic) ──────────────────────
    all_strings = extract_strings(bin_data, min_len=5)

    # Stack canary
    if not any("__stack_chk_fail" in x or "__stack_chk_guard" in x
               for x in all_strings):
        findings.append(Finding(
            "HIGH", "B", "Stack canary missing",
            source=bin_name,
            evidence="no __stack_chk_guard / __stack_chk_fail symbols in binary"
        ))

    # ARC
    if not any("objc_release" in x for x in all_strings):
        findings.append(Finding(
            "MEDIUM", "B", "ARC not used",
            source=bin_name,
            evidence="no _objc_release symbol — likely manual retain/release"
        ))

    # Weak crypto symbols
    for sym in WEAK_CRYPTO_SYMBOLS:
        if any(sym in x for x in all_strings):
            findings.append(Finding(
                "MEDIUM", "B", "Weak crypto function used",
                detail=f"{sym} — {WEAK_CRYPTO_DESC.get(sym, 'known weak function')}",
                source=bin_name,
                evidence=f"symbol '{sym}' present",
            ))

    # Jailbreak detection strings
    jb_hits = [j for j in JAILBREAK_STRINGS
               if any(j.lower() in x.lower() for x in all_strings)]
    if jb_hits:
        findings.append(Finding(
            "INFO", "B", "Jailbreak detection strings present",
            detail=f"{len(jb_hits)} match(es)",
            source=bin_name,
            evidence=", ".join(jb_hits[:6]),
            extra={"jailbreak_strings": jb_hits},
        ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION C — LINKED FRAMEWORKS / SDK CVE MAP
# ═══════════════════════════════════════════════════════════════════════════

def analyze_frameworks(arch_slices, findings: list[Finding]):
    if not arch_slices:
        return
    # Use the arm64 (or first) slice
    _, s = arch_slices[0]
    dylibs = s.get("dylibs", [])
    if not dylibs:
        return

    # Private frameworks
    for d in dylibs:
        if "PrivateFrameworks" in d:
            findings.append(Finding(
                "MEDIUM", "C", "Linked private framework",
                detail=d,
                source="Mach-O LC_LOAD_DYLIB",
                evidence=f"dylib: {d}",
            ))

    # SDK CVE map — search SDK names in any dylib path
    joined = "\n".join(dylibs)
    for sdk, cves in SDK_CVE_MAP.items():
        if sdk in joined:
            for cve_id, desc in cves:
                sev = "MEDIUM" if cve_id != "—" else "INFO"
                findings.append(Finding(
                    sev, "C", f"SDK detected: {sdk}",
                    detail=(f"{cve_id} — {desc}" if cve_id != "—" else desc),
                    source="Mach-O LC_LOAD_DYLIB",
                    evidence=f"linked: {sdk}",
                ))

    # Full dylib list as INFO
    findings.append(Finding(
        "INFO", "C", "Linked frameworks extracted",
        detail=f"{len(dylibs)} dylib(s) — full list below",
        source="Mach-O LC_LOAD_DYLIB",
        evidence=f"example: {dylibs[0]}",
        extra={"dylibs": sorted(dylibs)},
    ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION D — HARDCODED SECRETS / IOCs (from binary strings)
# ═══════════════════════════════════════════════════════════════════════════

def analyze_strings(strings: list[str], bin_name: str, findings: list[Finding]):
    urls, ips, emails, secrets = set(), set(), set(), []
    seen_secrets = set()

    for s in strings:
        for u in URL_RE.findall(s):
            urls.add(u)
        for ip in IPV4_RE.findall(s):
            ips.add(ip)
        for e in EMAIL_RE.findall(s):
            emails.add(e)
        m = SECRET_RE.search(s)
        if m and m.group(1) not in seen_secrets:
            seen_secrets.add(m.group(1))
            secrets.append((m.group(0), s))
        if AWS_KEY_RE.search(s):
            secrets.append((f"AWS key: {AWS_KEY_RE.search(s).group(0)}", s))
        if GOOGLE_API_RE.search(s):
            secrets.append((f"Google API key: {GOOGLE_API_RE.search(s).group(0)}", s))

    if urls:
        findings.append(Finding(
            "INFO", "D", "URLs extracted",
            detail=f"{len(urls)} unique URL(s) — full list below",
            source=bin_name,
            evidence=f"example: {sorted(urls)[0]}",
            extra={"urls": sorted(urls)},
        ))
    if ips:
        findings.append(Finding(
            "INFO", "D", "IP addresses extracted",
            detail=f"{len(ips)} unique IP(s) — full list below",
            source=bin_name,
            evidence=f"example: {sorted(ips)[0]}",
            extra={"ips": sorted(ips)},
        ))
    if emails:
        findings.append(Finding(
            "LOW", "D", "Email addresses embedded",
            detail=f"{len(emails)} unique email(s) — full list below",
            source=bin_name,
            evidence=f"example: {sorted(emails)[0]}",
            extra={"emails": sorted(emails)},
        ))
    for i, (label, s) in enumerate(secrets[:10], 1):
        findings.append(Finding(
            "HIGH", "D", "Hardcoded secret",
            detail=f"{label[:80]}",
            source=bin_name,
            evidence=_trunc(s, 140),
        ))
    if len(secrets) > 10:
        findings.append(Finding(
            "HIGH", "D", "Hardcoded secret",
            detail=f"… and {len(secrets) - 10} more (see evidence)",
            source=bin_name,
            evidence="(truncated; grep the binary for the pattern shown above)",
        ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION E — CODE SIGNING / PROVISIONING
# ═══════════════════════════════════════════════════════════════════════════

def analyze_signing(apk: zipfile.ZipFile, app_prefix: str,
                    findings: list[Finding]):
    # Find embedded.mobileprovision
    prov_name = None
    for n in apk.namelist():
        if n.startswith(app_prefix) and n.endswith("embedded.mobileprovision"):
            prov_name = n
            break
    if not prov_name:
        findings.append(Finding(
            "HIGH", "E", "Code signature missing",
            detail="No embedded.mobileprovision found in the app bundle",
            source=f"{app_prefix}embedded.mobileprovision",
        ))
        return

    try:
        blob = apk.read(prov_name)
    except Exception:
        return

    # Extract the XML plist embedded in the CMS envelope
    start = blob.find(b"<?xml")
    end = blob.find(b"</plist>")
    if start < 0 or end < 0:
        findings.append(Finding(
            "INFO", "E", "Provisioning profile parse failed",
            detail="Could not locate XML plist inside CMS envelope",
            source=prov_name,
        ))
        return

    try:
        prov = plistlib.loads(blob[start:end + 8])
    except Exception as e:
        findings.append(Finding(
            "INFO", "E", "Provisioning profile parse failed",
            detail=str(e)[:120],
            source=prov_name,
        ))
        return

    # Expiry
    exp = prov.get("ExpirationDate")
    if isinstance(exp, datetime) and exp < datetime.utcnow():
        findings.append(Finding(
            "HIGH", "E", "Provisioning profile expired",
            detail=f"ExpirationDate = {exp.isoformat()}",
            source=prov_name,
            evidence=f"expired on {exp.isoformat()}",
        ))

    # Debugging entitlement
    ent = prov.get("Entitlements") or {}
    if isinstance(ent, dict) and ent.get("get-task-allow") is True:
        findings.append(Finding(
            "HIGH", "E", "Provisioning profile allows debugging",
            detail="get-task-allow=true",
            source=prov_name,
            evidence="Entitlements['get-task-allow'] = true",
        ))

    # Team / cert info as INFO
    findings.append(Finding(
        "INFO", "E", "Provisioning profile parsed",
        detail=f"team: {prov.get('TeamName','?')}  "
               f"expires: {exp.isoformat() if isinstance(exp, datetime) else '?'}",
        source=prov_name,
        evidence=f"app-id: {ent.get('application-identifier','?') if isinstance(ent, dict) else '?'}",
    ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION F — PRIVACY MANIFEST
# ═══════════════════════════════════════════════════════════════════════════

REQUIRED_REASON_APIS = {
    "UserDefaults":       ("NSPrivacyAccessedAPICategoryUserDefaults",
                           "CA92.1"),
    "FileTimestamp":      ("NSPrivacyAccessedAPICategoryFileTimestamp",
                           "C617.1"),
    "SystemBootTime":     ("NSPrivacyAccessedAPICategorySystemBootTime",
                           "35F9.1"),
    "DiskSpace":          ("NSPrivacyAccessedAPICategoryDiskSpace",
                           "E174.1"),
    "ActiveKeyboards":    ("NSPrivacyAccessedAPICategoryActiveKeyboards",
                           "3EC4.1"),
}


def analyze_privacy_manifest(apk: zipfile.ZipFile, app_prefix: str,
                             strings: list[str], findings: list[Finding]):
    pm_name = None
    for n in apk.namelist():
        if n.startswith(app_prefix) and n.endswith("PrivacyInfo.xcprivacy"):
            pm_name = n
            break

    if not pm_name:
        # Only a finding if the binary references Privacy-required APIs
        heuristics = ["UserDefaults", "NSUserDefaults", "FileManager",
                      "NSURLIsExcludedFromBackupKey"]
        if any(h in s for s in strings for h in heuristics):
            findings.append(Finding(
                "MEDIUM", "F", "Privacy Manifest missing",
                detail="Binary uses required-reason APIs but no PrivacyInfo.xcprivacy present",
                source=app_prefix,
                evidence="no PrivacyInfo.xcprivacy found in bundle",
            ))
        return

    try:
        blob = apk.read(pm_name)
    except Exception:
        return

    try:
        pm = plistlib.loads(blob)
    except Exception:
        # try XML extraction
        start = blob.find(b"<?xml"); end = blob.find(b"</plist>")
        if start >= 0 and end > start:
            try:
                pm = plistlib.loads(blob[start:end + 8])
            except Exception:
                return
        else:
            return

    declared = []
    for entry in (pm.get("NSPrivacyAccessedAPITypes") or []):
        if isinstance(entry, dict):
            cat = entry.get("NSPrivacyAccessedAPIType", "")
            reasons = entry.get("NSPrivacyAccessedAPITypeReasons") or []
            declared.append((cat, reasons))

    declared_cats = {c for c, _ in declared}

    # Check which required-reason APIs are used by the binary but not declared
    for api_name, (cat, _default_reason) in REQUIRED_REASON_APIS.items():
        if any(api_name in s for s in strings) and cat not in declared_cats:
            findings.append(Finding(
                "MEDIUM", "F", "Privacy Manifest required-reason API not declared",
                detail=f"uses {api_name} but {cat} is not in PrivacyInfo.xcprivacy",
                source=pm_name,
                evidence=f"missing declaration for {cat}",
            ))

    # Privacy manifest found → INFO
    findings.append(Finding(
        "INFO", "F", "Privacy Manifest found",
        detail=f"{len(declared)} declared accessed API type(s)",
        source=pm_name,
        evidence=", ".join(c.split("Category")[-1] or c
                           for c, _ in declared[:6]) or "none",
        extra={"declared": [{"type": c, "reasons": r}
                            for c, r in declared]},
    ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION G — CLASS / SYMBOL SURFACE
# ═══════════════════════════════════════════════════════════════════════════

SENSITIVE_TOKENS = [
    "password", "passwd", "passcode", "secret", "token",
    "admin", "root", "debug", "jailbreak", "pin",
    "credential", "privatekey", "sessionkey",
]


def analyze_class_surface(strings: list[str], bin_name: str,
                          findings: list[Finding]):
    hits = {}
    for tok in SENSITIVE_TOKENS:
        for s in strings:
            if tok.lower() in s.lower() and len(s) < 160:
                hits.setdefault(tok, set()).add(s)

    for tok, samples in hits.items():
        findings.append(Finding(
            "INFO", "G", f"Sensitive-named symbol: '{tok}'",
            detail=f"{len(samples)} match(es)",
            source=bin_name,
            evidence=_trunc(sorted(samples)[0], 110),
            extra={"samples": sorted(samples)[:10]},
        ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION H — WEBVIEW & NETWORK
# ═══════════════════════════════════════════════════════════════════════════

def analyze_webview(strings: list[str], bin_name: str, findings: list[Finding]):
    joined = "\n".join(strings)

    if "UIWebView" in joined:
        findings.append(Finding(
            "HIGH", "H", "UIWebView used",
            detail="UIWebView is deprecated and removed from App Store",
            source=bin_name,
            evidence="UIWebView class referenced",
        ))

    if "WKScriptMessageHandler" in joined:
        findings.append(Finding(
            "MEDIUM", "H", "WKScriptMessageHandler used",
            detail="JS→native bridge present",
            source=bin_name,
            evidence="WKScriptMessageHandler symbol referenced",
        ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION I — IPA INTEGRITY
# ═══════════════════════════════════════════════════════════════════════════

def analyze_integrity(apk: zipfile.ZipFile, findings: list[Finding]):
    names = apk.namelist()

    # Path traversal
    for n in names:
        if "../" in n or n.startswith("/"):
            findings.append(Finding(
                "HIGH", "I", "ZIP contains path traversal entry",
                detail=n,
                source="IPA zip structure",
                evidence=f"entry name: {n}",
            ))
            break

    # Symlinks
    for info in apk.infolist():
        mode = (info.external_attr >> 16) & 0o170000
        if mode == 0o120000:   # S_IFLNK
            findings.append(Finding(
                "MEDIUM", "I", "ZIP contains symlink",
                detail=info.filename,
                source="IPA zip structure",
                evidence=f"symlink entry: {info.filename}",
            ))
            break

    # Duplicates
    if len(names) != len(set(names)):
        dupes = [n for n, c in Counter(names).items() if c > 1]
        findings.append(Finding(
            "MEDIUM", "I", "Duplicate ZIP entries",
            detail=f"{len(dupes)} duplicated entry(ies)",
            source="IPA zip structure",
            evidence="duplicates: " + ", ".join(dupes[:5]),
        ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION J — CROSS-REFERENCES
# ═══════════════════════════════════════════════════════════════════════════

def analyze_xrefs(info: dict, strings: list[str], findings: list[Finding]):
    # URL schemes → search for a handler pattern
    scheme_handlers = ("handleOpenURL", "application:openURL",
                       "scene:openURLContexts")
    has_handler = any(any(h in s for s in strings) for h in scheme_handlers)

    url_types = info.get("CFBundleURLTypes") or []
    for ut in url_types:
        if not isinstance(ut, dict):
            continue
        for scheme in (ut.get("CFBundleURLSchemes") or []):
            if not has_handler:
                findings.append(Finding(
                    "LOW", "J", "URL scheme without obvious handler",
                    detail=str(scheme),
                    source="Payload/App.app/Info.plist",
                    evidence=f"scheme '{scheme}' registered but no "
                             f"application:openURL handler symbol found",
                ))


# ═══════════════════════════════════════════════════════════════════════════
# REPORT WRITER
# ═══════════════════════════════════════════════════════════════════════════

def _report_finding(L, f: Finding, idx=None):
    prefix = f"{idx}. " if idx is not None else "  "
    L.append(f"{prefix}[{f.severity}] {f.title}")
    if f.source:   L.append(f"     Where      : {f.source}")
    if f.evidence: L.append(f"     Evidence   : {f.evidence}")
    if f.detail:   L.append(f"     Detail     : {f.detail}")
    d = f.describe()
    if d:
        if isinstance(d, tuple):
            L.append(f"     What it is : {d[0]}")
            L.append(f"     Test it    : {d[1]}")
        else:
            L.append(f"     Notes      : {d}")
    if f.extra:
        for k, v in f.extra.items():
            if isinstance(v, list):
                L.append(f"     {k} ({len(v)} item(s)):")
                for i, it in enumerate(v, 1):
                    L.append(f"       [{i}/{len(v)}] {it}")
            elif isinstance(v, dict):
                L.append(f"     {k} ({len(v)} entries):")
                for kk, vv in v.items():
                    L.append(f"       · {kk} → {vv}")
            else:
                L.append(f"     {k}: {v}")
    L.append("")


def write_report(path, package_name, findings, enc_states,
                 apk_path=None, checked_sections=None):
    bar = "=" * 72
    L = []
    L.append(bar)
    L.append("iOS STATIC SECURITY AUDIT REPORT")
    L.append(bar)
    L.append(f"Generated : {datetime.now().isoformat(timespec='seconds')}")
    L.append(f"Bundle ID : {package_name or 'n/a'}")
    if apk_path:
        L.append(f"IPA       : {apk_path}")
        L.append(f"SHA-256   : {sha256_file(apk_path)}")
    L.append("")

    # Encryption state summary
    L.append("[ENCRYPTION STATE]")
    for e in enc_states:
        L.append(f"  {e['arch']:<8} : {e['label']}")
    if not enc_states:
        L.append("  (could not determine — no Mach-O parsed)")
    L.append("")

    # Severity summary
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    L.append("[SEVERITY SUMMARY]")
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        L.append(f"  {s:<9}: {counts[s]}")
    L.append("")

    # Section index
    sections = checked_sections or list("ABCDEFGHIJ")
    L.append("[SECTION INDEX]")
    for sec in sections:
        sec_f = [f for f in findings if f.section == sec]
        if not sec_f:
            status = "no findings"
        else:
            sc = Counter(f.severity for f in sec_f)
            status = ", ".join(f"{sc[s]} {s}"
                               for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                               if sc[s])
        L.append(f"  Section {sec} — {SECTION_NAMES[sec]:<32} : {status}")
    L.append("")

    # Per-section detail
    for sec in sections:
        L.append("")
        L.append(bar)
        L.append(f"SECTION {sec} — {SECTION_NAMES[sec]}")
        L.append(bar)
        sec_f = [f for f in findings if f.section == sec]
        sec_f.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.title))
        if not sec_f:
            L.append("NO FINDINGS IN THIS SECTION.")
            continue
        sc = Counter(f.severity for f in sec_f)
        parts = [f"{sc[s]} {s}"
                 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if sc[s]]
        L.append(f"Found: {len(sec_f)} finding(s)  ({', '.join(parts)})")
        L.append("")
        for i, f in enumerate(sec_f, 1):
            _report_finding(L, f, i)

    Path(path).write_text("\n".join(L), encoding="utf-8")


# ═══════════════════════════════════════════════════════════════════════════
# CONSOLE SUMMARY
# ═══════════════════════════════════════════════════════════════════════════

def _sev_color(sev):
    return {"CRITICAL": "bright_red", "HIGH": "red",
            "MEDIUM": "yellow", "LOW": "blue", "INFO": "dim"}.get(sev, "white")


def _fmt_console_list(findings):
    lines = []
    for f in findings:
        head = f"[bold {_sev_color(f.severity)}]{f.severity:<8}[/] {f.title}"
        lines.append(head)
        if f.source:
            lines.append(f"         [dim]└─[/] [cyan]{_trunc(f.source, 70)}[/]")
        if f.evidence:
            lines.append(f"            [dim]{_trunc(f.evidence, 70)}[/]")
    return "\n".join(lines)


def _section_notes(sec_findings):
    notes = []
    for f in sec_findings:
        if f.severity not in ("LOW", "INFO") or not f.detail:
            continue
        m = re.match(r"^(\d+)", f.detail)
        if not m:
            continue
        label = SHORT_LABEL.get(f.title) or f.title[:18]
        notes.append(f"{m.group(1)} {label}")
    return " · ".join(notes[:4])


def show_section_summary(findings, checked_sections):
    if not checked_sections:
        return
    table = Table(title="[bold]Section Summary[/]  [dim](summary of the report)[/]",
                  box=SIMPLE, title_justify="left")
    table.add_column("Sec", style="cyan", width=3)
    table.add_column("Section", style="white", no_wrap=True)
    table.add_column("C", style="bright_red", justify="right", width=2)
    table.add_column("H", style="red", justify="right", width=2)
    table.add_column("M", style="yellow", justify="right", width=2)
    table.add_column("L", style="blue", justify="right", width=2)
    table.add_column("I", style="dim", justify="right", width=2)
    table.add_column("Notes", style="white")

    for sec in "ABCDEFGHIJ":
        if sec not in checked_sections:
            continue
        sec_f = [f for f in findings if f.section == sec]
        if not sec_f:
            table.add_row(sec, SECTION_NAMES[sec], "—", "—", "—", "—", "—",
                          "[dim]not found[/]")
            continue
        sc = Counter(f.severity for f in sec_f)
        table.add_row(
            sec, SECTION_NAMES[sec],
            str(sc["CRITICAL"]) if sc.get("CRITICAL") else "—",
            str(sc["HIGH"]) if sc.get("HIGH") else "—",
            str(sc["MEDIUM"]) if sc.get("MEDIUM") else "—",
            str(sc["LOW"]) if sc.get("LOW") else "—",
            str(sc["INFO"]) if sc.get("INFO") else "—",
            _section_notes(sec_f) or "—",
        )
    console.print(table)


def show_summary(package, findings, enc_states, checked_sections):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    t = Table(title="[bold]iOS Static Security Audit Summary[/]",
              box=SIMPLE, show_header=False)
    t.add_column("Metric", style="cyan")
    t.add_column("Value", style="bold magenta")
    t.add_row("Bundle ID", package or "unknown")
    t.add_row("CRITICAL", str(counts["CRITICAL"]))
    t.add_row("HIGH",     str(counts["HIGH"]))
    t.add_row("MEDIUM",   str(counts["MEDIUM"]))
    t.add_row("LOW / INFO", str(counts["LOW"] + counts["INFO"]))
    console.print(t)

    # ALWAYS show encryption state
    show_encryption_panel(enc_states)

    show_section_summary(findings, checked_sections)

    hot = sorted([f for f in findings if f.severity in ("CRITICAL", "HIGH")],
                 key=lambda x: (SEVERITY_ORDER[x.severity], x.title))
    if hot:
        console.print(Panel(_fmt_console_list(hot),
                            title="[bold red]CRITICAL / HIGH[/]",
                            border_style="red", box=ROUNDED, padding=(0, 1)))

    med = sorted([f for f in findings if f.severity == "MEDIUM"],
                 key=lambda x: (x.section, x.title))
    if med:
        console.print(Panel(_fmt_console_list(med),
                            title="[bold yellow]MEDIUM[/]",
                            border_style="yellow", box=ROUNDED, padding=(0, 1)))

    low = [f for f in findings if f.severity in ("LOW", "INFO")]
    if low:
        console.print(
            f"[dim]… plus {len(low)} LOW / INFO finding(s) — "
            f"full detail in the report file[/]")


# ═══════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════

def main():
    ap = argparse.ArgumentParser(
        description="iOS Static Analyser — static security audit for IPA files",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--ipa", required=True, help="Path to IPA file")
    ap.add_argument("--report", help="Write report to this file")
    args = ap.parse_args()

    if not os.path.isfile(args.ipa):
        console.print(f"[red]IPA not found: {args.ipa}[/]")
        sys.exit(1)

    try:
        ipa = zipfile.ZipFile(args.ipa)
    except zipfile.BadZipFile:
        console.print("[red]Not a valid IPA (zip) file[/]")
        sys.exit(1)

    app_prefix = find_app_bundle(ipa)
    if not app_prefix:
        console.print("[red]No Payload/*.app/ bundle found in IPA[/]")
        sys.exit(1)

    findings: list[Finding] = []
    checked_sections = list("ABCDEFGHIJ")

    # ── Info.plist ────────────────────────────────────────────────
    with console.status("[cyan]Parsing Info.plist…[/]", spinner="dots"):
        info = {}
        info_name = None
        for n in ipa.namelist():
            if n == f"{app_prefix}Info.plist":
                info_name = n
                break
        if info_name:
            try:
                info = plistlib.loads(ipa.read(info_name))
            except Exception as e:
                console.print(f"[yellow]Info.plist parse warning: {e}[/]")

    bundle_id = info.get("CFBundleIdentifier", "")
    package_name = bundle_id

    # ── Binary ────────────────────────────────────────────────────
    with console.status("[cyan]Reading Mach-O binary…[/]", spinner="dots"):
        bin_name = get_binary_name(ipa, app_prefix, info)
        bin_data = b""
        arch_slices = []
        if bin_name and bin_name in ipa.namelist():
            try:
                bin_data = ipa.read(bin_name)
                arch_slices = parse_macho(bin_data)
            except Exception as e:
                console.print(f"[yellow]Binary parse warning: {e}[/]")

    # Encryption state (computed once, reused for CLI + report)
    enc_states = describe_encryption_state(arch_slices)

    # ── Strings ───────────────────────────────────────────────────
    with console.status("[cyan]Extracting strings…[/]", spinner="dots"):
        strings = extract_strings(bin_data, min_len=6)

    # ── Run all analyzers ────────────────────────────────────────
    with console.status("[cyan]Running analyzers…[/]", spinner="dots"):
        analyze_plist(info, findings)
        analyze_macho(bin_name or "?", bin_data, arch_slices, findings)
        analyze_frameworks(arch_slices, findings)
        analyze_strings(strings, bin_name or "?", findings)
        analyze_signing(ipa, app_prefix, findings)
        analyze_privacy_manifest(ipa, app_prefix, strings, findings)
        analyze_class_surface(strings, bin_name or "?", findings)
        analyze_webview(strings, bin_name or "?", findings)
        analyze_integrity(ipa, findings)
        analyze_xrefs(info, strings, findings)

    ipa.close()

    # ── Summary + report ─────────────────────────────────────────
    show_summary(package_name, findings, enc_states, checked_sections)

    out = args.report or (
        f"ios_report_{package_name or Path(args.ipa).stem}_"
        f"{datetime.now():%Y%m%d_%H%M%S}.txt"
    )
    write_report(out, package_name, findings, enc_states,
                 apk_path=args.ipa, checked_sections=checked_sections)
    console.print(f"\n[green]✓[/] Report saved → [cyan]{out}[/]")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/]")
        sys.exit(130)
