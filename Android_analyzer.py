#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Android Security Analyzer  ·  v2.3
===================================
Static + runtime security audit for Android applications.

Console : summary + section summary + CRITICAL/HIGH/MEDIUM findings + live logcat alerts
Report  : per-section, every finding with full provenance, or "NO FINDINGS"

Sections
--------
A. Manifest analysis          G. URL / IoC extraction
B. Code patterns (DEX)       H. Entropy heuristics
C. Packer fingerprints        I. Taint hints
D. Certificates               J. APK integrity
E. Native libraries           K. Cross-references
F. SDK + CVE map              R. Runtime logcat monitor (--run)
"""

from __future__ import annotations

import argparse
import hashlib
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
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
    print("Missing dependency.  Install with:  pip install rich")
    sys.exit(1)

console = Console()

# ═══════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ═══════════════════════════════════════════════════════════════════════════

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

SECTION_NAMES = {
    "A": "Manifest analysis",
    "B": "Code patterns",
    "C": "Packer fingerprints",
    "D": "Certificates",
    "E": "Native libraries",
    "F": "SDK + CVE map",
    "G": "URL / IoC extraction",
    "H": "Entropy heuristics",
    "I": "Taint hints",
    "J": "APK integrity",
    "K": "Cross-references",
    "R": "Runtime logcat monitor",
}

# Compact labels used by the CLI section summary
SHORT_LABEL = {
    "URLs extracted": "URLs",
    "IP addresses extracted": "IPs",
    "Email addresses embedded": "emails",
    "Application uses JNI": "native libs",
    "Permission-protected component": "protected components",
}

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS":            "Reads your SMS messages",
    "android.permission.SEND_SMS":            "Sends SMS without your interaction",
    "android.permission.RECEIVE_SMS":         "Intercepts incoming SMS (OTP!)",
    "android.permission.READ_CONTACTS":       "Reads your contact list",
    "android.permission.WRITE_CONTACTS":      "Modifies your contacts",
    "android.permission.READ_CALL_LOG":       "Reads call history",
    "android.permission.WRITE_CALL_LOG":      "Modifies call history",
    "android.permission.RECORD_AUDIO":        "Records microphone audio",
    "android.permission.CAMERA":              "Accesses the camera",
    "android.permission.ACCESS_FINE_LOCATION":"Precise GPS location",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "Tracks location in background",
    "android.permission.READ_EXTERNAL_STORAGE":"Reads files on the device",
    "android.permission.WRITE_EXTERNAL_STORAGE":"Writes files on the device",
    "android.permission.READ_PHONE_STATE":    "Reads device/network identifiers",
    "android.permission.READ_PHONE_NUMBERS":  "Reads your phone number",
    "android.permission.GET_ACCOUNTS":        "Lists accounts on the device",
    "android.permission.SYSTEM_ALERT_WINDOW": "Draws over other apps (tap-jacking)",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "Full UI control (very dangerous)",
    "android.permission.REQUEST_INSTALL_PACKAGES":   "Installs other apps",
    "android.permission.QUERY_ALL_PACKAGES":  "Enumerates installed apps",
}

PACKER_SIGNATURES = {
    "Bangcle (SecNeo)":     ["libsecexe.so", "libsecmain.so", "libDexHelper.so", "com.secneo.apkwrapper"],
    "Qihoo 360 Jiagu":      ["libjiagu.so", "libjiagu_a64.so", "libjgdtc.so", "com.qihoo.util"],
    "Tencent Legu":         ["libshella.so", "libshellx.so", "libtup.so", "com.tencent.StubShell"],
    "Alibaba / AliSec":     ["libmobisec.so", "libsgmain.so", "libsgsecuritybody.so", "com.ali.mobisecenhance"],
    "Nagain (NQ Shield)":   ["libchaosvmp.so", "libddog.so", "libfdog.so", "libnqshield.so"],
    "Tencent WeChat Legu":  ["libshellx-signed.so", "com.tencent.StubShell"],
    "DexProtector":         ["libdexprotector.so", "com.dexprotector"],
    "DexGuard":             ["dexguard", "com.guardsquare"],
    "ProGuard (R8)":        ["mapping.txt", "com.android.tools.r8"],
    "APKProtect":           ["libAPKProtect.so"],
    "Ijatdi / Aijiami":     ["libexec.so", "libexecmain.so", "libiaijiami.so"],
    "Virbox":               ["libvbs.so"],
    "Generic protect libs": ["libprotectClass.so", "libprotect.so"],
}

SDK_CVE_MAP = {
    "okhttp":               [("CVE-2021-0341", "SSL certificate verification bypass (okhttp < 4.9.2)")],
    "OkHttp":               [("CVE-2021-0341", "SSL certificate verification bypass (okhttp < 4.9.2)")],
    "com.facebook":         [("CVE-2019-3568", "Facebook SDK WebRTC issue (older versions)")],
    "com.google.android.gms":[("CVE-2020-8913", "Play Core library path traversal")],
    "play.core":            [("CVE-2020-8913", "Play Core path traversal")],
    "volley":               [("—", "Volley older versions had insecure caching")],
    "retrofit":             [("—", "Check Retrofit version for TLS defaults")],
    "unity3d":              [("—", "Unity runtimes had memory corruption bugs in older versions")],
    "cordova":              [("—", "Old Cordova plugins may allow arbitrary file access")],
    "org.apache.cordova":   [("—", "Cordova JS bridge issues")],
    "com.adjust.sdk":       [("—", "Adjust SDK network telemetry")],
    "com.appsflyer":        [("—", "AppsFlyer telemetry")],
    "com.onesignal":        [("—", "OneSignal push tokens")],
    "io.branch":            [("—", "Branch deep-link handling")],
    "com.amplitude":        [("—", "Amplitude analytics")],
    "com.mixpanel":         [("—", "Mixpanel analytics")],
    "com.crashlytics":      [("—", "Crashlytics old versions leak data")],
    "io.fabric":            [("—", "Fabric SDK")],
    "com.google.firebase":  [("—", "Firebase – check rules for open databases")],
    "com.google.android.gms.ads": [("—", "Google Ads – may collect identifiers")],
    "com.facebook.ads":     [("—", "Facebook Ads audience network")],
    "com.unity3d.ads":      [("—", "Unity Ads")],
    "com.applovin":         [("—", "AppLovin")],
}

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
    "JWT":              r"\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b",
}

FINDING_DESCRIPTIONS = {
    "Application is debuggable":
        ("The app can be attached to a debugger. An attacker with USB access can inspect "
         "memory, change logic, and dump secrets.",
         "Run: adb shell am set-debug-app -w <pkg>  then attach Android Studio."),
    "Backup allowed (allowBackup=true)":
        ("Users with adb can pull the app's private data with a one-line command.",
         "Run: adb backup -f backup.ab <pkg>  then unpack with 'abe'."),
    "Cleartext traffic allowed":
        ("Traffic over HTTP is not blocked. On public Wi-Fi an attacker can sniff "
         "or modify requests (credentials, tokens).",
         "Intercept traffic with Burp/mitmproxy and look for http:// URLs."),
    "Exported Activity without permission":
        ("Any other app on the device can start this screen. It may leak data or let "
         "another app drive your UI.",
         "From another app: am start -n <pkg>/<activity>."),
    "Exported Service without permission":
        ("Any other app can bind/start this service and call its methods.",
         "am startservice -n <pkg>/<service>."),
    "Exported Receiver without permission":
        ("Any other app can send it broadcasts. If it triggers sensitive actions, "
         "attackers can abuse it.",
         "am broadcast -a <action> -n <pkg>/<receiver>."),
    "Exported Provider without permission":
        ("Any other app can query or write to this content provider and read "
         "its data.",
         "adb shell content query --uri content://<authority>/<path>."),
    "Dangerous permission requested":
        ("The app asks for a permission that gives access to private user data.",
         "Confirm the feature that requires it; look for over-requesting."),
    "Weak signing (v1 only)":
        ("The APK is signed only with legacy v1. Vulnerable to the Janus attack "
         "(CVE-2017-13156).",
         "Sign a Janus payload and replace the APK on a vulnerable device."),
    "Debug certificate":
        ("The APK is signed with Android's debug key — not for production.",
         "keytool -printcert -jarfile app.apk."),
    "WebView JS interface exposed":
        ("JavaScript in the WebView can call native Java methods. If the WebView "
         "loads untrusted content, attackers can execute native code.",
         "Load attacker-controlled HTML in the WebView and call the exposed "
         "interface methods."),
    "WebView JavaScript enabled":
        ("The WebView executes JavaScript. Combine with untrusted content and it "
         "becomes dangerous.",
         "Check what URLs the WebView loads; try XSS payloads."),
    "Dynamic code loading":
        ("The app can load external code at runtime (DexClassLoader, etc.). "
         "If not properly validated, attackers can substitute code.",
         "Look for server-controlled loading of .dex/.jar over HTTP."),
    "Reflection usage":
        ("The app uses reflection (Class.forName). This can hide dangerous calls "
         "from static analysis.",
         "Trace reflection targets with Frida on a running device."),
    "Command execution":
        ("The app calls Runtime.exec / ProcessBuilder. If user input reaches it, "
         "command injection is possible.",
         "Fuzz any inputs that lead here; check for shell metacharacters."),
    "SQL usage (rawQuery/execSQL)":
        ("SQLite queries are built from strings. If the input is user-controlled, "
         "SQL injection is possible.",
         "Send inputs with quotes/semicolons and watch DB errors."),
    "Packer / obfuscator detected":
        ("The APK is protected by a known packer/obfuscator. Static analysis may "
         "be incomplete; runtime dumping is needed.",
         "Use Frida / frida-dexdump to dump the DEX after the app unpacks it."),
    "High-entropy blob":
        ("A large chunk of data has very high entropy, which suggests encryption "
         "or obfuscation. It may hide keys or URLs.",
         "Dump the section at runtime (Frida) to see the decrypted content."),
    "Native anti-analysis strings":
        ("Native libraries contain strings associated with root/emulator detection "
         "or obfuscation.",
         "Run the app on a rooted/emulated device; see if it exits or restricts."),
    "Application uses JNI":
        ("The app calls native code through JNI. Bugs here (buffer overflows) can "
         "lead to memory corruption.",
         "Use fuzzing on inputs reaching native functions."),
    "Tap-jacking (setFilterTouchesWhenObscured missing)":
        ("Activities don't protect against touches through an overlay. Another app "
         "can show a fake overlay and steal taps.",
         "Use an overlay tool to test if taps go through."),
    "Weak hash algorithm":
        ("MD5/SHA-1 appear in the DEX. These are broken for passwords and signatures.",
         "Check where the hash is used — if on a password, flag it."),
    "Hidden/deep-link entry point":
        ("A deep link or intent filter exposes an entry into the app. Data passed "
         "here may reach sensitive code.",
         "Craft intents with attacker data and observe behaviour."),
    "Suspicious hardcoded secret":
        ("A secret-looking string (API key, token) is embedded in the APK.",
         "Verify the key's scope; if it grants write access, this is critical."),
    "SDK detected": "A third-party SDK is included. See the CVE field below.",
    "URLs extracted": "URLs found in strings — use them as a map of endpoints.",
    "IP addresses extracted": "Hardcoded IP addresses — useful for traffic mapping.",
    "Email addresses embedded": "Email addresses embedded in the app — possible PII / dev contacts.",
    "Provider grants URI permissions": "Provider allows temporary URI permissions. Verify access control.",
    "Weak signature algorithm": "A weak hashing algorithm is used for signing.",
    "APK is unsigned": "The APK has no signature. Anyone can re-pack it and pass it off.",
    "Duplicate ZIP entries": "ZIP contains duplicate entry names. Some Android versions resolve to the wrong one.",
    "Taint hint": "Intent data and dangerous sinks appear together — check for injection path.",
    "Permission-protected component": "A component is protected by a permission (this is usually good).",
    "keytool not available": "keytool is missing — install a JDK to verify signing.",
    "Certificate parse failed": "The certificate could not be parsed — the APK may be corrupt or unsigned.",
}

# ═══════════════════════════════════════════════════════════════════════════
# FINDING CONTAINER  (with provenance)
# ═══════════════════════════════════════════════════════════════════════════

class Finding:
    __slots__ = ("severity", "section", "title", "detail", "source", "evidence", "extra")

    def __init__(self, severity: str, section: str, title: str,
                 detail: str = "", source: str = "",
                 evidence: str = "", extra: dict | None = None):
        self.severity = severity
        self.section = section
        self.title = title
        self.detail = detail
        self.source = source
        self.evidence = evidence
        self.extra = extra or {}

    def describe(self):
        return FINDING_DESCRIPTIONS.get(self.title)


def _join_sources(sources, max_show=None):
    """Join source file names. Default: show all (no truncation)."""
    sources = list(sources)
    if not sources:
        return ""
    if max_show is None or len(sources) <= max_show:
        return ", ".join(sources)
    return f"{', '.join(sources[:max_show])} (+{len(sources) - max_show} more)"


def _trunc(s: str, n: int = 90) -> str:
    """Truncate for CLI display only. Report always shows the full text."""
    s = s.replace("\n", " ").strip()
    return s if len(s) <= n else s[:n - 1] + "…"


# ═══════════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def which(cmd: str) -> str | None:
    return shutil.which(cmd) or (shutil.which(cmd + ".exe") if os.name == "nt" else None)


def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, errors="replace")
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 1, "", "timeout"
    except FileNotFoundError:
        return 1, "", f"not found: {cmd[0]}"
    except Exception as e:
        return 1, "", str(e)


def adb_cmd(serial, *args):
    base = ["adb"]
    if serial:
        base += ["-s", serial]
    return base + list(args)


def adb_run(serial, *args, timeout=60):
    return run(adb_cmd(serial, *args), timeout=timeout)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ═══════════════════════════════════════════════════════════════════════════
# PURE-PYTHON AXML PARSER
# ═══════════════════════════════════════════════════════════════════════════

class AXMLParser:
    def __init__(self, data: bytes):
        self.data = data
        self.strings: list[str] = []
        self.elements: list[tuple[str, dict]] = []
        self._parse()

    def _parse(self):
        d = self.data
        if len(d) < 8 or d[:4] != b"\x03\x00\x08\x00":
            raise ValueError("Not a binary AXML file")
        _ftype, fhsize, fsize = struct.unpack_from("<HHI", d, 0)
        pos = fhsize
        while pos + 8 <= min(fsize, len(d)):
            ctype, chsize, csize = struct.unpack_from("<HHI", d, pos)
            if csize == 0 or csize > len(d) - pos:
                break
            if ctype == 0x0001:
                self._parse_string_pool(pos, chsize)
            elif ctype == 0x0102:
                self._parse_start_element(pos, chsize)
            pos += csize

    def _parse_string_pool(self, offset, header_size):
        d = self.data
        string_count, _style_count = struct.unpack_from("<II", d, offset + 8)
        flags, strings_start, _styles = struct.unpack_from("<III", d, offset + 16)
        is_utf8 = bool(flags & 0x100)
        offsets_base = offset + 28
        str_data_base = offset + strings_start
        strings = []
        for i in range(string_count):
            if offsets_base + i * 4 + 4 > len(d):
                break
            so = struct.unpack_from("<I", d, offsets_base + i * 4)[0]
            p = str_data_base + so
            if p >= len(d):
                strings.append("")
                continue
            try:
                if is_utf8:
                    b = d[p]; p += 1
                    if b & 0x80:
                        p += 1
                    b = d[p]; p += 1
                    if b & 0x80:
                        byte_len = ((b & 0x7F) << 8) | d[p]; p += 1
                    else:
                        byte_len = b
                    s = d[p:p + byte_len].decode("utf-8", "replace")
                else:
                    n = struct.unpack_from("<H", d, p)[0]; p += 2
                    if n & 0x8000:
                        n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", d, p)[0]
                        p += 2
                    s = d[p:p + n * 2].decode("utf-16-le", "replace")
            except Exception:
                s = ""
            strings.append(s)
        self.strings = strings

    def _parse_start_element(self, offset, header_size):
        d = self.data
        try:
            _ns, name_idx = struct.unpack_from("<II", d, offset + 16)
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", d, offset + 24)
        except struct.error:
            return
        name = self.strings[name_idx] if name_idx < len(self.strings) else "?"
        attrs = {}
        attr_base = offset + 16 + attr_start
        for i in range(attr_count):
            apos = attr_base + i * attr_size
            if apos + 20 > len(d):
                break
            _a_ns, a_name, a_raw = struct.unpack_from("<III", d, apos)
            _a_size, _res0, a_type, a_data = struct.unpack_from("<HBBI", d, apos + 12)
            attr_name = (self.strings[a_name]
                         if a_name < len(self.strings) else f"?{a_name}")
            if a_type == 0x03:
                val = self.strings[a_data] if a_data < len(self.strings) else ""
            elif a_type == 0x01:
                val = f"@ref:0x{a_data:08x}"
            elif a_type == 0x10:
                val = a_data
            elif a_type == 0x11:
                val = f"0x{a_data:x}"
            elif a_type == 0x12:
                val = bool(a_data)
            elif a_type == 0x04:
                val = struct.unpack("<f", struct.pack("<I", a_data))[0]
            else:
                if a_raw != 0xFFFFFFFF and a_raw < len(self.strings):
                    val = self.strings[a_raw]
                else:
                    val = f"0x{a_data:x}"
            attrs[attr_name] = val
        self.elements.append((name, attrs))

    def activities(self):
        return [(n, a) for n, a in self.elements if n in ("activity", "activity-alias")]

    def services(self):
        return [(n, a) for n, a in self.elements if n == "service"]

    def receivers(self):
        return [(n, a) for n, a in self.elements if n == "receiver"]

    def providers(self):
        return [(n, a) for n, a in self.elements if n == "provider"]

    def uses_permissions(self):
        return [a.get("name", "") for n, a in self.elements
                if n == "uses-permission" and "name" in a]

    def app_attrs(self):
        for n, a in self.elements:
            if n == "application":
                return a
        return {}


# ═══════════════════════════════════════════════════════════════════════════
# DEX STRING EXTRACTOR
# ═══════════════════════════════════════════════════════════════════════════

def extract_dex_strings_with_source(dex: bytes, source_name: str) -> list[tuple[str, str]]:
    if len(dex) < 0x70 or dex[:4] != b"dex\n":
        return []
    try:
        size = struct.unpack_from("<I", dex, 0x38)[0]
        off = struct.unpack_from("<I", dex, 0x3C)[0]
    except struct.error:
        return []
    out: list[tuple[str, str]] = []
    for i in range(size):
        ptr = off + i * 4
        if ptr + 4 > len(dex):
            break
        try:
            data_off = struct.unpack_from("<I", dex, ptr)[0]
        except struct.error:
            continue
        if data_off >= len(dex):
            continue
        p = data_off
        while p < len(dex) and (dex[p] & 0x80):
            p += 1
        p += 1
        end = p
        while end < len(dex) and dex[end] != 0:
            end += 1
        try:
            s = dex[p:end].decode("utf-8", "replace")
            out.append((s, source_name))
        except Exception:
            pass
    return out


def collect_dex_entries(apk: zipfile.ZipFile) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for n in apk.namelist():
        if n.endswith(".dex"):
            try:
                entries.extend(extract_dex_strings_with_source(apk.read(n), n))
            except Exception:
                pass
    return entries


def find_needle(dex_entries, needle: str) -> tuple[str, str] | None:
    for s, src in dex_entries:
        if needle in s:
            return s, src
    return None


# ═══════════════════════════════════════════════════════════════════════════
# SECTION A: MANIFEST
# ═══════════════════════════════════════════════════════════════════════════

def analyze_manifest(axml: AXMLParser, findings: list[Finding]):
    app = axml.app_attrs()
    if app.get("debuggable") is True:
        findings.append(Finding(
            "HIGH", "A", "Application is debuggable",
            detail="android:debuggable=true",
            source="AndroidManifest.xml",
            evidence="<application android:debuggable='true'>"
        ))
    if app.get("allowBackup") is True:
        findings.append(Finding(
            "HIGH", "A", "Backup allowed (allowBackup=true)",
            source="AndroidManifest.xml",
            evidence="<application android:allowBackup='true'>"
        ))
    if app.get("usesCleartextTraffic") is True:
        findings.append(Finding(
            "HIGH", "A", "Cleartext traffic allowed",
            detail="android:usesCleartextTraffic=true",
            source="AndroidManifest.xml",
            evidence="<application android:usesCleartextTraffic='true'>"
        ))
    for kind, getter in (("Activity", axml.activities),
                         ("Service", axml.services),
                         ("Receiver", axml.receivers),
                         ("Provider", axml.providers)):
        for _, attrs in getter():
            name = attrs.get("name", "?")
            if attrs.get("exported") is True and not attrs.get("permission"):
                findings.append(Finding(
                    "HIGH", "A", f"Exported {kind} without permission",
                    detail=name,
                    source="AndroidManifest.xml",
                    evidence=f"<{kind.lower()} android:name='{name}' android:exported='true'>"
                ))
            if kind == "Provider" and attrs.get("grantUriPermissions") is True:
                findings.append(Finding(
                    "MEDIUM", "A", "Provider grants URI permissions",
                    detail=name,
                    source="AndroidManifest.xml",
                    evidence=f"<provider android:name='{name}' android:grantUriPermissions='true'>"
                ))
    for p in axml.uses_permissions():
        if p in DANGEROUS_PERMISSIONS:
            findings.append(Finding(
                "MEDIUM", "A", "Dangerous permission requested",
                detail=f"{p} — {DANGEROUS_PERMISSIONS[p]}",
                source="AndroidManifest.xml",
                evidence=f"<uses-permission android:name='{p}'>",
                extra={"perm": p},
            ))
    for _, attrs in axml.activities():
        if attrs.get("filterTouchesWhenObscured") not in (True, "true"):
            findings.append(Finding(
                "LOW", "A", "Tap-jacking (setFilterTouchesWhenObscured missing)",
                detail=attrs.get("name", "?"),
                source="AndroidManifest.xml",
                evidence=f"<activity android:name='{attrs.get('name','?')}'> missing filterTouchesWhenObscured"
            ))
            break


# ═══════════════════════════════════════════════════════════════════════════
# SECTION B: CODE PATTERNS
# ═══════════════════════════════════════════════════════════════════════════

CODE_PATTERNS = {
    "Command execution": ["Runtime;->exec", "ProcessBuilder;->start", "Ljava/lang/Runtime;"],
    "WebView JS interface exposed": ["addJavascriptInterface"],
    "WebView JavaScript enabled":   ["setJavaScriptEnabled"],
    "Dynamic code loading": [
        "DexClassLoader", "PathClassLoader", "dalvik/system/BaseDexClassLoader",
        "Ldalvik/system/DexClassLoader;",
    ],
    "Reflection usage": [
        "java/lang/reflect/Method;->invoke", "Class;->forName",
        "getDeclaredMethod", "getDeclaredField",
    ],
    "SQL usage (rawQuery/execSQL)": ["rawQuery", "execSQL", "compileStatement"],
    "Weak hash algorithm": ["MD5", "SHA1", "SHA-1", "MessageDigest"],
}


def analyze_code(dex_entries, findings: list[Finding]):
    for title, needles in CODE_PATTERNS.items():
        for needle in needles:
            hit = find_needle(dex_entries, needle)
            if hit:
                matched_str, src = hit
                findings.append(Finding(
                    "MEDIUM", "B", title,
                    detail=f"matched '{needle}'",
                    source=src,
                    evidence=matched_str,      # full string — not truncated
                ))
                break
    secret_re = re.compile(
        r"(?i)(?:api[_-]?key|secret|client[_-]?secret|access[_-]?token)"
        r"\s*[=:]\s*['\"]?([A-Za-z0-9._\-]{16,})"
    )
    seen_values = set()
    for s, src in dex_entries:
        m = secret_re.search(s)
        if m and m.group(1) not in seen_values:
            seen_values.add(m.group(1))
            findings.append(Finding(
                "HIGH", "B", "Suspicious hardcoded secret",
                detail=f"looks like: {m.group(0)[:60]}",
                source=src,
                evidence=s,                # full string
            ))
            if len(seen_values) >= 5:
                break


# ═══════════════════════════════════════════════════════════════════════════
# SECTION C: PACKER FINGERPRINTS
# ═══════════════════════════════════════════════════════════════════════════

def analyze_packers(apk_names, dex_entries, findings: list[Finding]):
    joined_names = " ".join(apk_names)
    for packer, sigs in PACKER_SIGNATURES.items():
        for s in sigs:
            if s in joined_names:
                findings.append(Finding(
                    "INFO", "C", "Packer / obfuscator detected",
                    detail=f"{packer} (matched: {s})",
                    source="APK entries",
                    evidence=f"file present: {s}"
                ))
                return
        for s in sigs:
            hit = find_needle(dex_entries, s)
            if hit:
                findings.append(Finding(
                    "INFO", "C", "Packer / obfuscator detected",
                    detail=f"{packer} (matched: {s})",
                    source=hit[1],
                    evidence=hit[0],
                ))
                return


# ═══════════════════════════════════════════════════════════════════════════
# SECTION D: CERTIFICATES
# ═══════════════════════════════════════════════════════════════════════════

def analyze_certs(apk_path: str, apk: zipfile.ZipFile, findings: list[Finding]):
    kt = which("keytool")
    if not kt:
        findings.append(Finding(
            "INFO", "D", "keytool not available",
            detail="Install a JDK to verify signing",
            source="(environment)"
        ))
        return
    cert_files = [n for n in apk.namelist()
                  if n.startswith("META-INF/") and
                  (n.endswith(".RSA") or n.endswith(".DSA") or n.endswith(".EC"))]
    cert_src = cert_files[0] if cert_files else "APK signature"
    rc, out, _ = run([kt, "-printcert", "-jarfile", apk_path], timeout=30)
    if rc != 0:
        findings.append(Finding("INFO", "D", "Certificate parse failed",
                                detail=out[:200], source=cert_src))
        return
    if "CN=Android Debug" in out:
        findings.append(Finding(
            "HIGH", "D", "Debug certificate",
            detail="APK signed with Android's debug key",
            source=cert_src, evidence="CN=Android Debug"
        ))
    for weak in ("MD5withRSA", "SHA1withRSA", "MD5withECDSA"):
        if weak in out:
            findings.append(Finding(
                "MEDIUM", "D", "Weak signature algorithm",
                detail=f"{weak} found in certificate",
                source=cert_src, evidence=weak
            ))
    rc2, out2, _ = run([kt, "-printcert", "-jarfile", apk_path, "-v"], timeout=30)
    if rc2 == 0:
        v2_off = ("APK Signature Scheme v2: false" in out2) or ("APK Signature Scheme v2" not in out2)
        v3_off = ("APK Signature Scheme v3: false" in out2) or ("APK Signature Scheme v3" not in out2)
        if v2_off and v3_off:
            findings.append(Finding(
                "HIGH", "D", "Weak signing (v1 only)",
                detail="No v2/v3 signature — Janus vulnerable",
                source=cert_src,
                evidence="Only v1 signature scheme present"
            ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION E: NATIVE LIBRARIES
# ═══════════════════════════════════════════════════════════════════════════

ANTI_ANALYSIS_STRINGS = {
    "/system/bin/su", "frida", "xposed", "magisk", "qemu", "goldfish",
    "genymotion", "bluestacks", "ptrace", "detectfrida",
    "isDebuggerConnected", "TracerPid",
}


def analyze_native(apk: zipfile.ZipFile, findings: list[Finding]):
    so_files = [n for n in apk.namelist() if n.endswith(".so")]
    if not so_files:
        return
    findings.append(Finding(
        "INFO", "E", "Application uses JNI",
        detail=f"{len(so_files)} native librar(y/ies)",
        source=", ".join(so_files),          # full list of .so files
        evidence=f"example: {so_files[0]}"
    ))
    for so in so_files:
        try:
            blob = apk.read(so)
        except Exception:
            continue
        low = blob.lower()
        for needle in ANTI_ANALYSIS_STRINGS:
            if needle.lower().encode() in low:
                findings.append(Finding(
                    "MEDIUM", "E", "Native anti-analysis strings",
                    detail=f"{os.path.basename(so)}: '{needle}'",
                    source=so,
                    evidence=f"string '{needle}' present"
                ))
                break


# ═══════════════════════════════════════════════════════════════════════════
# SECTION F: SDK + CVE MAP
# ═══════════════════════════════════════════════════════════════════════════

def analyze_sdks(dex_entries, findings: list[Finding]):
    found: dict[str, set[str]] = {}
    for sdk in SDK_CVE_MAP:
        for s, src in dex_entries:
            if sdk in s:
                found.setdefault(sdk, set()).add(src)
                break
    for sdk, sources in found.items():
        for cve_id, desc in SDK_CVE_MAP[sdk]:
            sev = "MEDIUM" if cve_id != "—" else "INFO"
            findings.append(Finding(
                sev, "F", f"SDK detected: {sdk}",
                detail=(f"{cve_id} — {desc}" if cve_id != "—" else desc),
                source=_join_sources(sources),   # all sources, not truncated
                evidence=f"package/class reference to '{sdk}'"
            ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION G: URL / IOC EXTRACTION
# ═══════════════════════════════════════════════════════════════════════════

URL_RE   = re.compile(r"\b(?:https?|ftp|wss?)://[^\s'\"<>]{4,}", re.I)
IPV4_RE  = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def analyze_urls(dex_entries, findings: list[Finding]):
    urls:   dict[str, set[str]] = {}
    ips:    dict[str, set[str]] = {}
    emails: dict[str, set[str]] = {}
    for s, src in dex_entries:
        for u in URL_RE.findall(s):
            urls.setdefault(u, set()).add(src)
        for ip in IPV4_RE.findall(s):
            ips.setdefault(ip, set()).add(src)
        for e in EMAIL_RE.findall(s):
            emails.setdefault(e, set()).add(src)

    if urls:
        all_sources = set().union(*urls.values())
        findings.append(Finding(
            "INFO", "G", "URLs extracted",
            detail=f"{len(urls)} unique URL(s) — full list below",
            source=_join_sources(all_sources),
            evidence=f"first URL: {sorted(urls)[0]}",
            extra={"urls": sorted(urls),                      # full list — no truncation
                   "url_sources": {u: sorted(srcs) for u, srcs in urls.items()}},
        ))
    if ips:
        all_sources = set().union(*ips.values())
        findings.append(Finding(
            "INFO", "G", "IP addresses extracted",
            detail=f"{len(ips)} unique IP(s) — full list below",
            source=_join_sources(all_sources),
            evidence=f"first IP: {sorted(ips)[0]}",
            extra={"ips": sorted(ips)},
        ))
    if emails:
        all_sources = set().union(*emails.values())
        findings.append(Finding(
            "LOW", "G", "Email addresses embedded",
            detail=f"{len(emails)} unique email(s) — full list below",
            source=_join_sources(all_sources),
            evidence=f"first email: {sorted(emails)[0]}",
            extra={"emails": sorted(emails)},
        ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION H: ENTROPY HEURISTICS
# ═══════════════════════════════════════════════════════════════════════════

def analyze_entropy(apk: zipfile.ZipFile, findings: list[Finding]):
    for name in apk.namelist():
        if not (name.endswith(".dex") or name.endswith(".so")):
            continue
        try:
            blob = apk.read(name)
        except Exception:
            continue
        high = 0
        for i in range(0, len(blob), 4096):
            chunk = blob[i:i + 4096]
            if len(chunk) < 512:
                continue
            if shannon_entropy(chunk) > 7.2:
                high += 1
        if high >= 3:
            findings.append(Finding(
                "MEDIUM", "H", "High-entropy blob",
                detail=f"{high} high-entropy chunks",
                source=name,
                evidence=f"chunk entropy > 7.2 bits/byte in {name}"
            ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION I: TAINT HINTS
# ═══════════════════════════════════════════════════════════════════════════

TAINT_SOURCES = ("getStringExtra", "getIntent", "getData", "getExtras")
TAINT_SINKS   = ("exec(", "rawQuery", "execSQL", "loadUrl", "addJavascriptInterface")


def analyze_taint(dex_entries, findings: list[Finding]):
    src_hit = next((s for n in TAINT_SOURCES for s, _ in dex_entries if n in s), None)
    sink_hit = next((s for n in TAINT_SINKS for s, _ in dex_entries if n in s), None)
    if src_hit and sink_hit:
        findings.append(Finding(
            "MEDIUM", "I", "Taint hint",
            detail="Intent data sources and dangerous sinks both present — possible injection path",
            source="DEX strings",
            evidence=f"sources: {TAINT_SOURCES[0]}… · sinks: {TAINT_SINKS[0]}…"
        ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION J: APK INTEGRITY
# ═══════════════════════════════════════════════════════════════════════════

def analyze_integrity(apk: zipfile.ZipFile, findings: list[Finding]):
    names = apk.namelist()
    has_sig = any(n.startswith("META-INF/") and
                  (n.endswith(".RSA") or n.endswith(".DSA") or n.endswith(".EC"))
                  for n in names)
    if not has_sig:
        findings.append(Finding(
            "CRITICAL", "J", "APK is unsigned",
            detail="No signing certificate in META-INF",
            source="APK zip structure",
            evidence="no META-INF/*.{RSA,DSA,EC} entry"
        ))
    if len(names) != len(set(names)):
        dupes = [n for n, c in Counter(names).items() if c > 1]
        findings.append(Finding(
            "MEDIUM", "J", "Duplicate ZIP entries",
            detail="Zip allows multiple entries with the same name",
            source="APK zip structure",
            evidence="duplicates: " + ", ".join(dupes)
        ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION K: CROSS REFERENCES
# ═══════════════════════════════════════════════════════════════════════════

def analyze_xrefs(axml: AXMLParser, findings: list[Finding]):
    for _, attrs in axml.activities():
        if any(str(v) == "android.intent.action.VIEW" for v in attrs.values()):
            findings.append(Finding(
                "MEDIUM", "K", "Hidden/deep-link entry point",
                detail=f"Activity {attrs.get('name','?')} handles VIEW intent",
                source="AndroidManifest.xml",
                evidence=f"<intent-filter action='VIEW'> on {attrs.get('name','?')}"
            ))
    for name, attrs in axml.elements:
        if name in ("activity", "service", "receiver", "provider") \
                and "permission" in attrs:
            findings.append(Finding(
                "INFO", "K", "Permission-protected component",
                detail=f"{attrs.get('name','?')} → {attrs['permission']}",
                source="AndroidManifest.xml",
                evidence=f"<{name} android:permission='{attrs['permission']}'>"
            ))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION R: RUNTIME LOGCAT MONITOR
# ═══════════════════════════════════════════════════════════════════════════

def get_pid(serial, package):
    rc, out, _ = adb_run(serial, "shell", "pidof", package, timeout=15)
    return out.strip() if rc == 0 and out.strip() else None


def monitor_logcat(serial, package, duration=None, on_alert=None):
    alerts: list[dict] = []
    stop = threading.Event()
    pid = get_pid(serial, package)
    cmd = adb_cmd(serial, "logcat", "-v", "time", "-T", "1")
    if pid:
        cmd += ["--pid", pid]
    else:
        cmd += ["*:V"]

    console.print(Panel.fit(
        "[bold yellow]Runtime monitoring active[/]\n\n"
        f"  Package : [cyan]{package}[/]\n"
        f"  PID     : [cyan]{pid or 'unknown'}[/]\n"
        f"  Mode    : {'timed (' + str(duration) + 's)' if duration else 'until Ctrl+C'}\n\n"
        "Please interact with the app now (login, payments, profile, etc.).\n"
        "Sensitive values in logs are flagged live below.",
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
                if not hit:
                    continue
                label, value = hit
                masked = (value if len(value) <= 6
                          else value[:3] + "•" * (len(value) - 6) + value[-3:])
                alert = {
                    "type":   label,
                    "value":  value,
                    "masked": masked,
                    "line":   line.strip()[:400],
                    "time":   datetime.now().strftime("%H:%M:%S"),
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


# ═══════════════════════════════════════════════════════════════════════════
# REPORT WRITER — PER-SECTION, FULL DETAIL
# ═══════════════════════════════════════════════════════════════════════════

def _report_finding(L: list, f: Finding, idx: int | None = None):
    """Write one finding with full detail. Never truncates."""
    prefix = f"{idx}. " if idx is not None else "  "
    L.append(f"{prefix}[{f.severity}] {f.title}")
    if f.source:
        L.append(f"     Where      : {f.source}")
    if f.evidence:
        L.append(f"     Evidence   : {f.evidence}")
    if f.detail:
        L.append(f"     Detail     : {f.detail}")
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
                L.append(f"     {k} ({len(v)} item{'s' if len(v) != 1 else ''}):")
                for i, it in enumerate(v, 1):
                    L.append(f"       [{i}/{len(v)}] {it}")
            elif isinstance(v, dict):
                L.append(f"     {k} ({len(v)} entries):")
                for kk, vv in v.items():
                    if isinstance(vv, list):
                        L.append(f"       · {kk}  →  {', '.join(vv)}")
                    else:
                        L.append(f"       · {kk}  →  {vv}")
            else:
                L.append(f"     {k}: {v}")
    L.append("")


def write_report(path, package, findings, alerts, apk=None, checked_sections=None):
    bar = "=" * 72
    L = []
    L.append(bar)
    L.append("ANDROID SECURITY AUDIT REPORT")
    L.append(bar)
    L.append(f"Generated : {datetime.now().isoformat(timespec='seconds')}")
    L.append(f"Package   : {package or 'n/a'}")
    if apk:
        L.append(f"APK       : {apk}")
        L.append(f"SHA-256   : {sha256_file(apk)}")
    L.append("")

    # ── Severity summary ────────────────────────────────────────────────
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    L.append("[SEVERITY SUMMARY]")
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        L.append(f"  {s:<9}: {counts[s]}")
    L.append(f"  Runtime alerts: {len(alerts)}")
    L.append("")

    # ── Section index ───────────────────────────────────────────────────
    sections_to_show = checked_sections or list("ABCDEFGHIJKR")
    L.append("[SECTION INDEX]")
    for sec in sections_to_show:
        sec_findings = [f for f in findings if f.section == sec]
        if sec == "R":
            status = f"{len(alerts)} alert(s)" if alerts else "no findings"
        elif not sec_findings:
            status = "no findings"
        else:
            sc = Counter(f.severity for f in sec_findings)
            parts = [f"{sc[s]} {s}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                     if sc[s]]
            status = ", ".join(parts)
        L.append(f"  Section {sec} — {SECTION_NAMES[sec]:<28} : {status}")
    L.append("")

    # ── Per-section detail ──────────────────────────────────────────────
    for sec in sections_to_show:
        L.append("")
        L.append(bar)
        L.append(f"SECTION {sec} — {SECTION_NAMES[sec]}")
        L.append(bar)

        if sec == "R":
            if alerts:
                L.append(f"Found: {len(alerts)} runtime sensitive-data alert(s)")
                L.append("")
                for i, a in enumerate(alerts, 1):
                    L.append(f"{i}. [{a['type']}] {a['masked']}  @ {a['time']}")
                    L.append(f"     Where      : logcat (runtime)")
                    L.append(f"     Full value : {a['value']}")
                    L.append(f"     Source line: {a['line']}")
                    L.append("")
            else:
                L.append("NO FINDINGS — no sensitive data was detected in logcat during monitoring.")
            continue

        sec_findings = [f for f in findings if f.section == sec]
        sec_findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.title))

        if not sec_findings:
            L.append("NO FINDINGS IN THIS SECTION.")
            continue

        sc = Counter(f.severity for f in sec_findings)
        parts = [f"{sc[s]} {s}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                 if sc[s]]
        L.append(f"Found: {len(sec_findings)} finding(s)  ({', '.join(parts)})")
        L.append("")
        for i, f in enumerate(sec_findings, 1):
            _report_finding(L, f, i)

    Path(path).write_text("\n".join(L), encoding="utf-8")


# ═══════════════════════════════════════════════════════════════════════════
# CONSOLE: SECTION SUMMARY  (the "summary of the txt")
# ═══════════════════════════════════════════════════════════════════════════

def _section_notes(sec_findings: list[Finding]) -> str:
    """Build a compact note from LOW/INFO findings, e.g. '89 URLs · 5 IPs · 12 emails'."""
    notes = []
    for f in sec_findings:
        if f.severity not in ("LOW", "INFO") or not f.detail:
            continue
        m = re.match(r"^(\d+)", f.detail)
        if not m:
            continue
        label = SHORT_LABEL.get(f.title)
        if label is None and f.title.startswith("SDK detected: "):
            label = "SDK"
        elif label is None:
            label = f.title[:18]
        notes.append(f"{m.group(1)} {label}")
    return " · ".join(notes[:4])


def show_section_summary(findings, alerts, checked_sections):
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

    for sec in "ABCDEFGHIJKR":
        if sec not in checked_sections:
            continue
        if sec == "R":
            if alerts:
                table.add_row("R", SECTION_NAMES[sec], "—", "—", "—", "—", "—",
                              f"[bold red]{len(alerts)} alert(s)[/]")
            else:
                table.add_row("R", SECTION_NAMES[sec], "—", "—", "—", "—", "—",
                              "[dim]not found[/]")
            continue
        sec_findings = [f for f in findings if f.section == sec]
        if not sec_findings:
            table.add_row(sec, SECTION_NAMES[sec], "—", "—", "—", "—", "—",
                          "[dim]not found[/]")
            continue
        sc = Counter(f.severity for f in sec_findings)
        notes = _section_notes(sec_findings)
        table.add_row(
            sec, SECTION_NAMES[sec],
            str(sc["CRITICAL"]) if sc.get("CRITICAL") else "—",
            str(sc["HIGH"]) if sc.get("HIGH") else "—",
            str(sc["MEDIUM"]) if sc.get("MEDIUM") else "—",
            str(sc["LOW"]) if sc.get("LOW") else "—",
            str(sc["INFO"]) if sc.get("INFO") else "—",
            notes or "—",
        )
    console.print(table)


# ═══════════════════════════════════════════════════════════════════════════
# CONSOLE: FINDING PANELS
# ═══════════════════════════════════════════════════════════════════════════

def _sev_color(sev: str) -> str:
    return {"CRITICAL": "bright_red", "HIGH": "red",
            "MEDIUM": "yellow", "LOW": "blue", "INFO": "dim"}.get(sev, "white")


def _fmt_console_list(findings: list[Finding]) -> str:
    lines = []
    for f in findings:
        head = f"[bold {_sev_color(f.severity)}]{f.severity:<8}[/] {f.title}"
        lines.append(head)
        if f.source:
            lines.append(f"         [dim]└─[/] [cyan]{_trunc(f.source, 70)}[/]")
        if f.evidence:
            lines.append(f"            [dim]{_trunc(f.evidence, 70)}[/]")
    return "\n".join(lines)


def show_summary(package, findings, alerts, checked_sections=None):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    t = Table(title="[bold]Android Security Audit Summary[/]",
              box=SIMPLE, show_header=False)
    t.add_column("Metric", style="cyan")
    t.add_column("Value", style="bold magenta")
    t.add_row("Package", package or "unknown")
    t.add_row("CRITICAL", str(counts["CRITICAL"]))
    t.add_row("HIGH",     str(counts["HIGH"]))
    t.add_row("MEDIUM",   str(counts["MEDIUM"]))
    t.add_row("LOW / INFO", str(counts["LOW"] + counts["INFO"]))
    t.add_row("Runtime alerts", str(len(alerts)))
    console.print(t)

    # Section summary
    show_section_summary(findings, alerts, checked_sections)

    # CRITICAL + HIGH
    hot = sorted([f for f in findings if f.severity in ("CRITICAL", "HIGH")],
                 key=lambda x: (SEVERITY_ORDER[x.severity], x.title))
    if hot:
        console.print(Panel(
            _fmt_console_list(hot),
            title="[bold red]CRITICAL / HIGH[/]",
            border_style="red", box=ROUNDED, padding=(0, 1)
        ))

    # MEDIUM
    med = sorted([f for f in findings if f.severity == "MEDIUM"],
                 key=lambda x: (x.section, x.title))
    if med:
        console.print(Panel(
            _fmt_console_list(med),
            title="[bold yellow]MEDIUM[/]",
            border_style="yellow", box=ROUNDED, padding=(0, 1)
        ))

    low = [f for f in findings if f.severity in ("LOW", "INFO")]
    if low:
        console.print(
            f"[dim]… plus {len(low)} LOW / INFO finding(s) — full detail in the report file[/]"
        )


# ═══════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════

def main():
    ap = argparse.ArgumentParser(
        description="Android Security Analyzer — static + runtime audit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--apk", help="Path to APK (enables static analysis)")
    ap.add_argument("--package", help="Package name (required for --run)")
    ap.add_argument("--serial", help="adb device serial (if multiple)")
    ap.add_argument("--run", action="store_true", help="Enable runtime logcat monitoring")
    ap.add_argument("--watch", type=int, default=0,
                    help="Seconds to monitor logs (0 = until Ctrl+C)")
    ap.add_argument("--report", help="Write report to this file")
    args = ap.parse_args()

    if not args.apk and not args.run:
        ap.error("Provide --apk and/or --run --package <pkg>")

    findings: list[Finding] = []
    checked_sections: list[str] = []

    # ── STATIC ──────────────────────────────────────────────────────────
    if args.apk:
        if not os.path.isfile(args.apk):
            console.print(f"[red]APK not found: {args.apk}[/]")
            sys.exit(1)
        try:
            apk = zipfile.ZipFile(args.apk)
        except zipfile.BadZipFile:
            console.print("[red]Not a valid APK (zip) file[/]")
            sys.exit(1)

        checked_sections.extend(list("ABCDEFGHIJK"))

        with console.status("[cyan]Parsing manifest…[/]", spinner="dots"):
            try:
                axml = AXMLParser(apk.read("AndroidManifest.xml"))
            except Exception as e:
                console.print(f"[red]Manifest parse failed: {e}[/]")
                axml = None

        with console.status("[cyan]Extracting DEX strings…[/]", spinner="dots"):
            dex_entries = collect_dex_entries(apk)

        with console.status("[cyan]Running analyzers…[/]", spinner="dots"):
            if axml:
                analyze_manifest(axml, findings)
                analyze_xrefs(axml, findings)
            analyze_code(dex_entries, findings)
            analyze_packers(apk.namelist(), dex_entries, findings)
            analyze_certs(args.apk, apk, findings)
            analyze_native(apk, findings)
            analyze_sdks(dex_entries, findings)
            analyze_urls(dex_entries, findings)
            analyze_entropy(apk, findings)
            analyze_taint(dex_entries, findings)
            analyze_integrity(apk, findings)

        apk.close()

    # ── RUNTIME ─────────────────────────────────────────────────────────
    alerts = []
    if args.run:
        if not args.package:
            console.print("[red]--run requires --package <pkg>[/]")
            sys.exit(1)
        if not which("adb"):
            console.print("[red]adb not found in PATH[/]")
            sys.exit(1)
        checked_sections.append("R")

        def on_alert(a):
            console.print(f"[bold red]⚠ {a['type']}[/] → "
                          f"[yellow]{a['masked']}[/] [dim]({a['time']})[/]")
            console.print(f"[dim]   {a['line']}[/]")

        alerts = monitor_logcat(args.serial, args.package,
                                duration=args.watch or None,
                                on_alert=on_alert)

    # ── SUMMARY + REPORT ────────────────────────────────────────────────
    show_summary(args.package, findings, alerts, checked_sections)

    out = args.report or (
        f"report_{args.package or Path(args.apk).stem}_"
        f"{datetime.now():%Y%m%d_%H%M%S}.txt"
    )
    write_report(out, args.package, findings, alerts,
                 apk=args.apk, checked_sections=checked_sections)
    console.print(f"\n[green]✓[/] Report saved → [cyan]{out}[/]")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/]")
        sys.exit(130)