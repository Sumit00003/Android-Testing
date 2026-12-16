#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Android Security Analyzer  ·  v2.0
===================================
Static + runtime security audit for Android applications.

Console output : concise summary + CRITICAL/HIGH findings + live logcat alerts
Report file    : full organised report with plain-English descriptions

Sections
--------
A. Manifest analysis          G. URL / IoC extraction
B. Code patterns (DEX)       H. Entropy heuristics
C. Packer fingerprints        I. Taint hints
D. Certificates               J. APK integrity
E. Native libraries           K. Cross-references
F. SDK + CVE map              R. Runtime logcat monitor (--run)

Usage
-----
  python Android_analyzer.py --apk app.apk
  python Android_analyzer.py --package com.example.bank --run --watch 60 --report out.txt
  python Android_analyzer.py --apk app.apk --package com.example.bank --run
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
from collections import Counter, defaultdict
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
    "Some packers (generic)": ["libprotectClass.so", "libprotect.so"],
}

SDK_CVE_MAP = {
    "okhttp":              [("CVE-2021-0341", "SSL certificate verification bypass (okhttp < 4.9.2)")],
    "OkHttp":              [("CVE-2021-0341", "SSL certificate verification bypass (okhttp < 4.9.2)")],
    "com.facebook":        [("CVE-2019-3568", "Facebook SDK WebRTC issue (older versions)")],
    "com.google.android.gms": [("CVE-2020-8913", "Play Core library path traversal")],
    "play.core":           [("CVE-2020-8913", "Play Core path traversal")],
    "volley":              [("CVE-2016-XXXX", "Volley older versions had insecure caching")],
    "retrofit":            [("CVE-2018-XXXX", "Check Retrofit version for TLS defaults")],
    "unity3d":             [("CVE-2019-XXXX", "Unity runtimes had memory corruption bugs in older versions")],
    "cordova":             [("CVE-2020-XXXX", "Old Cordova plugins may allow arbitrary file access")],
    "org.apache.cordova":  [("CVE-2020-XXXX", "Cordova JS bridge issues")],
    "com.adjust.sdk":      [("CVE-2021-XXXX", "Adjust SDK network telemetry")],
    "com.appsflyer":       [("CVE-2021-XXXX", "AppsFlyer telemetry")],
    "com.onesignal":       [("CVE-2021-XXXX", "OneSignal push tokens")],
    "io.branch":           [("CVE-2020-XXXX", "Branch deep-link handling")],
    "com.amplitude":       [("CVE-2020-XXXX", "Amplitude analytics")],
    "com.mixpanel":        [("CVE-2020-XXXX", "Mixpanel analytics")],
    "com.crashlytics":     [("CVE-2019-XXXX", "Crashlytics old versions leak data")],
    "io.fabric":           [("CVE-2019-XXXX", "Fabric SDK")],
    "com.google.firebase": [("—", "Firebase – check rules for open databases")],
    "com.google.android.gms.ads": [("—", "Google Ads – may collect identifiers")],
    "com.facebook.ads":    [("—", "Facebook Ads audience network")],
    "com.unity3d.ads":     [("—", "Unity Ads")],
    "com.applovin":        [("—", "AppLovin")],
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

# ─── Plain-English finding descriptions ────────────────────────────────────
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
         "Test: sign a Janus payload and replace the APK on a vulnerable device."),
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
}

# ═══════════════════════════════════════════════════════════════════════════
# FINDING CONTAINER
# ═══════════════════════════════════════════════════════════════════════════

class Finding:
    __slots__ = ("severity", "section", "title", "detail", "extra")
    def __init__(self, severity: str, section: str, title: str,
                 detail: str = "", extra: dict | None = None):
        self.severity = severity
        self.section = section
        self.title = title
        self.detail = detail
        self.extra = extra or {}

    def describe(self):
        return FINDING_DESCRIPTIONS.get(self.title)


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
# PURE-PYTHON AXML PARSER  (binary AndroidManifest.xml)
# ═══════════════════════════════════════════════════════════════════════════

class AXMLParser:
    """Minimal parser for Android binary XML. Handles what we need for a manifest."""

    def __init__(self, data: bytes):
        self.data = data
        self.strings: list[str] = []
        self.elements: list[tuple[str, dict]] = []
        self._parse()

    def _parse(self):
        d = self.data
        if len(d) < 8 or d[:4] != b"\x03\x00\x08\x00":
            raise ValueError("Not a binary AXML file")

        ftype, fhsize, fsize = struct.unpack_from("<HHI", d, 0)
        pos = fhsize
        while pos + 8 <= min(fsize, len(d)):
            ctype, chsize, csize = struct.unpack_from("<HHI", d, pos)
            if csize == 0 or csize > len(d) - pos:
                break
            if ctype == 0x0001:           # string pool
                self._parse_string_pool(pos, chsize)
            elif ctype == 0x0102:         # start element
                self._parse_start_element(pos, chsize)
            pos += csize

    def _parse_string_pool(self, offset, header_size):
        d = self.data
        string_count, style_count = struct.unpack_from("<II", d, offset + 8)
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
        # ResXMLTree_node (16) + attrExt header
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
            a_ns, a_name, a_raw = struct.unpack_from("<III", d, apos)
            a_size, _res0, a_type, a_data = struct.unpack_from("<HBBI", d, apos + 12)
            attr_name = (self.strings[a_name]
                         if a_name < len(self.strings) else f"?{a_name}")

            if a_type == 0x03:                   # string
                val = self.strings[a_data] if a_data < len(self.strings) else ""
            elif a_type == 0x01:                 # reference
                val = f"@ref:0x{a_data:08x}"
            elif a_type == 0x10:                 # int (decimal)
                val = a_data
            elif a_type == 0x11:                 # int (hex)
                val = f"0x{a_data:x}"
            elif a_type == 0x12:                 # boolean
                val = bool(a_data)
            elif a_type == 0x04:                 # float
                val = struct.unpack("<f", struct.pack("<I", a_data))[0]
            else:
                if a_raw != 0xFFFFFFFF and a_raw < len(self.strings):
                    val = self.strings[a_raw]
                else:
                    val = f"0x{a_data:x}"

            attrs[attr_name] = val
        self.elements.append((name, attrs))

    # Convenience queries ------------------------------------------------
    def activities(self):
        return [(n, a) for n, a in self.elements
                if n == "activity" or n == "activity-alias"]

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
# DEX STRING EXTRACTOR  (pure Python)
# ═══════════════════════════════════════════════════════════════════════════

def extract_dex_strings(dex: bytes) -> list[str]:
    if len(dex) < 0x70 or dex[:4] != b"dex\n":
        return []
    try:
        size = struct.unpack_from("<I", dex, 0x38)[0]
        off = struct.unpack_from("<I", dex, 0x3C)[0]
    except struct.error:
        return []

    out: list[str] = []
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
        # skip ULEB128 length
        while p < len(dex) and (dex[p] & 0x80):
            p += 1
        p += 1
        end = p
        while end < len(dex) and dex[end] != 0:
            end += 1
        try:
            out.append(dex[p:end].decode("utf-8", "replace"))
        except Exception:
            pass
    return out


# ═══════════════════════════════════════════════════════════════════════════
# STATIC ANALYSIS — SECTION A: MANIFEST
# ═══════════════════════════════════════════════════════════════════════════

def analyze_manifest(axml: AXMLParser, findings: list[Finding]):
    # debugger
    app = axml.app_attrs()
    if app.get("debuggable") is True:
        findings.append(Finding("HIGH", "A", "Application is debuggable",
                                "android:debuggable=true"))
    if app.get("allowBackup") is True:
        findings.append(Finding("HIGH", "A", "Backup allowed (allowBackup=true)"))
    if app.get("usesCleartextTraffic") is True:
        findings.append(Finding("HIGH", "A", "Cleartext traffic allowed",
                                "android:usesCleartextTraffic=true"))

    # exported components
    for kind, getter in (("Activity", axml.activities),
                         ("Service", axml.services),
                         ("Receiver", axml.receivers),
                         ("Provider", axml.providers)):
        for _, attrs in getter():
            name = attrs.get("name", "?")
            exported = attrs.get("exported")
            if exported is True:
                perm = attrs.get("permission")
                if not perm:
                    findings.append(Finding("HIGH", "A",
                                            f"Exported {kind} without permission",
                                            name))
            # Providers can also leak when not exported but grantUriPermissions
            if kind == "Provider" and attrs.get("grantUriPermissions") is True:
                findings.append(Finding("MEDIUM", "A",
                                        "Provider grants URI permissions",
                                        name))

    # dangerous permissions
    for p in axml.uses_permissions():
        if p in DANGEROUS_PERMISSIONS:
            findings.append(Finding("MEDIUM", "A", "Dangerous permission requested",
                                    f"{p} — {DANGEROUS_PERMISSIONS[p]}",
                                    extra={"perm": p}))

    # tap-jacking
    for _, attrs in axml.activities():
        if attrs.get("filterTouchesWhenObscured") not in (True, "true"):
            findings.append(Finding("LOW", "A",
                                    "Tap-jacking (setFilterTouchesWhenObscured missing)",
                                    attrs.get("name", "?")))
            break   # report once


# ═══════════════════════════════════════════════════════════════════════════
# SECTION B: CODE PATTERNS
# ═══════════════════════════════════════════════════════════════════════════

CODE_PATTERNS = {
    "Command execution": [
        "Runtime;->exec", "ProcessBuilder;->start", "Ljava/lang/Runtime;",
    ],
    "WebView JS interface exposed": [
        "addJavascriptInterface",
    ],
    "WebView JavaScript enabled": [
        "setJavaScriptEnabled",
    ],
    "Dynamic code loading": [
        "DexClassLoader", "PathClassLoader", "dalvik/system/BaseDexClassLoader",
        "Ldalvik/system/DexClassLoader;",
    ],
    "Reflection usage": [
        "java/lang/reflect/Method;->invoke", "Class;->forName",
        "getDeclaredMethod", "getDeclaredField",
    ],
    "SQL usage (rawQuery/execSQL)": [
        "rawQuery", "execSQL", "compileStatement", "SQLiteDatabase",
    ],
    "Weak hash algorithm": [
        "MD5", "SHA1", "SHA-1", "MessageDigest",
    ],
}


def analyze_code(dex_strings: list[str], findings: list[Finding]):
    joined = "\n".join(dex_strings)
    for title, needles in CODE_PATTERNS.items():
        for n in needles:
            if n in joined:
                findings.append(Finding("MEDIUM", "B", title, f"matched: {n}"))
                break

    # hardcoded secret-ish strings (API keys look-alike)
    secret_re = re.compile(
        r"(?i)(?:api[_-]?key|secret|client[_-]?secret|access[_-]?token)"
        r"\s*[=:]\s*['\"]?([A-Za-z0-9._\-]{16,})"
    )
    seen = set()
    for s in dex_strings:
        m = secret_re.search(s)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            findings.append(Finding("HIGH", "B", "Suspicious hardcoded secret",
                                    s[:120]))
            if len(seen) >= 5:
                break


# ═══════════════════════════════════════════════════════════════════════════
# SECTION C: PACKER FINGERPRINTS
# ═══════════════════════════════════════════════════════════════════════════

def analyze_packers(apk_names: list[str], dex_strings: list[str],
                    findings: list[Finding]):
    joined_names = " ".join(apk_names)
    joined_strings = " ".join(dex_strings)
    for packer, sigs in PACKER_SIGNATURES.items():
        for s in sigs:
            if s in joined_names or s in joined_strings:
                findings.append(Finding("INFO", "C",
                                        "Packer / obfuscator detected",
                                        f"{packer} (matched: {s})"))
                return


# ═══════════════════════════════════════════════════════════════════════════
# SECTION D: CERTIFICATES
# ═══════════════════════════════════════════════════════════════════════════

def analyze_certs(apk_path: str, findings: list[Finding]):
    kt = which("keytool")
    if not kt:
        findings.append(Finding("INFO", "D", "keytool not available",
                                "Install a JDK to verify signing"))
        return

    rc, out, _ = run([kt, "-printcert", "-jarfile", apk_path], timeout=30)
    if rc != 0:
        findings.append(Finding("INFO", "D", "Certificate parse failed", out[:200]))
        return

    if "CN=Android Debug" in out:
        findings.append(Finding("HIGH", "D", "Debug certificate",
                                "APK signed with the Android debug key"))

    # Weak algorithms
    for weak in ("MD5withRSA", "SHA1withRSA", "MD5withECDSA"):
        if weak in out:
            findings.append(Finding("MEDIUM", "D",
                                    "Weak signature algorithm",
                                    f"{weak} found in certificate"))

    # Check for v2/v3 signing scheme
    rc2, out2, _ = run([kt, "-printcert", "-jarfile", apk_path, "-v"], timeout=30)
    if "Signature algorithm name" in out2:
        has_v2 = ("JAR" not in out2 or
                  "APK Signature Scheme v2" in out2 or
                  "APK Signature Scheme v3" in out2)
        if "APK Signature Scheme v2: false" in out2 and \
           "APK Signature Scheme v3: false" in out2:
            findings.append(Finding("HIGH", "D", "Weak signing (v1 only)",
                                    "No v2/v3 signature — Janus vulnerable"))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION E: NATIVE LIBRARIES
# ═══════════════════════════════════════════════════════════════════════════

ANTI_ANALYSIS_STRINGS = {
    "/system/bin/su", "frida", "xposed", "magisk", "root", "emulator",
    "qemu", "goldfish", "genymotion", "blueStacks", "ptrace",
    "detectfrida", "isDebuggerConnected", "debugger", "TracerPid",
}


def analyze_native(apk: zipfile.ZipFile, findings: list[Finding]):
    so_files = [n for n in apk.namelist() if n.endswith(".so")]
    if not so_files:
        return
    findings.append(Finding("INFO", "E", "Application uses JNI",
                            f"{len(so_files)} native librar(y/ies) detected"))
    for so in so_files:
        try:
            blob = apk.read(so)
        except Exception:
            continue
        # quick string scan
        for needle in ANTI_ANALYSIS_STRINGS:
            if needle.lower().encode() in blob.lower():
                findings.append(Finding("MEDIUM", "E",
                                        "Native anti-analysis strings",
                                        f"{os.path.basename(so)}: '{needle}'"))
                break


# ═══════════════════════════════════════════════════════════════════════════
# SECTION F: SDK + CVE MAP
# ═══════════════════════════════════════════════════════════════════════════

def analyze_sdks(dex_strings: list[str], findings: list[Finding]):
    seen = set()
    joined = "\n".join(dex_strings)
    for sdk, cves in SDK_CVE_MAP.items():
        if sdk in joined and sdk not in seen:
            seen.add(sdk)
            for cve_id, desc in cves:
                sev = "MEDIUM" if cve_id != "—" else "INFO"
                title = f"SDK detected: {sdk}"
                detail = f"{cve_id} — {desc}" if cve_id != "—" else desc
                findings.append(Finding(sev, "F", title, detail))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION G: URL / IOC EXTRACTION
# ═══════════════════════════════════════════════════════════════════════════

URL_RE   = re.compile(r"\b(?:https?|ftp|wss?)://[^\s'\"<>]{4,}", re.I)
IPV4_RE  = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def analyze_urls(dex_strings: list[str], findings: list[Finding]):
    urls, ips, emails = set(), set(), set()
    for s in dex_strings:
        urls.update(URL_RE.findall(s))
        ips.update(IPV4_RE.findall(s))
        emails.update(EMAIL_RE.findall(s))

    if urls:
        findings.append(Finding("INFO", "G", "URLs extracted",
                                f"{len(urls)} unique URL(s) found",
                                extra={"urls": sorted(urls)[:30]}))
    if ips:
        findings.append(Finding("INFO", "G", "IP addresses extracted",
                                f"{len(ips)} unique IP(s) found",
                                extra={"ips": sorted(ips)[:30]}))
    if emails:
        findings.append(Finding("LOW", "G", "Email addresses embedded",
                                f"{len(emails)} unique email(s) found",
                                extra={"emails": sorted(emails)[:30]}))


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
        # slide window over 4 KB chunks
        high = 0
        for i in range(0, len(blob), 4096):
            chunk = blob[i:i + 4096]
            if len(chunk) < 512:
                continue
            if shannon_entropy(chunk) > 7.2:
                high += 1
        if high >= 3:
            findings.append(Finding("MEDIUM", "H", "High-entropy blob",
                                    f"{name}: {high} high-entropy chunks"))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION I: TAINT HINTS
# ═══════════════════════════════════════════════════════════════════════════

TAINT_SOURCES = ("getStringExtra", "getIntent", "getData", "getExtras")
TAINT_SINKS   = ("exec(", "rawQuery", "execSQL", "loadUrl", "addJavascriptInterface")


def analyze_taint(dex_strings: list[str], findings: list[Finding]):
    joined = "\n".join(dex_strings)
    has_source = any(s in joined for s in TAINT_SOURCES)
    has_sink   = any(s in joined for s in TAINT_SINKS)
    if has_source and has_sink:
        findings.append(Finding("MEDIUM", "I", "Taint hint",
                                "Intent data sources and dangerous sinks "
                                "both present — possible injection path"))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION J: APK INTEGRITY
# ═══════════════════════════════════════════════════════════════════════════

def analyze_integrity(apk_path: str, apk: zipfile.ZipFile,
                      findings: list[Finding]):
    # Look for META-INF signature files
    has_sig = any(n.startswith("META-INF/") and
                  (n.endswith(".RSA") or n.endswith(".DSA") or n.endswith(".EC"))
                  for n in apk.namelist())
    if not has_sig:
        findings.append(Finding("CRITICAL", "J", "APK is unsigned",
                                "No signing certificate in META-INF"))
    # Check zip structure for duplicate entries
    names = apk.namelist()
    if len(names) != len(set(names)):
        findings.append(Finding("MEDIUM", "J", "Duplicate ZIP entries",
                                "Zip allows multiple entries with the same name"))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION K: CROSS REFERENCES
# ═══════════════════════════════════════════════════════════════════════════

def analyze_xrefs(axml: AXMLParser, findings: list[Finding]):
    # Deep links
    for name, attrs in axml.activities():
        if any("android.intent.action.VIEW" == str(v) for v in attrs.values()):
            findings.append(Finding("MEDIUM", "K",
                                    "Hidden/deep-link entry point",
                                    f"Activity {attrs.get('name','?')} "
                                    "handles VIEW intent"))
    # Components tied to permissions
    for name, attrs in axml.elements:
        if name in ("activity", "service", "receiver", "provider"):
            if "permission" in attrs:
                findings.append(Finding("INFO", "K",
                                        "Permission-protected component",
                                        f"{attrs.get('name','?')} "
                                        f"→ {attrs['permission']}"))


# ═══════════════════════════════════════════════════════════════════════════
# SECTION R: RUNTIME LOGCAT MONITOR
# ═══════════════════════════════════════════════════════════════════════════

def get_pid(serial, package):
    rc, out, _ = adb_run(serial, "shell", "pidof", package, timeout=15)
    return out.strip() if rc == 0 and out.strip() else None


def monitor_logcat(serial, package, duration=None, on_alert=None):
    """
    Background thread parses `adb logcat -v time` line by line.
    on_alert(dict) is called for every matched sensitive value.
    """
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
        f"  Mode    : "
        f"{'timed (' + str(duration) + 's)' if duration else 'until Ctrl+C'}\n\n"
        "Please interact with the app now (login, payments, profile, etc.).\n"
        "Sensitive values in logs are flagged live below.",
        box=ROUNDED, border_style="yellow"
    ))

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL,
                            text=True, bufsize=1, errors="replace")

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
                    "line":   line.strip()[:250],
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
# REPORT WRITER
# ═══════════════════════════════════════════════════════════════════════════

def write_report(path, package, findings, alerts, apk=None):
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

    # Summary
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    L.append("[SUMMARY]")
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        L.append(f"  {s:<9}: {counts.get(s, 0)}")
    L.append(f"  Runtime sensitive alerts: {len(alerts)}")
    L.append("")

    # Critical + High
    hot = sorted([f for f in findings if f.severity in ("CRITICAL", "HIGH")],
                 key=lambda x: SEVERITY_ORDER[x.severity])
    if hot:
        L.append(bar)
        L.append("CRITICAL / HIGH FINDINGS")
        L.append(bar)
        for i, f in enumerate(hot, 1):
            L.append(f"{i}. [{f.severity}] {f.title}")
            if f.detail:
                L.append(f"   Detail     : {f.detail}")
            d = f.describe()
            if d:
                L.append(f"   What it is : {d[0]}")
                L.append(f"   Test it    : {d[1]}")
            L.append("")

    # Runtime alerts
    if alerts:
        L.append(bar)
        L.append("RUNTIME SENSITIVE DATA (logcat)")
        L.append(bar)
        for i, a in enumerate(alerts, 1):
            L.append(f"{i}. [{a['type']}] {a['masked']}  @ {a['time']}")
            L.append(f"   Source: {a['line']}")
            L.append("")

    # Other findings by section
    rest = [f for f in findings if f.severity not in ("CRITICAL", "HIGH")]
    if rest:
        L.append(bar)
        L.append("OTHER FINDINGS (by section)")
        L.append(bar)
        for sec in "ABCDEFGHIJKR":
            items = [f for f in rest if f.section == sec]
            if not items:
                continue
            L.append(f"\n── Section {sec} ──")
            for f in items:
                L.append(f"  [{f.severity}] {f.title}")
                if f.detail:
                    L.append(f"     {f.detail}")
                if f.extra:
                    for k, v in f.extra.items():
                        if isinstance(v, list):
                            for it in v[:10]:
                                L.append(f"       {k}: {it}")
                            if len(v) > 10:
                                L.append(f"       … +{len(v) - 10} more")
                        else:
                            L.append(f"       {k}: {v}")

    Path(path).write_text("\n".join(L), encoding="utf-8")


# ═══════════════════════════════════════════════════════════════════════════
# CONSOLE SUMMARY
# ═══════════════════════════════════════════════════════════════════════════

def show_summary(package, findings, alerts):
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
    t.add_row("LOW/INFO", str(counts["LOW"] + counts["INFO"]))
    t.add_row("Runtime alerts", str(len(alerts)))
    console.print(t)

    hot = sorted([f for f in findings if f.severity in ("CRITICAL", "HIGH")],
                 key=lambda x: SEVERITY_ORDER[x.severity])
    if hot:
        body = "\n".join(
            f"[bold red]{f.severity}[/] — {f.title}"
            + (f"  [dim]({f.detail[:60]})[/]" if f.detail else "")
            for f in hot
        )
        console.print(Panel.fit(body, title="[bold]Critical / High[/]",
                                border_style="red", box=ROUNDED))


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
    ap.add_argument("--run", action="store_true",
                    help="Enable runtime logcat monitoring")
    ap.add_argument("--watch", type=int, default=0,
                    help="Seconds to monitor logs (0 = until Ctrl+C)")
    ap.add_argument("--report", help="Write report to this file")
    args = ap.parse_args()

    if not args.apk and not args.run:
        ap.error("Provide --apk and/or --run --package <pkg>")

    findings: list[Finding] = []

    # ── STATIC ANALYSIS ─────────────────────────────────────────────────
    if args.apk:
        if not os.path.isfile(args.apk):
            console.print(f"[red]APK not found: {args.apk}[/]")
            sys.exit(1)

        with console.status("[cyan]Reading APK…[/]", spinner="dots"):
            try:
                apk = zipfile.ZipFile(args.apk)
            except zipfile.BadZipFile:
                console.print("[red]Not a valid APK (zip) file[/]")
                sys.exit(1)

        with console.status("[cyan]Parsing manifest…[/]", spinner="dots"):
            try:
                axml = AXMLParser(apk.read("AndroidManifest.xml"))
            except Exception as e:
                console.print(f"[red]Manifest parse failed: {e}[/]")
                axml = None

        with console.status("[cyan]Extracting DEX strings…[/]", spinner="dots"):
            dex_strings: list[str] = []
            for n in apk.namelist():
                if n.endswith(".dex"):
                    try:
                        dex_strings.extend(extract_dex_strings(apk.read(n)))
                    except Exception:
                        pass

        with console.status("[cyan]Running analyzers…[/]", spinner="dots"):
            if axml:
                analyze_manifest(axml, findings)
                analyze_xrefs(axml, findings)
            analyze_code(dex_strings, findings)
            analyze_packers(apk.namelist(), dex_strings, findings)
            analyze_certs(args.apk, findings)
            analyze_native(apk, findings)
            analyze_sdks(dex_strings, findings)
            analyze_urls(dex_strings, findings)
            analyze_entropy(apk, findings)
            analyze_taint(dex_strings, findings)
            analyze_integrity(args.apk, apk, findings)

        apk.close()

    # ── RUNTIME MONITOR ─────────────────────────────────────────────────
    alerts = []
    if args.run:
        if not args.package:
            console.print("[red]--run requires --package <pkg>[/]")
            sys.exit(1)
        if not which("adb"):
            console.print("[red]adb not found in PATH[/]")
            sys.exit(1)

        def on_alert(a):
            console.print(f"[bold red]⚠ {a['type']}[/] → "
                          f"[yellow]{a['masked']}[/] [dim]({a['time']})[/]")
            console.print(f"[dim]   {a['line']}[/]")

        alerts = monitor_logcat(args.serial, args.package,
                                duration=args.watch or None,
                                on_alert=on_alert)

    # ── SUMMARY + REPORT ────────────────────────────────────────────────
    show_summary(args.package, findings, alerts)

    out = args.report or (
        f"report_{args.package or Path(args.apk).stem}_"
        f"{datetime.now():%Y%m%d_%H%M%S}.txt"
    )
    write_report(out, args.package, findings, alerts, apk=args.apk)
    console.print(f"\n[green]✓[/] Report saved → [cyan]{out}[/]")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/]")
        sys.exit(130)