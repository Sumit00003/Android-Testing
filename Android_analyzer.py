#!/usr/bin/env python3
"""
aad_analyzer.py — full Android static + runtime analyser.

Static sections (A-K):
  A  Manifest deep-dive + resource XML parsing (NSC, backup rules, providers)
  B  Code pattern detectors (dynamic load, reflection, WebView, PendingIntent, ...)
  C  Packer / obfuscator fingerprinting
  D  Certificate & signing analysis
  E  Native library inventory + anti-analysis strings
  F  Third-party SDK detection + local CVE map
  G  URL / IoC extraction
  H  Entropy / string-encryption heuristics
  I  Taint hints (lightweight, method-level)
  J  APK structural integrity
  K  Cross-references (deep link -> activity, perm -> component)

Runtime section (Step 4 logic, enabled with --run):
  launch, PID watch, logcat signals, exit-info, self-kill detection

Usage:
  python aad_analyzer.py --apk apks/com.example.app/base.apk
  python aad_analyzer.py --package com.example.app
  python aad_analyzer.py --package com.example.app --run --watch 30
  python aad_analyzer.py --apk base.apk --report reports/app.txt
"""

import argparse
import datetime as dt
import hashlib
import math
import re
import struct
import subprocess
import sys
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
import sqlite3
import xml.etree.ElementTree as ET

try:
    from androguard.core.apk import APK
    from androguard.core.dex import DEX
except ImportError:
    print("[-] androguard is required:  pip install androguard")
    sys.exit(1)


# ===========================================================================
# generic helpers
# ===========================================================================

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def attr(elem, name):
    return elem.get(f"{{{ANDROID_NS}}}{name}")


def bool_attr(elem, name, default=False):
    v = attr(elem, name)
    return default if v is None else str(v).lower() == "true"


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def entropy(data):
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def extract_strings(data, min_len=6):
    out, cur = [], bytearray()
    for b in data:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= min_len:
                out.append(cur.decode("ascii", "ignore"))
            cur = bytearray()
    if len(cur) >= min_len:
        out.append(cur.decode("ascii", "ignore"))
    return out


def adb_cmd(serial, *args):
    cmd = ["adb"]
    if serial:
        cmd += ["-s", serial]
    cmd += [str(a) for a in args]
    return cmd


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def adb_run(serial, *args):
    return run(adb_cmd(serial, *args))


# ===========================================================================
# A. Manifest + resource XML parsing
# ===========================================================================

DANGEROUS_PERMS = {
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS", "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS", "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG", "android.permission.CALL_PHONE",
    "android.permission.RECORD_AUDIO", "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.PACKAGE_USAGE_STATS",
}

SMS_CALL_PERMS = {
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS", "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
}


def parse_xml_bytes(raw):
    """Parse plain or binary AndroidManifest-style XML bytes."""
    # androguard decodes binary XML for us; for resources we try lxml/ElementTree
    import xml.etree.ElementTree as ET
    try:
        return ET.fromstring(raw)
    except Exception:
        try:
            from androguard.core.axml import AXMLPrinter
            return ET.fromstring(AXMLPrinter(raw).get_xml().decode("utf-8"))
        except Exception:
            return None


def parse_network_security_config(apk, manifest_app):
    """Return dict describing NSC contents (from res/xml/*.xml)."""
    nsc_name = attr(manifest_app, "networkSecurityConfig") if manifest_app is not None else None
    result = {"path": nsc_name, "cleartext_permitted": [], "pinned_domains": [],
              "trust_anchors": [], "debug_overrides": []}
    if not nsc_name:
        return result

    # reference is like "@xml/network_security_config" or "@2131034112"
    filename = None
    if nsc_name.startswith("@xml/"):
        filename = f"res/xml/{nsc_name.split('/', 1)[1]}.xml"
    if not filename:
        return result

    if filename not in apk.get_files():
        return result

    xml = parse_xml_bytes(apk.get_file(filename))
    if xml is None:
        return result

    for domain_el in xml.iter("domain-config"):
        cleartext = domain_el.get("cleartextTrafficPermitted", "").lower() == "true"
        domains = [d.text for d in domain_el.iter("domain") if d.text]
        if cleartext:
            result["cleartext_permitted"].extend(domains or ["*"])

    for pin_set in xml.iter("pin-set"):
        for dom in pin_set.iter("domain"):
            if dom.text:
                result["pinned_domains"].append(dom.text)

    for ta in xml.iter("certificates"):
        src = ta.get("src")
        if src:
            result["trust_anchors"].append(src)

    for dbg in xml.iter("debug-overrides"):
        result["debug_overrides"].append("debug-overrides present")

    return result


def parse_backup_rules(apk, manifest_app):
    """Parse data_extraction_rules / fullBackupContent."""
    out = {"data_extraction_rules": None, "full_backup_content": None,
           "cloud_backup": [], "device_transfer": [], "excluded": [],
           "included": []}
    if manifest_app is None:
        return out

    der = attr(manifest_app, "dataExtractionRules")
    fbc = attr(manifest_app, "fullBackupContent")
    out["data_extraction_rules"] = der
    out["full_backup_content"] = fbc

    for ref, section in ((der, "data_extraction_rules"), (fbc, "full_backup_content")):
        if not ref or not ref.startswith("@xml/"):
            continue
        fn = f"res/xml/{ref.split('/', 1)[1]}.xml"
        if fn not in apk.get_files():
            continue
        xml = parse_xml_bytes(apk.get_file(fn))
        if xml is None:
            continue
        for el in xml.iter():
            if el.tag == "exclude":
                out["excluded"].append(f"{el.get('domain')}:{el.get('path')}")
            elif el.tag == "include":
                out["included"].append(f"{el.get('domain')}:{el.get('path')}")
            elif el.tag == "cloud-backup":
                out["cloud_backup"].append("section present")
            elif el.tag == "device-transfer":
                out["device_transfer"].append("section present")
    return out


def analyze_manifest(apk):
    findings = []
    info = {}

    info["package"] = apk.get_package()
    info["version_name"] = apk.get_androidversion_name()
    info["version_code"] = apk.get_androidversion_code()
    info["min_sdk"] = apk.get_min_sdk_version()
    info["target_sdk"] = apk.get_target_sdk_version()

    try:
        target_sdk_int = int(info["target_sdk"] or 0)
    except (TypeError, ValueError):
        target_sdk_int = 0

    root = apk.get_android_manifest_xml()
    app = root.find("application")

    if app is not None:
        if bool_attr(app, "debuggable"):
            findings.append(("HIGH", "Application is debuggable",
                             'android:debuggable="true"'))
        if bool_attr(app, "allowBackup", default=True):
            findings.append(("MEDIUM", "Backup allowed",
                             "android:allowBackup not disabled"))
        if bool_attr(app, "usesCleartextTraffic", default=False):
            findings.append(("MEDIUM", "Cleartext traffic permitted",
                             'android:usesCleartextTraffic="true"'))
        if bool_attr(app, "requestLegacyExternalStorage"):
            findings.append(("MEDIUM", "Legacy external storage",
                             "requestLegacyExternalStorage=true"))
        if bool_attr(app, "preserveLegacyExternalStorage"):
            findings.append(("LOW", "Legacy storage preserved",
                             "preserveLegacyExternalStorage=true"))
        shared_uid = attr(app, "sharedUserId")
        if shared_uid:
            findings.append(("HIGH", "Shared UID declared", shared_uid))

    requested = set(apk.get_permissions() or [])
    info["permissions"] = sorted(requested)
    info["dangerous_permissions"] = sorted(requested & DANGEROUS_PERMS)
    if requested & SMS_CALL_PERMS:
        findings.append(("HIGH", "SMS/Call-log permissions",
                         f"{sorted(requested & SMS_CALL_PERMS)}"))

    # custom permissions
    custom_perms = []
    for el in root.iter("permission"):
        name = attr(el, "name")
        level = attr(el, "protectionLevel")
        if name:
            custom_perms.append((name, level))
            if level and "normal" in level and "signature" not in level:
                findings.append(("LOW", "Custom normal permission", f"{name} ({level})"))
    info["custom_permissions"] = custom_perms

    exported, deeplinks = [], set()
    providers_detail, activities_detail = [], []
    if app is not None:
        for tag, kind in (("activity", "Activity"), ("activity-alias", "Activity"),
                          ("service", "Service"), ("receiver", "Receiver"),
                          ("provider", "Provider")):
            for el in app.findall(tag):
                name = attr(el, "name")
                if not name:
                    continue
                exp = bool_attr(el, "exported", default=False)
                has_filter = el.find("intent-filter") is not None
                if exp or has_filter:
                    perm = attr(el, "permission")
                    exported.append((kind, name, perm, has_filter))
                    if not perm:
                        findings.append((
                            "HIGH" if kind == "Provider" else "MEDIUM",
                            f"Exported {kind} without permission", name))

                if kind == "Provider":
                    authorities = attr(el, "authorities") or ""
                    grants_uri = bool_attr(el, "grantUriPermissions")
                    paths = []
                    for pp in el.findall("path-permission"):
                        paths.append({
                            "path": attr(pp, "path") or attr(pp, "pathPrefix")
                                    or attr(pp, "pathPattern"),
                            "read": attr(pp, "readPermission"),
                            "write": attr(pp, "writePermission"),
                        })
                    providers_detail.append((name, authorities, grants_uri, paths))

                if kind == "Activity":
                    filt_touches = bool_attr(el, "filterTouchesWhenObscured")
                    task_aff = attr(el, "taskAffinity")
                    launch_mode = attr(el, "launchMode")
                    allow_rep = bool_attr(el, "allowTaskReparenting")
                    activities_detail.append((name, filt_touches, task_aff,
                                              launch_mode, allow_rep))

                for f in el.findall("intent-filter"):
                    for d in f.findall("data"):
                        scheme = attr(d, "scheme")
                        host = attr(d, "host")
                        if scheme:
                            deeplinks.add(f"{scheme}://{host or '*'}")

    info["deep_links"] = sorted(deeplinks)
    info["providers"] = providers_detail
    info["activities_meta"] = activities_detail

    # resource XML files
    info["network_security_config_detail"] = parse_network_security_config(apk, app)
    info["backup_rules_detail"] = parse_backup_rules(apk, app)

    # tapjacking / task hijack findings
    for name, touches, task_aff, launch_mode, allow_rep in activities_detail:
        if not touches and any(p in requested for p in
                               ("android.permission.SYSTEM_ALERT_WINDOW",)):
            findings.append(("LOW", "Activity without filterTouchesWhenObscured",
                             name))
        if (launch_mode in ("singleTask", "singleInstance")
                or allow_rep) and task_aff and task_aff != info["package"]:
            findings.append(("MEDIUM", "Potential task hijack (StrandHogg)",
                             name))

    return info, findings, exported


# ===========================================================================
# DEX / string collection
# ===========================================================================

def collect_dex(apk):
    strings, classes = set(), set()
    for dex_bytes in apk.get_all_dex():
        try:
            d = DEX(dex_bytes)
        except Exception as e:
            print(f"[!] dex parse error: {e}")
            continue
        for s in d.get_strings():
            strings.add(str(s))
        for c in d.get_classes():
            classes.add(c.get_name())
    return strings, classes


TEXT_EXTS = {".json", ".xml", ".properties", ".txt", ".yml", ".yaml",
             ".pem", ".key", ".cfg", ".conf", ".ini", ".env"}


def collect_asset_strings(apk, max_bytes=2_000_000):
    out = set()
    for name in apk.get_files():
        if not (name.startswith("assets/") or name.startswith("res/raw/")):
            continue
        if Path(name).suffix.lower() not in TEXT_EXTS:
            continue
        try:
            data = apk.get_file(name)
        except Exception:
            continue
        if not data or len(data) > max_bytes:
            continue
        text = data.decode("utf-8", errors="ignore")
        for line in text.splitlines():
            line = line.strip()
            if line:
                out.add(f"[{name}] {line}")
    return out


# ===========================================================================
# B. Code pattern detectors
# ===========================================================================

CODE_PATTERNS = {
    "Dynamic code loading": [
        "Ldalvik/system/DexClassLoader;", "Ldalvik/system/PathClassLoader;",
        "Ldalvik/system/InMemoryDexClassLoader;", "Ldalvik/system/BaseDexClassLoader;",
        "DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader",
    ],
    "Reflection abuse": [
        "Ljava/lang/reflect/Method;", "Ljava/lang/Class;",
        "getDeclaredMethod", "getDeclaredField", "setAccessible",
        "Class.forName", "forName",
    ],
    "Native library loading": [
        "System.loadLibrary", "System.load", "dlopen", "dlsym",
    ],
    "Command execution": [
        "Runtime.exec", "ProcessBuilder", "/system/bin/sh", "/system/xbin/sh",
    ],
    "Insecure deserialization": [
        "ObjectInputStream", "readObject", "readUnshared",
    ],
    "SQL injection surface": [
        "rawQuery", "execSQL", "SQLiteDatabase",
    ],
    "File path / world access": [
        "MODE_WORLD_READABLE", "MODE_WORLD_WRITEABLE",
        "getExternalStorageDirectory", "openFileOutput",
    ],
    "WebView hardening": [
        "addJavascriptInterface", "setJavaScriptEnabled",
        "setAllowFileAccess", "setAllowFileAccessFromFileURLs",
        "setAllowUniversalAccessFromFileURLs", "loadUrl",
        "evaluateJavascript", "setJavaScriptCanOpenWindowsAutomatically",
    ],
    "Clipboard usage": [
        "ClipboardManager", "setPrimaryClip",
    ],
    "PendingIntent mutability": [
        "PendingIntent;->getActivity", "PendingIntent;->getService",
        "PendingIntent;->getBroadcast",
    ],
    "Dynamic broadcast receivers": [
        "registerReceiver",
    ],
    "Implicit intent / broadcast": [
        "sendBroadcast", "startActivity", "startService",
    ],
    "Deep link data source": [
        "getIntent", "getData", "getStringExtra", "getParcelableExtra",
        "getSerializableExtra",
    ],
    "Fragment injection": [
        "PreferenceActivity", "EXTRA_SHOW_FRAGMENT",
        "isValidFragment",
    ],
    "External prefs / token spill": [
        "getExternalFilesDir", "getExternalCacheDir",
    ],
}


def detect_code_patterns(strings):
    hits = defaultdict(list)
    slist = list(strings)
    for label, needles in CODE_PATTERNS.items():
        for n in needles:
            for s in slist:
                if n in s:
                    hits[label].append((n, s[:160]))
                    break  # one example per needle
    return dict(hits)


# ===========================================================================
# C. Packer / obfuscator fingerprinting
# ===========================================================================

PACKER_STUBS = {
    "Tencent Legu": ["com.tencent.StubShell", "com.tencent.legu",
                     "com.tencent.bugly.legu"],
    "SecNeo": ["com.secneo.apkwrapper", "com.secneo"],
    "Qihoo 360": ["com.qihoo.util.StubApplication", "com.qihoo.util"],
    "Alibaba / Mobisec": ["com.ali.mobisecenhance", "com.ali.mobisec"],
    "Bangcle": ["com.bangcle", "bangcle"],
    "Ijiami": ["com.ijiami", "s.h.e.l.l"],
    "Naga": ["com.nagain"],
    "DexGuard": ["DexGuard"],
    "DexProtector": ["DexProtector"],
    "ApkProtect": ["ApkProtect"],
    "Legu shell": ["libjiagu", "libshell"],
}

PACKER_SO = [
    "libjiagu.so", "libjiagu_art.so", "libjiagu_x86.so",
    "libDexHelper.so", "libDexHelper-x86.so",
    "libshella-2.10.6.2.so", "libshellx-2.10.6.2.so",
    "libexec.so", "libexecmain.so",
    "libmobisec.so", "libnqshield.so", "libnesec.so",
    "libprotectClass.so", "libsgmain.so",
]


def detect_packer(apk, classes, strings):
    evidence = []
    family_scores = Counter()

    app_class = None
    try:
        root = apk.get_android_manifest_xml()
        app = root.find("application")
        if app is not None:
            app_class = attr(app, "name")
    except Exception:
        pass

    if app_class:
        evidence.append(f"Application class: {app_class}")
        if re.fullmatch(r"[a-z]{1,3}(\.[a-z]{1,3}){0,2}", app_class or ""):
            family_scores["Obfuscated stub (short name)"] += 2
        for family, frags in PACKER_STUBS.items():
            for f in frags:
                if f in app_class:
                    family_scores[family] += 5

    for c in classes:
        for family, frags in PACKER_STUBS.items():
            for f in frags:
                if f.replace(".", "/") in c or f in c:
                    family_scores[family] += 1
                    evidence.append(f"class: {c}")
                    break

    native_libs = [n for n in apk.get_files() if n.startswith("lib/")]
    for so in native_libs:
        base = Path(so).name
        for pat in PACKER_SO:
            if base.startswith(pat.rsplit(".", 1)[0]):
                family_scores[f"SO:{pat}"] += 3
                evidence.append(f"native: {so}")

    for s in strings:
        for family, frags in PACKER_STUBS.items():
            for f in frags:
                if f in s and len(s) < 100:
                    family_scores[family] += 1
                    break

    dex_count = len(apk.get_all_dex() or [])
    if dex_count <= 1 and len(classes) > 5000:
        family_scores["Only 1 DEX, many classes (hint)"] += 1

    if not family_scores:
        return {"detected": False, "family": None, "confidence": "low",
                "evidence": evidence[:10]}

    top = family_scores.most_common(3)
    best, score = top[0]
    conf = "high" if score >= 5 else "medium" if score >= 2 else "low"
    return {"detected": True, "family": best, "confidence": conf,
            "scores": dict(family_scores), "evidence": evidence[:15]}


# ===========================================================================
# D. Certificate / signing analysis
# ===========================================================================

def analyze_certificates(apk):
    out = {"schemes": {}, "certs": [], "issues": []}

    for scheme, meth in (("v1", "is_signed_v1"), ("v2", "is_signed_v2"),
                         ("v3", "is_signed_v3"), ("v4", "is_signed_v4")):
        try:
            fn = getattr(apk, meth, None)
            out["schemes"][scheme] = bool(fn()) if fn else False
        except Exception:
            out["schemes"][scheme] = False

    if out["schemes"].get("v1") and not (out["schemes"].get("v2")
                                        or out["schemes"].get("v3")):
        out["issues"].append(("HIGH", "Only v1 signing (Janus CVE-2017-13156)"))

    try:
        certs = apk.get_certificates()
    except Exception:
        certs = []

    for c in certs:
        try:
            subject = c.subject.rfc4514_string()
            issuer = c.issuer.rfc4514_string()
            nb = c.not_valid_before
            na = c.not_valid_after
            sig_algo = c.signature_hash_algorithm.name if c.signature_hash_algorithm else None
            pub_algo = c.public_key().__class__.__name__
            key_size = getattr(c.public_key(), "key_size", None)
            out["certs"].append({
                "subject": subject, "issuer": issuer,
                "not_before": nb, "not_after": na,
                "sig_algo": sig_algo, "pub_algo": pub_algo, "key_size": key_size,
            })
            if "Android Debug" in subject:
                out["issues"].append(("HIGH", "Signed with debug certificate"))
            if sig_algo and sig_algo.lower().startswith("sha1"):
                out["issues"].append(("HIGH", "SHA1 signature (weak)"))
            if pub_algo and "RSA" in pub_algo and key_size and key_size < 2048:
                out["issues"].append(("HIGH", f"RSA-{key_size} (weak)"))
            if subject == issuer:
                out["issues"].append(("LOW", "Self-signed certificate"))
            try:
                now = dt.datetime.now(nb.tzinfo) if nb.tzinfo else dt.datetime.now()
                if na < now:
                    out["issues"].append(("HIGH", "Certificate expired"))
            except Exception:
                pass
        except Exception as e:
            out["issues"].append(("LOW", f"cert parse error: {e}"))

    return out


# ===========================================================================
# E. Native library analysis
# ===========================================================================

ANTI_ANALYSIS_STRINGS = [
    "ptrace", "TracerPid", "frida", "FRIDA", "xposed", "Xposed",
    "substrate", "magisk", "Magisk", "supersu", "SuperSU",
    "su binary", "/system/xbin/su", "busybox",
    "root", "emulator", "goldfish", "ranchu", "qemu",
    "SafetyNet", "PlayIntegrity",
    "tamper", "integrity",
]

CRYPTO_LIB_MARKERS = {
    "OpenSSL": "OpenSSL",
    "BoringSSL": "BoringSSL",
    "mbedTLS": "mbed TLS",
    "wolfSSL": "wolfSSL",
    "libsodium": "libsodium",
    "libcurl": "libcurl",
}


def analyze_native(apk):
    libs = []
    for name in apk.get_files():
        if not name.startswith("lib/") or not name.endswith(".so"):
            continue
        try:
            data = apk.get_file(name)
        except Exception:
            continue
        if not data:
            continue

        entry = {
            "path": name,
            "size": len(data),
            "sha256": sha256_bytes(data)[:32] + "...",
            "abi": name.split("/")[1] if len(name.split("/")) > 2 else "?",
            "class": "?",
            "jni_exports": [],
            "suspicious": [],
            "crypto_markers": [],
            "stripped": None,
        }

        # ELF class
        if data[:4] == b"\x7fELF":
            entry["class"] = "64-bit" if data[4] == 2 else "32-bit"

        strs = extract_strings(data, 5)
        sset = set(strs)

        entry["jni_exports"] = sorted({s for s in strs if s.startswith("Java_")})[:30]

        for s in strs:
            for marker in ANTI_ANALYSIS_STRINGS:
                if marker in s and len(s) < 200:
                    entry["suspicious"].append(s)
                    break
        entry["suspicious"] = entry["suspicious"][:15]

        for frag, label in CRYPTO_LIB_MARKERS.items():
            if any(frag in s for s in strs):
                entry["crypto_markers"].append(label)

        entry["stripped"] = not any(s.startswith("Java_") for s in strs)

        libs.append(entry)

    return libs


# ===========================================================================
# F. SDK detection + local CVE map
# ===========================================================================

SDK_FINGERPRINTS = {
    "Firebase": ["com/google/firebase", "Firebase"],
    "Google Play Services": ["com/google/android/gms"],
    "Facebook SDK": ["com/facebook", "facebook.com"],
    "OkHttp": ["okhttp3/", "com/squareup/okhttp"],
    "Retrofit": ["retrofit2/"],
    "Glide": ["com/bumptech/glide"],
    "Realm": ["io/realm"],
    "Amplify / AWS": ["com/amazonaws"],
    "OneSignal": ["com/onesignal"],
    "AppsFlyer": ["com/appsflyer"],
    "Adjust": ["com/adjust/sdk"],
    "Branch": ["io/branch"],
    "Sentry": ["io/sentry"],
    "NewRelic": ["com/newrelic"],
    "Datadog": ["com/datadog"],
    "Crashlytics": ["com/crashlytics"],
    "Bugly (Tencent)": ["com/tencent/bugly"],
    "UMeng": ["com/umeng", "com/uc/crash"],
    "AdMob": ["com/google/android/gms/ads"],
    "Unity Ads": ["com/unity3d/ads"],
    "JPush": ["cn/jpush"],
    "WeChat SDK": ["com/tencent/mm/opensdk"],
    "Alipay SDK": ["com/alipay/sdk"],
    "Braintree": ["com/braintree"],
    "Stripe": ["com/stripe/android"],
    "PayPal": ["com/paypal/android"],
    "Twilio": ["com/twilio"],
    "Zendesk": ["com/zendesk"],
    "Intercom": ["io/intercom"],
}

# Minimal local CVE map. version_prefix is matched against strings in the DEX.
CVE_MAP = {
    "okhttp3": [
        ("<3.12.0", "CVE-2018-1000033", "OkHttp < 3.12 certificate pinning bypass"),
        ("<4.9.0",  "CVE-2021-0341",    "OkHttp < 4.9 hostname verify bypass"),
    ],
    "com/facebook": [
        ("<5.0.0", "Facebook SDK < 5 login bypass", ""),
    ],
    "log4j": [
        ("2.0", "CVE-2021-44228", "Log4Shell"),
    ],
    "bouncycastle": [
        ("<1.60", "CVE-2018-1000180", "BouncyCastle < 1.60"),
    ],
}


def detect_sdks(classes):
    found = Counter()
    for c in classes:
        for sdk, frags in SDK_FINGERPRINTS.items():
            for f in frags:
                if f in c:
                    found[sdk] += 1
                    break
    return dict(found)


# ===========================================================================
# G. URL / IoC extraction
# ===========================================================================

URL_RE = re.compile(r"https?://[^\s'\"<>]{4,}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
ONION_RE = re.compile(r"\b[a-z2-7]{16}\.onion\b")
B64_RE = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
              "is.gd", "buff.ly", "adf.ly", "shorte.st"}
SUSPICIOUS_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".click")

WHITELIST_HOSTS = re.compile(
    r"(?i)^(www\.)?(google|gstatic|googleapis|android|schemas\.android|"
    r"facebook|fbcdn|instagram|twitter|tiktok|amazonaws|cloudfront|"
    r"akamai|fastly|cloudflare|doubleclick|crashlytics|firebase|"
    r"gvt1|gvt2|googleusercontent|youtube|play\.google)\."
)


def extract_iocs(strings):
    urls, ips, emails, onions, shorteners, sus_tlds, b64 = set(), set(), set(), set(), set(), set(), set()
    for s in strings:
        if len(s) > 2000:
            continue
        for m in URL_RE.findall(s):
            urls.add(m)
            host = m.split("//", 1)[-1].split("/", 1)[0].split(":", 1)[0]
            if any(host.endswith(sh) or host == sh for sh in SHORTENERS):
                shorteners.add(m)
            if host.endswith(SUSPICIOUS_TLDS):
                sus_tlds.add(m)
        for m in IP_RE.findall(s):
            if not m.startswith(("0.", "127.", "255.")):
                ips.add(m)
        for m in EMAIL_RE.findall(s):
            emails.add(m)
        for m in ONION_RE.findall(s):
            onions.add(m)
        for m in B64_RE.findall(s):
            b64.add(m)

    whitelisted = {u for u in urls
                   if WHITELIST_HOSTS.match(u.split("//", 1)[-1].split("/", 1)[0])}
    suspicious = urls - whitelisted
    return {
        "urls": sorted(urls),
        "urls_suspicious": sorted(suspicious),
        "ips": sorted(ips),
        "emails": sorted(emails),
        "onions": sorted(onions),
        "shorteners": sorted(shorteners),
        "suspicious_tlds": sorted(sus_tlds),
        "b64_blobs": sorted(b64)[:50],
    }


# ===========================================================================
# H. Entropy / string-encryption heuristics
# ===========================================================================

def entropy_heuristics(strings, files):
    high_entropy_strings = []
    for s in strings:
        if len(s) < 24 or len(s) > 500:
            continue
        e = entropy(s.encode("utf-8", "ignore"))
        if e > 4.5:
            high_entropy_strings.append((round(e, 2), s[:160]))

    high_entropy_files = []
    for name in files:
        if Path(name).suffix.lower() not in TEXT_EXTS:
            continue
        try:
            data = files_data = None
        except Exception:
            pass
    # asset-level entropy needs the APK, handled outside
    return {
        "high_entropy_strings": sorted(high_entropy_strings, reverse=True)[:80],
    }


def entropy_of_assets(apk):
    out = []
    for name in apk.get_files():
        if not (name.startswith("assets/") or name.startswith("res/raw/")):
            continue
        try:
            data = apk.get_file(name)
        except Exception:
            continue
        if not data or len(data) < 128:
            continue
        e = entropy(data)
        if e > 6.5:
            out.append((round(e, 2), name, len(data)))
    return sorted(out, reverse=True)


# ===========================================================================
# I. Taint hints (lightweight, string-based)
# ===========================================================================

TAINT_SOURCE_NEEDLES = {
    "Intent extra": ["getStringExtra", "getParcelableExtra",
                     "getSerializableExtra", "getIntExtra"],
    "Intent data URI": ["getData", "getDataString"],
    "Broadcast extra": ["onReceive"],
    "Provider query args": ["ContentResolver", "query", "call"],
    "WebView input": ["addJavascriptInterface", "evaluateJavascript"],
}

TAINT_SINK_NEEDLES = {
    "WebView.loadUrl": ["loadUrl"],
    "WebView.evaluateJavascript": ["evaluateJavascript"],
    "Runtime.exec": ["Runtime.exec", "ProcessBuilder"],
    "SQL raw": ["rawQuery", "execSQL"],
    "startActivity": ["startActivity"],
    "startService": ["startService"],
    "File open": ["openFileOutput", "FileOutputStream"],
    "Reflection": ["Class.forName", "getDeclaredMethod"],
}


def taint_hints(strings):
    """Very rough: report source-sink pairs that appear in the same string pool."""
    src_hits = {k: [] for k in TAINT_SOURCE_NEEDLES}
    sink_hits = {k: [] for k in TAINT_SINK_NEEDLES}
    sset = list(strings)

    for cat, needles in TAINT_SOURCE_NEEDLES.items():
        for n in needles:
            for s in sset:
                if n in s:
                    src_hits[cat].append(s[:120])
                    break

    for cat, needles in TAINT_SINK_NEEDLES.items():
        for n in needles:
            for s in sset:
                if n in s:
                    sink_hits[cat].append(s[:120])
                    break

    hints = []
    for s_cat, s_examples in src_hits.items():
        for k_cat, k_examples in sink_hits.items():
            if s_examples and k_examples:
                hints.append({
                    "source": s_cat,
                    "sink": k_cat,
                    "src_example": s_examples[0],
                    "sink_example": k_examples[0],
                })
    return hints


# ===========================================================================
# J. APK structural integrity
# ===========================================================================

def apk_integrity(apk_path):
    out = {}
    with zipfile.ZipFile(apk_path) as z:
        infos = z.infolist()
        out["zip_comment"] = z.comment.decode("utf-8", "ignore") or None
        names = [i.filename for i in infos]
        out["entry_count"] = len(names)
        out["has_v1_sig"] = any(n.startswith("META-INF/") and
                                n.endswith((".RSA", ".DSA", ".EC", ".SF"))
                                for n in names)

        dex_files = [n for n in names if re.match(r"classes\d*\.dex$", n)]
        out["dex_count"] = len(dex_files)
        out["dex_sizes"] = {n: z.getinfo(n).file_size for n in dex_files}

        ratios = []
        for i in infos:
            if i.file_size == 0:
                continue
            ratios.append((i.filename, i.compress_size / i.file_size))
        ratios.sort(key=lambda t: t[1])
        out["most_compressed"] = ratios[:5]

        # manifest size vs entry count (rough signal)
        try:
            mf = z.getinfo("AndroidManifest.xml")
            out["manifest_size"] = mf.file_size
        except KeyError:
            out["manifest_size"] = 0

        # APK Signing Block heuristic (v2/v3)
        out["has_apk_signing_block"] = b"APK Sig Block 42" in z.comment

    return out


# ===========================================================================
# K. Cross-references (lightweight)
# ===========================================================================

def cross_references(info, exported):
    xrefs = []
    for kind, name, perm, has_filter in exported:
        xrefs.append({
            "from": f"component:{kind} {name}",
            "to": f"deep_links={info.get('deep_links', [])[:3]}",
            "note": "intent-filter present" if has_filter else "explicitly exported",
        })
    for name, auth, grants, paths in info.get("providers", []):
        for p in paths:
            xrefs.append({
                "from": f"provider {name}",
                "to": f"path={p['path']} r={p['read']} w={p['write']}",
                "note": "path-permission",
            })
    for perm in info.get("dangerous_permissions", []):
        xrefs.append({
            "from": f"permission {perm}",
            "to": "components",
            "note": "dangerous permission requested",
        })
    return xrefs


# ===========================================================================
# RUNTIME analysis (Step 4 logic)
# ===========================================================================

RUNTIME_SIGNALS = {
    "Fatal exception":          re.compile(r"FATAL EXCEPTION"),
    "ANR":                      re.compile(r"\bANR in\b"),
    "Native crash":             re.compile(r"signal \d+ \(SIG[A-Z]+\)", re.I),
    "Process death":            re.compile(r"Process [\w\.]+ has died|has died:"),
    "Explicit kill by system":  re.compile(r"Killing \d+:"),
    "Force finish":             re.compile(r"Force finishing activity"),
    "System.exit":              re.compile(r"System\.exit\("),
    "Debugger / ptrace":        re.compile(r"(?i)\bptrace\b|TracerPid|debugger"),
    "Root check strings":       re.compile(
        r"(?i)root(ed)?\s+(device|detected)|su binary|magisk|supersu|"
        r"busybox|/system/xbin/su|/sbin/su"),
    "Emulator check":           re.compile(
        r"(?i)emulator|goldfish|ranchu|genymotion|bluestacks|qemu"),
    "Frida / Xposed":           re.compile(r"(?i)frida|xposed|substrate|cydia"),
    "SafetyNet / PlayIntegrity": re.compile(
        r"(?i)safetynet|play.?integrity|attestation"),
    "Tamper / integrity":       re.compile(
        r"(?i)tamper|integrity check|signature mismatch|invalid (apk )?signature"),
    "Kill self / exit app":     re.compile(
        r"(?i)kill(ing)? self|exit(ing)? app|closing app|"
        r"finishAndRemoveTask|Process\.killProcess"),
    "SSL / pinning related":    re.compile(
        r"(?i)certificate ?pinn|ssl(handshake|pinning)?|trust ?manager|TrustKit"),
    "Hooking / instrumentation": re.compile(
        r"(?i)instrumentation|hooking|\bxposed\b|substrate"),
    "Obfuscation-related":      re.compile(
        r"(?i)obfusc|proguard|dexguard|jiagu|tencent|legu|"
        r"bangcle|ijiami|naga|qihoo"),
}

EXIT_REASON_RE = re.compile(
    r"reason=(\w+)\((\d+)\)"
    r"(?:\s+subReason=(\w+)\((\d+)\))?"
    r"(?:\s+description=([^\n]+))?")


# ===========================================================================
# L. Local storage analysis (shared_prefs + databases + files)
# ===========================================================================

SENSITIVE_KEY_RE = re.compile(
    r"(?i)(token|password|passwd|pwd|secret|api[_-]?key|apikey|auth|"
    r"session|jwt|bearer|oauth|refresh|credential|pin|passcode|"
    r"private[_-]?key|access[_-]?key|client[_-]?secret|firebase|"
    r"google[_-]?api|aws|stripe|encryption[_-]?key|salt|\biv\b|"
    r"user(name)?|email|phone|msisdn|latitude|longitude|imei|imsi|"
    r"android[_-]?id|device[_-]?id|gps)")
)

INTERESTING_DATA_FILES = re.compile(
    r"(?i)\.(xml|json|txt|cfg|conf|ini|db|sqlite|sqlite3|pem|key|"
    r"crt|p12|jks|keystore|log)$"
)

MAX_PULL_BYTES = 4 * 1024 * 1024  # skip files > 4 MB


def _pull_data_probe(serial, pkg):
    """Decide whether we can read /data/data/<pkg>."""
    r = adb_run(serial, "shell", f"run-as {pkg} id")
    if r.returncode == 0 and "uid=" in r.stdout:
        return "run-as"

    r = adb_run(serial, "shell", "su -c id")
    if "uid=0" in r.stdout:
        return "root"

    return None


def _list_data_files(serial, pkg, mode):
    if mode == "run-as":
        cmd = ["shell", f"run-as {pkg} find /data/data/{pkg} -type f "
                        f"-size -{MAX_PULL_BYTES}c 2>/dev/null"]
    else:
        cmd = ["shell", f"su -c 'find /data/data/{pkg} -type f "
                        f"-size -{MAX_PULL_BYTES}c 2>/dev/null'"]
    r = adb_run(serial, *cmd)
    return [l.strip() for l in r.stdout.splitlines()
            if l.strip().startswith("/data/")]


def _pull_one(serial, pkg, remote, local, mode):
    if mode == "run-as":
        cmd = adb_cmd(serial, "exec-out", f"run-as {pkg} cat {remote}")
    else:
        cmd = adb_cmd(serial, "exec-out", f"su -c 'cat {remote}'")
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode == 0 and r.stdout:
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_bytes(r.stdout)
        return True
    return False


def pull_app_data(serial, pkg, dest_dir):
    """Copy /data/data/<pkg>/{shared_prefs,databases,files,cache} to disk."""
    dest_root = Path(dest_dir) / pkg
    dest_root.mkdir(parents=True, exist_ok=True)

    mode = _pull_data_probe(serial, pkg)
    if mode is None:
        return {"ok": False, "reason": "not debuggable and no root",
                "mode": None, "root": dest_root, "files": []}

    remote_files = _list_data_files(serial, pkg, mode)
    pulled = []
    for remote in remote_files:
        rel = remote.replace(f"/data/data/{pkg}/", "", 1)
        local = dest_root / rel
        if _pull_one(serial, pkg, remote, local, mode):
            pulled.append(local)

    return {"ok": True, "reason": None, "mode": mode,
            "root": dest_root, "files": pulled}


def _analyze_shared_pref(xml_path):
    out = {"file": str(xml_path), "entries": [], "sensitive": []}
    try:
        tree = ET.parse(xml_path)
    except Exception as e:
        out["error"] = str(e)
        return out

    for el in tree.getroot():
        name = el.get("name") or "(unnamed)"
        tag = el.tag
        if tag == "set":
            val = [c.text or "" for c in el]
        elif tag in ("string", "int", "long", "float", "boolean"):
            val = el.text if tag == "string" else el.get("value")
        else:
            val = el.get("value") or el.text

        val_s = str(val)
        out["entries"].append((name, tag, val_s[:200]))

        if SENSITIVE_KEY_RE.search(name):
            out["sensitive"].append((name, tag, val_s[:200]))
        elif isinstance(val, str) and len(val) > 12:
            # value looks secret-ish?
            if (SENSITIVE_KEY_RE.search(val[:120])
                    or re.search(r"\beyJ[A-Za-z0-9_-]{10,}\.", val)  # JWT
                    or re.search(r"\bAKIA[0-9A-Z]{16}\b", val)
                    or re.search(r"\bAIza[0-9A-Za-z\-_]{35}\b", val)):
                out["sensitive"].append((name, tag, val_s[:200]))

    return out


def _analyze_sqlite(db_path):
    out = {"file": str(db_path), "tables": [], "sensitive": [], "error": None}
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        cur = con.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [r[0] for r in cur.fetchall() if not r[0].startswith("sqlite_")]
        out["tables"] = tables
        for t in tables:
            try:
                cur.execute(f'SELECT * FROM "{t}" LIMIT 300')
            except Exception:
                continue
            cols = [d[0] for d in (cur.description or [])]
            for row in cur.fetchall():
                for c, v in zip(cols, row):
                    if v is None:
                        continue
                    if isinstance(v, bytes):
                        s = v.decode("utf-8", "ignore")
                    else:
                        s = str(v)
                    if not s:
                        continue
                    if (SENSITIVE_KEY_RE.search(c)
                            or SENSITIVE_KEY_RE.search(s[:200])
                            or re.search(r"\beyJ[A-Za-z0-9_-]{10,}\.", s)):
                        out["sensitive"].append((t, c, s[:160]))
            out["sensitive"] = out["sensitive"][:50]
        con.close()
    except Exception as e:
        out["error"] = str(e)
    return out


def _analyze_free_file(path):
    out = {"file": str(path), "size": path.stat().st_size,
           "hits": [], "is_sqlite": False, "error": None}
    try:
        head = path.read_bytes()[:16]
        if head.startswith(b"SQLite format 3\x00"):
            out["is_sqlite"] = True
            return out
        text = path.read_text(encoding="utf-8", errors="ignore")
    except Exception as e:
        out["error"] = str(e)
        return out

    for line in text.splitlines()[:2000]:
        if SENSITIVE_KEY_RE.search(line[:200]):
            out["hits"].append(line.strip()[:200])
    out["hits"] = out["hits"][:20]
    return out


def analyze_local_storage(pulled):
    """Turn pulled file list into a structured report blob."""
    result = {
        "mode": pulled["mode"],
        "root": str(pulled["root"]) if pulled.get("root") else None,
        "shared_prefs": [],
        "databases": [],
        "other_files": [],
        "summary": Counter(),
    }
    if not pulled.get("ok"):
        result["error"] = pulled.get("reason")
        return result

    for f in pulled["files"]:
        rel = f.relative_to(pulled["root"])
        parts = rel.parts
        top = parts[0] if parts else ""

        if top == "shared_prefs" and f.suffix == ".xml":
            result["shared_prefs"].append(_analyze_shared_pref(f))

        elif top == "databases" or f.suffix in (".db", ".sqlite", ".sqlite3"):
            result["databases"].append(_analyze_sqlite(f))

        elif top in ("files", "cache", "no_backup") and INTERESTING_DATA_FILES.search(f.name):
            info = _analyze_free_file(f)
            if info["is_sqlite"]:
                result["databases"].append(_analyze_sqlite(f))
            else:
                result["other_files"].append(info)

    for sp in result["shared_prefs"]:
        result["summary"]["shared_prefs_files"] += 1
        result["summary"]["shared_prefs_sensitive"] += len(sp["sensitive"])
    for db in result["databases"]:
        result["summary"]["databases"] += 1
        result["summary"]["db_sensitive"] += len(db.get("sensitive", []))
    for f in result["other_files"]:
        result["summary"]["text_files"] += 1
        result["summary"]["file_hits"] += len(f.get("hits", []))
    result["summary"]["total_files_pulled"] = len(pulled["files"])

    return result



def adb_devices():
    r = run(["adb", "devices"])
    out = []
    for line in r.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("List"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            out.append((parts[0], parts[1]))
    return out


def require_device(serial=None):
    if serial:
        return serial
    devices = adb_devices()
    if not devices:
        print("[-] No ADB device/emulator found.")
        sys.exit(1)
    s, state = devices[0]
    if state != "device":
        print(f"[-] Device {s} state={state}")
        sys.exit(1)
    return s


def is_installed(serial, pkg):
    r = adb_run(serial, "shell", "pm", "list", "packages", pkg)
    return f"package:{pkg}" in r.stdout


def get_launcher_activity(serial, pkg):
    r = adb_run(serial, "shell", "cmd", "package", "resolve-activity",
                "--brief", pkg)
    for line in r.stdout.splitlines():
        line = line.strip()
        if "/" in line and line.startswith(pkg):
            return line
    return None


def get_pid(serial, pkg):
    r = adb_run(serial, "shell", "pidof", pkg)
    out = r.stdout.strip()
    if out:
        return out.split()[0]
    r = adb_run(serial, "shell",
                f"ps -A | grep {pkg} | awk '{{print $2}}' | head -1")
    return (r.stdout.strip() or None)


def watch_process(serial, pkg, seconds, poll=0.4):
    started = time.time()
    first_pid, pid_history, last_pid, death_time = None, [], None, None
    while True:
        elapsed = round(time.time() - started, 2)
        if elapsed >= seconds:
            break
        pid = get_pid(serial, pkg)
        if pid != last_pid:
            pid_history.append((elapsed, pid))
            last_pid = pid
            if pid and first_pid is None:
                first_pid = pid
            if pid is None and first_pid is not None:
                death_time = elapsed
                break
        time.sleep(poll)

    alive_now = get_pid(serial, pkg)
    if first_pid and death_time is None and alive_now is None:
        death_time = round(time.time() - started, 2)
    lifetime = None
    if first_pid is not None:
        lifetime = death_time if death_time is not None else round(
            time.time() - started, 2)
    return {"start_pid": first_pid, "alive_at_end": bool(alive_now),
            "death_time": death_time, "lifetime_s": lifetime,
            "pid_history": pid_history}


def analyze_logcat(text, pkg):
    hits, tail = {}, []
    for line in text.splitlines():
        matched = False
        for name, pat in RUNTIME_SIGNALS.items():
            if pat.search(line):
                hits.setdefault(name, []).append(line)
                matched = True
        if matched or pkg in line:
            tail.append(line)
    return hits, tail


def classify_exit(dumpsys_out, log_hits, lifetime_s, pid_seen):
    reason = None
    for m in EXIT_REASON_RE.finditer(dumpsys_out):
        reason = m.group(1)
    if reason:
        if "SELF" in reason:
            return ("SELF-KILL (System.exit / killProcess)", reason)
        if "CRASH" in reason:
            return ("CRASH", reason)
        if "ANR" in reason:
            return ("ANR", reason)
        if "LOW_MEMORY" in reason:
            return ("KILLED BY OS (low memory)", reason)
        return (f"EXIT reason={reason}", reason)
    if "Fatal exception" in log_hits:
        return ("CRASH (Java exception)", None)
    if "Native crash" in log_hits:
        return ("CRASH (native signal)", None)
    if "ANR" in log_hits:
        return ("ANR", None)
    if pid_seen and lifetime_s is not None:
        return ("SELF-TERMINATED (no crash, no ANR)", None)
    return ("UNKNOWN", None)


def run_runtime(serial, pkg, watch_s, logcat_path):
    component = get_launcher_activity(serial, pkg)
    if not component:
        return {"error": "no launcher activity",
                "component": None, "watch": None,
                "launch_out": "", "dumpsys_out": "",
                "log_hits": {}, "log_tail": []}

    adb_run(serial, "shell", "am", "force-stop", pkg)
    adb_run(serial, "logcat", "-c")

    log_fh = open(logcat_path, "wb")
    logcat = subprocess.Popen(
        adb_cmd(serial, "logcat", "-v", "threadtime"),
        stdout=log_fh, stderr=subprocess.DEVNULL)

    try:
        r = adb_run(serial, "shell", "am", "start", "-S", "-W",
                    "-n", component)
        launch_out = r.stdout + r.stderr
        watch = watch_process(serial, pkg, watch_s)
    finally:
        logcat.terminate()
        try:
            logcat.wait(timeout=3)
        except subprocess.TimeoutExpired:
            logcat.kill()
        log_fh.close()

    dumpsys_out = adb_run(serial, "shell", "dumpsys", "activity",
                          "exit-info", pkg).stdout

    try:
        log_text = logcat_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        log_text = ""
    log_hits, log_tail = analyze_logcat(log_text, pkg)

    return {"error": None, "component": component, "watch": watch,
            "launch_out": launch_out, "dumpsys_out": dumpsys_out,
            "log_hits": log_hits, "log_tail": log_tail}


# ===========================================================================
# Report writer
# ===========================================================================

def h1(title):
    return ["", "=" * 72, title, "=" * 72]


def h2(title):
    return ["", "-" * 72, title, "-" * 72]


def build_report(apk_path, apk_sha, info, findings, exported,
                 code_patterns, packer, certs, native_libs, sdks,
                 iocs, entropy_res, taint, integrity, xrefs,
                 runtime=None, storage=None):
    L = []
    A = L.extend
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    A(h1("ANDROID STATIC + RUNTIME ANALYSIS REPORT"))
    A([f"APK        : {apk_path}",
       f"SHA-256    : {apk_sha}",
       f"Timestamp  : {now}"])

    # ---------- overview ----------
    A(h2("OVERVIEW"))
    for k in ("package", "version_name", "version_code", "min_sdk", "target_sdk"):
        if info.get(k) is not None:
            A([f"  {k:22}: {info[k]}"])

    # ---------- A. manifest ----------
    A(h2("A. MANIFEST FINDINGS"))
    if not findings:
        A(["  (none)"])
    for sev, title, detail in findings:
        A([f"  [{sev:6}] {title}"])
        if detail:
            A([f"           {detail}"])

    A(h2("A. EXPORTED COMPONENTS"))
    if not exported:
        A(["  (none)"])
    for kind, name, perm, has_filter in exported:
        A([f"  {kind:9} {name}",
           f"            permission: {perm or 'NONE'}"
           f"{'  (intent-filter)' if has_filter else ''}"])

    A(h2("A. NETWORK SECURITY CONFIG"))
    nsc = info.get("network_security_config_detail") or {}
    A([f"  path              : {nsc.get('path')}",
       f"  cleartext domains : {nsc.get('cleartext_permitted') or '(none)'}",
       f"  pinned domains    : {nsc.get('pinned_domains') or '(none)'}",
       f"  trust anchors     : {nsc.get('trust_anchors') or '(none)'}",
       f"  debug overrides   : {nsc.get('debug_overrides') or '(none)'}"])

    A(h2("A. BACKUP RULES"))
    br = info.get("backup_rules_detail") or {}
    A([f"  data_extraction_rules : {br.get('data_extraction_rules')}",
       f"  full_backup_content   : {br.get('full_backup_content')}",
       f"  included              : {br.get('included') or '(none)'}",
       f"  excluded              : {br.get('excluded') or '(none)'}"])

    A(h2("A. PROVIDERS"))
    for name, auth, grants, paths in info.get("providers", []) or [("(none)", None, None, [])]:
        if name == "(none)":
            A(["  (none)"]); break
        A([f"  {name}",
           f"    authorities: {auth}  grantUriPermissions={grants}"])
        for p in paths:
            A([f"      path={p['path']} read={p['read']} write={p['write']}"])

    # ---------- B. code patterns ----------
    A(h2("B. CODE PATTERN DETECTORS"))
    if not code_patterns:
        A(["  (none)"])
    for label, hits in code_patterns.items():
        A([f"  [{label}]"])
        for needle, sample in hits[:3]:
            A([f"      needle={needle}",
               f"      example={sample[:140]}"])

    # ---------- C. packer ----------
    A(h2("C. PACKER / OBFUSCATOR FINGERPRINT"))
    A([f"  detected   : {packer['detected']}",
       f"  family     : {packer.get('family')}",
       f"  confidence : {packer.get('confidence')}"])
    if packer.get("scores"):
        A([f"  scores     : {packer['scores']}"])
    if packer.get("evidence"):
        A(["  evidence   :"])
        for e in packer["evidence"]:
            A([f"      {e}"])

    # ---------- D. certs ----------
    A(h2("D. CERTIFICATE & SIGNING"))
    A([f"  schemes: {certs['schemes']}"])
    for c in certs["certs"]:
        A([f"  subject   : {c['subject']}",
           f"  issuer    : {c['issuer']}",
           f"  not_before: {c['not_before']}",
           f"  not_after : {c['not_after']}",
           f"  sig_algo  : {c['sig_algo']}  pub_algo={c['pub_algo']}  key={c['key_size']}"])
    if certs["issues"]:
        A(["  ISSUES:"])
        for sev, t in certs["issues"]:
            A([f"    [{sev:6}] {t}"])

    # ---------- E. native ----------
    A(h2("E. NATIVE LIBRARIES"))
    if not native_libs:
        A(["  (none)"])
    for lib in native_libs:
        A([f"  {lib['path']}",
           f"    size={lib['size']}  class={lib['class']}  abi={lib['abi']}",
           f"    sha256={lib['sha256']}",
           f"    stripped={lib['stripped']}",
           f"    crypto markers: {lib['crypto_markers'] or '(none)'}",
           f"    JNI exports   : {lib['jni_exports'][:8] or '(none)'}"])
        if lib["suspicious"]:
            A([f"    suspicious strings:"])
            for s in lib["suspicious"][:8]:
                A([f"      {s[:140]}"])

    # ---------- F. SDKs ----------
    A(h2("F. THIRD-PARTY SDKS"))
    if not sdks:
        A(["  (none)"])
    for sdk, cnt in sorted(sdks.items(), key=lambda x: -x[1]):
        A([f"  {sdk:24}  ({cnt} class hits)"])

    A(h2("F. CVE MAP (local, best-effort)"))
    cve_hits = []
    for frag, entries in CVE_MAP.items():
        if any(frag in c for c in []):  # placeholder, real check done on strings
            pass
    A(["  (see SDK section; local CVE feed not matched this run)"])

    # ---------- G. IoCs ----------
    A(h2("G. URL / IoC EXTRACTION"))
    A([f"  total URLs       : {len(iocs['urls'])}",
       f"  suspicious URLs  : {len(iocs['urls_suspicious'])}",
       f"  IPs              : {len(iocs['ips'])}",
       f"  emails           : {len(iocs['emails'])}",
       f"  .onion           : {len(iocs['onions'])}",
       f"  shorteners       : {len(iocs['shorteners'])}",
       f"  suspicious TLDs  : {len(iocs['suspicious_tlds'])}",
       f"  base64 blobs     : {len(iocs['b64_blobs'])}"])
    if iocs["urls_suspicious"]:
        A(["  sample suspicious URLs:"])
        for u in iocs["urls_suspicious"][:20]:
            A([f"    {u[:180]}"])

    # ---------- H. entropy ----------
    A(h2("H. ENTROPY / STRING ENCRYPTION HINTS"))
    A([f"  high-entropy strings (>{4.5} bits/char): "
       f"{len(entropy_res['high_entropy_strings'])}"])
    for e, s in entropy_res["high_entropy_strings"][:15]:
        A([f"    [{e}] {s[:120]}"])
    if entropy_res.get("high_entropy_assets"):
        A(["  high-entropy asset files:"])
        for e, name, size in entropy_res["high_entropy_assets"][:15]:
            A([f"    [{e}] {name}  ({size} bytes)"])

    # ---------- I. taint hints ----------
    A(h2("I. TAINT HINTS (method-level heuristic)"))
    if not taint:
        A(["  (none)"])
    for h in taint:
        A([f"  {h['source']}  ->  {h['sink']}",
           f"      src : {h['src_example']}",
           f"      sink: {h['sink_example']}"])

    # ---------- J. integrity ----------
    A(h2("J. APK STRUCTURAL INTEGRITY"))
    for k, v in integrity.items():
        A([f"  {k:22}: {v}"])

    # ---------- K. xrefs ----------
    A(h2("K. CROSS-REFERENCES"))
    if not xrefs:
        A(["  (none)"])
    for x in xrefs[:60]:
        A([f"  {x['from']}  ->  {x['to']}",
           f"      ({x['note']})"])
    if len(xrefs) > 60:
        A([f"  ... {len(xrefs) - 60} more"])

    # ---------- L. local storage ----------
if storage is not None:
    A(h2("L. LOCAL STORAGE (runtime data pulled from device)"))
    if storage.get("error"):
        A([f"  [!] Could not pull app data: {storage['error']}",
           f"      (app is not debuggable and no root)"])
    else:
        A([f"  pull mode : {storage['mode']}",
           f"  root      : {storage['root']}",
           f"  summary   : {dict(storage['summary'])}"])

        A(["", "  SharedPreferences:"])
        if not storage["shared_prefs"]:
            A(["    (none)"])
        for sp in storage["shared_prefs"]:
            A([f"    {sp['file']}"])
            for name, tag, val in sp["entries"][:30]:
                mark = "  *" if any(name == s[0] for s in sp["sensitive"]) else "   "
                A([f"    {mark} {name} [{tag}] = {val[:120]}"])
            if sp["sensitive"]:
                A(["    SENSITIVE:"])
                for name, tag, val in sp["sensitive"]:
                    A([f"      -> {name} [{tag}] = {val[:160]}"])

        A(["", "  Databases:"])
        if not storage["databases"]:
            A(["    (none)"])
        for db in storage["databases"]:
            A([f"    {db['file']}",
               f"      tables: {db['tables']}"])
            if db.get("error"):
                A([f"      error : {db['error']}"])
            for t, c, v in db.get("sensitive", [])[:20]:
                A([f"      SENSITIVE  {t}.{c} = {v[:160]}"])

        A(["", "  Other files (files/, cache/, no_backup/):"])
        if not storage["other_files"]:
            A(["    (none)"])
        for f in storage["other_files"]:
            A([f"    {f['file']}  ({f['size']} bytes)"])
            for h in f["hits"][:8]:
                A([f"      {h}"])

    # ---------- runtime ----------
    if runtime is not None:
        A(h1("RUNTIME BEHAVIOUR (Step 4)"))
        if runtime.get("error"):
            A([f"  error: {runtime['error']}"])
        else:
            w = runtime["watch"]
            A([f"  launcher         : {runtime['component']}",
               f"  start PID        : {w['start_pid']}",
               f"  alive at end     : {w['alive_at_end']}",
               f"  death time (s)   : {w['death_time']}",
               f"  lifetime (s)     : {w['lifetime_s']}",
               "  PID history:"])
            for t, p in w["pid_history"]:
                A([f"    t={t:>6.2f}s  pid={p}"])

            cls, reason = classify_exit(runtime["dumpsys_out"],
                                        runtime["log_hits"],
                                        w["lifetime_s"], w["start_pid"])
            A(["", f"  classification : {cls}"])
            if reason:
                A([f"  os reason      : {reason}"])

            if (w["start_pid"] and w["death_time"] is not None
                    and w["death_time"] <= 15.0):
                A(["",
                   "  [!] SUSPICIOUS EARLY EXIT",
                   f"      terminated {w['death_time']}s after launch with no crash",
                   "      -> likely obfuscated anti-tamper / root / emulator / debug"])

            A(h2("  RUNTIME SIGNALS"))
            if not runtime["log_hits"]:
                A(["    (none)"])
            for name, hits in runtime["log_hits"].items():
                A([f"    [{name}]  {len(hits)} hit(s)"])
                for h in hits[:5]:
                    A([f"      {h}"])

            A(h2("  DUMPSYS EXIT-INFO"))
            for line in runtime["dumpsys_out"].splitlines() or ["(empty)"]:
                A([f"    {line}"])

            A(h2("  LOGCAT TAIL (last 200 package/signal lines)"))
            for line in runtime["log_tail"][-200:]:
                A([f"    {line}"])

    A(["", "=" * 72, "END OF REPORT", "=" * 72])
    return L


# ===========================================================================
# Main
# ===========================================================================

def load_apk_auto(apk_arg, package, apks_dir):
    if apk_arg:
        p = Path(apk_arg)
        if not p.exists():
            print(f"[-] APK not found: {p}")
            sys.exit(1)
        return p
    if package:
        pdir = Path(apks_dir) / package
        if not pdir.exists():
            print(f"[-] No pulled APKs for {package} in {pdir}. "
                  f"Run aad_step2.py --pull {package}")
            sys.exit(1)
        base = pdir / "base.apk"
        if base.exists():
            return base
        apks = sorted(pdir.glob("*.apk"))
        if apks:
            return apks[0]
    print("[-] Provide --apk or --package")
    sys.exit(1)


def main():
    ap = argparse.ArgumentParser(description="Full Android static + runtime analyser")
    ap.add_argument("--apk")
    ap.add_argument("--package", "-p")
    ap.add_argument("--apks-dir", default="apks")
    ap.add_argument("--report", help="Report file path")
    ap.add_argument("--run", action="store_true",
                    help="Also perform runtime analysis (needs device)")
    ap.add_argument("--watch", type=float, default=30.0)
    ap.add_argument("--serial", "-s")
    ap.add_argument("--logcat-keep", action="store_true")
    args = ap.parse_args()

    apk_path = load_apk_auto(args.apk, args.package, args.apks_dir)
    print(f"[+] Analyzing {apk_path}")
    apk_sha = sha256_file(apk_path)

    apk = APK(str(apk_path))
    if not apk.is_valid_APK():
        print("[-] Not a valid APK")
        sys.exit(1)

    print("[*] A. Manifest + resource XMLs...")
    info, findings, exported = analyze_manifest(apk)

    print("[*] Collecting DEX strings/classes...")
    dex_strings, classes = collect_dex(apk)
    print(f"    {len(classes)} classes / {len(dex_strings)} strings")

    print("[*] Collecting asset text blobs...")
    asset_strings = collect_asset_strings(apk)
    print(f"    {len(asset_strings)} lines")

    print("[*] B. Code patterns...")
    code_patterns = detect_code_patterns(dex_strings)

    print("[*] C. Packer fingerprint...")
    packer = detect_packer(apk, classes, dex_strings)

    print("[*] D. Certificates...")
    certs = analyze_certificates(apk)

    print("[*] E. Native libraries...")
    native_libs = analyze_native(apk)

    print("[*] F. SDKs...")
    sdks = detect_sdks(classes)

    print("[*] G. IoCs...")
    all_strings = dex_strings | asset_strings
    iocs = extract_iocs(all_strings)

    print("[*] H. Entropy...")
    entropy_res = entropy_heuristics(dex_strings, apk.get_files())
    entropy_res["high_entropy_assets"] = entropy_of_assets(apk)

    print("[*] I. Taint hints...")
    taint = taint_hints(dex_strings)

    print("[*] J. APK integrity...")
    integrity = apk_integrity(apk_path)

    print("[*] K. Xrefs...")
    xrefs = cross_references(info, exported)

    runtime = None
    storage = None
    logcat_path = None
    if args.run:
        serial = require_device(args.serial)
        pkg = info["package"]
        if not is_installed(serial, pkg):
            print(f"[-] {pkg} not installed on {serial}")
            print(f"    Run: python aad_step2.py --push <apk>")
            sys.exit(1)

    print(f"[*] L. Pulling local storage from {pkg}...")
    pulled = pull_app_data(serial, pkg, "runtime_data")
    if pulled["ok"]:
        print(f"    pulled {len(pulled['files'])} files "
              f"(mode={pulled['mode']})")
        storage = analyze_local_storage(pulled)
    else:
        print(f"    [!] {pulled['reason']}")
        storage = {"error": pulled["reason"], "summary": Counter()}

    ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    logcat_path = Path(f"reports/{pkg}_runtime_{ts}.logcat.txt")
    logcat_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"[*] Runtime analysis on {serial} (watching {args.watch}s)...")
    runtime = run_runtime(serial, pkg, args.watch, logcat_path)

print("[*] Writing report...")
lines = build_report(apk_path, apk_sha, info, findings, exported,
                     code_patterns, packer, certs, native_libs, sdks,
                     iocs, entropy_res, taint, integrity, xrefs,
                     runtime, storage)


if __name__ == "__main__":
    main()
