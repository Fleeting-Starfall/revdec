"""Risk scoring: turn one :class:`revdec.model.Report` into 0-100 + reasons.

The score is an aggregation of evidence the backends already produced; it does
not run any tool and never raises.  It is deterministic: the same report always
yields the same score, band, reasons and counts (pure function of the report
contents).

Model
-----
1. **Findings**: every finding level has a weight (``info`` 0.2, ``notice`` 1,
   ``warn`` 3, ``risk`` 8); each level's contribution is capped so a wall of
   notices cannot mask a real risk finding, and the total finding part is
   capped at 50.
2. **Modifiers**: independent pieces of evidence that are not always turned
   into findings - weak hardening (ASLR/DEP/PIE/RELRO off), missing/ad-hoc code
   signature, dangerous entitlements/permissions, VM/packer presence, exported
   Android components and end-of-life third-party components (old OpenSSL /
   zlib / Python / Node / Electron).
3. ``0-24`` -> ``low``, ``25-49`` -> ``medium``, ``50-74`` -> ``high``,
   ``75+`` -> ``critical``.

Result (``rep.tool_results["risk"]``)::

    {"score": int, "band": "low|medium|high|critical",
     "reasons": [top <= 8 strings], "counts": {level: n}}
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

LEVEL_WEIGHTS = {"info": 0.2, "notice": 1.0, "warn": 3.0, "risk": 8.0}
LEVEL_CAPS = {"info": 4.0, "notice": 12.0, "warn": 24.0, "risk": 40.0}
FINDINGS_CAP = 50.0
MAX_REASONS = 8

BANDS = ((75, "critical"), (50, "high"), (25, "medium"), (0, "low"))

#: packer/protector markers that are *not* benign installer formats
PROTECTOR_MARKERS = {
    "upx": "UPX packer", "aspack": "ASPack packer", "themida": "Themida",
    "vmprotect": "VMProtect", "enigma": "Enigma", "mpress": "MPRESS",
    "confuserex": "ConfuserEx", ".net reactor": ".NET Reactor",
    "dotfuscator": "Dotfuscator", "eazfuscator": "Eazfuscator",
    "smartassembly": "SmartAssembly", "pklite": "PKLITE",
    "winlicense": "WinLicense", "codevirtualizer": "CodeVirtualizer",
}
#: installer/archive markers that should NOT count as "packed"
BENIGN_MARKERS = ("nsis", "inno setup", "installshield", "pyinstaller",
                  "py2exe")

#: entitlement -> (weight, reason) for macOS code signatures
ENTITLEMENT_RISKS: Dict[str, Tuple[float, str]] = {
    "com.apple.security.get-task-allow": (12.0, "debuggable entitlement "
                                                "(get-task-allow)"),
    "com.apple.security.cs.debugger": (8.0, "debugger entitlement"),
    "com.apple.security.cs.disable-library-validation":
        (6.0, "library validation disabled"),
    "com.apple.security.cs.allow-unsigned-executable-memory":
        (5.0, "unsigned executable memory allowed"),
    "com.apple.security.cs.allow-jit": (4.0, "JIT entitlement"),
    "com.apple.security.cs.disable-executable-page-protection":
        (5.0, "executable page protection disabled"),
    "com.apple.security.cs.allow-dyld-environment-variables":
        (6.0, "DYLD environment variables allowed"),
    "com.apple.security.device.camera": (2.0, "camera access"),
    "com.apple.security.device.audio-input": (2.0, "microphone access"),
    "com.apple.security.network.server": (2.0, "inbound network server"),
    "com.apple.security.automation.apple-events":
        (3.0, "Apple-events automation"),
}

#: Android permission -> weight
ANDROID_PERMISSION_RISKS: Dict[str, float] = {
    "android.permission.REQUEST_INSTALL_PACKAGES": 3.0,
    "android.permission.SYSTEM_ALERT_WINDOW": 2.0,
    "android.permission.READ_SMS": 3.0,
    "android.permission.RECEIVE_SMS": 2.0,
    "android.permission.ACCESS_FINE_LOCATION": 2.0,
    "android.permission.RECORD_AUDIO": 2.0,
    "android.permission.CAMERA": 2.0,
    "android.permission.READ_CONTACTS": 2.0,
    "android.permission.READ_PHONE_STATE": 2.0,
    "android.permission.WRITE_EXTERNAL_STORAGE": 1.0,
}

_VER_RE = re.compile(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _get(obj: Any, name: str, default: Any = None) -> Any:
    try:
        return getattr(obj, name, default)
    except Exception:
        return default


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    if isinstance(value, (list, tuple)):
        return list(value)
    return []


def _version_tuple(version: str) -> Optional[Tuple[int, ...]]:
    if not version:
        return None
    match = _VER_RE.search(str(version))
    if not match:
        return None
    try:
        return tuple(int(part) for part in match.groups() if part is not None)
    except (TypeError, ValueError):
        return None


def _below(version: str, major: int, minor: int = 0) -> bool:
    """True when ``version`` parses and is older than major.minor."""
    parts = _version_tuple(version)
    if not parts:
        return False
    return (parts[0], parts[1] if len(parts) > 1 else 0) < (major, minor)


def _severity(finding: Any) -> str:
    level = str(_get(finding, "level", "") or "").lower()
    return level if level in LEVEL_WEIGHTS else "info"


# ---------------------------------------------------------------------------
# modifiers
# ---------------------------------------------------------------------------
def _hardening_modifiers(rep: Any, add) -> None:
    security = _dict(_dict(_get(rep, "tool_results")).get("security"))
    if security:
        if security.get("aslr") is False:
            add(6.0, "ASLR disabled")
        if security.get("dep") is False:
            add(6.0, "DEP/NX disabled")
        if security.get("nx_stack") is False:
            add(6.0, "executable stack (NX off)")
        if security.get("pie") is False:
            add(5.0, "no PIE (fixed load address)")
        if security.get("relro") is False:
            add(3.0, "no RELRO")
    macho = _dict(_dict(_get(rep, "tool_results")).get("macho"))
    signature = _dict(macho.get("code_signature"))
    if _get(rep, "format") == "macho" and signature:
        if not signature.get("present"):
            add(10.0, "unsigned Mach-O binary (no code signature)")
        else:
            if not signature.get("hardened_runtime"):
                add(3.0, "code signature without hardened runtime")
            if signature.get("get_task_allow"):
                add(12.0, "Mach-O signed with get-task-allow (debuggable)")
    strings = _dict(_dict(_get(rep, "tool_results")).get("security"))
    if _get(rep, "format") == "macho" and strings.get("code_signature") is False:
        add(10.0, "unsigned Mach-O binary (no LC_CODE_SIGNATURE)")


def _signing_modifiers(rep: Any, add) -> None:
    bundle = _dict(_dict(_get(rep, "tool_results")).get("bundle"))
    signing = _dict(bundle.get("signing"))
    if signing:
        if signing.get("unsigned"):
            add(12.0, "unsigned app bundle (no code signature)")
        elif signing.get("adhoc"):
            add(8.0, "ad-hoc signed app bundle (no certificate chain)")
        else:
            if signing.get("signed") and not signing.get("hardened_runtime"):
                add(3.0, "app bundle without hardened runtime")
            if signing.get("notarization") == "not_stapled":
                add(2.0, "app bundle notarization ticket not stapled")
        if signing.get("get_task_allow_flag"):
            add(12.0, "signed with get-task-allow (debuggable)")
    entitlements = _dict(bundle.get("entitlements")) or \
        _dict(_dict(_get(rep, "tool_results")).get("entitlements"))
    for key, (weight, label) in ENTITLEMENT_RISKS.items():
        if key not in entitlements:
            continue
        value = entitlements.get(key)
        if isinstance(value, str) and value.lower() in ("false", "0", ""):
            continue
        if value is None:
            continue
        add(weight, label)
    if _get(rep, "format") == "bundle" and \
            "com.apple.security.app-sandbox" not in entitlements:
        add(2.0, "app bundle not sandboxed")


def _android_modifiers(rep: Any, add) -> None:
    apk = _dict(_dict(_get(rep, "tool_results")).get("apk"))
    manifest = _dict(apk.get("manifest"))
    if not manifest:
        return
    if manifest.get("debuggable"):
        add(35.0, "debuggable Android application")
    try:
        target_sdk = int(manifest.get("target_sdk") or 0)
    except (TypeError, ValueError):
        target_sdk = 0
    if target_sdk and target_sdk < 30:
        add(5.0, f"old Android targetSdk {target_sdk}")
    try:
        min_sdk = int(manifest.get("min_sdk") or 0)
    except (TypeError, ValueError):
        min_sdk = 0
    if min_sdk and min_sdk < 21:
        add(3.0, f"old Android minSdk {min_sdk}")
    zip_info = _dict(apk.get("zip"))
    if zip_info:
        if not zip_info.get("signature_files") and \
                not zip_info.get("signing_block"):
            add(10.0, "unsigned APK")
        elif not zip_info.get("signing_block"):
            add(4.0, "APK has only a v1 (JAR) signature, no v2/v3 block")
    if manifest.get("allow_backup") is True or \
            "allowBackup=\"true\"" in str(manifest.get("raw") or ""):
        add(2.0, "Android allowBackup enabled")
    if manifest.get("cleartext") is True or \
            manifest.get("uses_cleartext_traffic") is True:
        add(2.0, "Android cleartext traffic allowed")
    exported = int(manifest.get("exported_count") or 0)
    if exported:
        add(min(6.0, 2.0 * exported),
            f"{exported} exported Android component(s)")
    permissions = [str(p) for p in _list(manifest.get("permissions"))]
    seen = set()
    for permission in permissions:
        weight = ANDROID_PERMISSION_RISKS.get(permission)
        if weight and permission not in seen:
            seen.add(permission)
            add(weight, f"Android permission {permission.rsplit('.', 1)[-1]}")


def _packer_modifiers(rep: Any, add) -> None:
    packed = [str(p) for p in _list(_get(rep, "packed"))]
    markers: List[str] = []
    for marker in packed:
        low = marker.lower()
        if any(benign in low for benign in BENIGN_MARKERS):
            continue
        for name, label in PROTECTOR_MARKERS.items():
            if name in low and label not in markers:
                markers.append(label)
    if markers:
        add(6.0, "packed/protected: " + ", ".join(markers[:3]))
    vm = _dict(_dict(_get(rep, "tool_results")).get("vm_shell"))
    if vm.get("detected") or _list(vm.get("protections")):
        products = [str(_dict(item).get("product") or "")
                    for item in _list(vm.get("protections"))]
        label = ", ".join(name for name in products if name)[:80]
        add(8.0, "VM-based protector detected" +
            (f": {label}" if label else ""))


def _component_modifiers(rep: Any, add) -> None:
    block = _dict(_dict(_get(rep, "tool_results")).get("components"))
    for item in _list(block.get("components")):
        item = _dict(item)
        name = str(item.get("name") or "")
        version = str(item.get("version") or "")
        low = name.lower()
        if low == "openssl":
            if version.startswith("1.0.2"):
                add(12.0, f"end-of-life OpenSSL {version} (many CVEs)")
            elif version.startswith("1.1.1"):
                add(8.0, f"end-of-life OpenSSL {version} (EOL 2023)")
            elif _below(version, 3, 0):
                add(4.0, f"old OpenSSL {version}")
        elif low == "zlib":
            if _below(version, 1, 2) or version.startswith(("1.2.0", "1.2.1")):
                add(6.0, f"old zlib {version} (pre-1.2.12, CVE-2018-25032)")
            elif version.startswith("1.2.11"):
                add(6.0, f"old zlib {version} (CVE-2018-25032)")
        elif low == "python":
            if _below(version, 3, 9):
                add(6.0, f"end-of-life Python {version}")
            elif _below(version, 3, 10):
                add(3.0, f"old Python {version}")
        elif low == "node.js":
            if _below(version, 18):
                add(4.0, f"end-of-life Node.js {version}")
            elif _below(version, 20):
                add(2.0, f"old Node.js {version}")
        elif low == "electron":
            if _below(version, 28):
                add(3.0, f"old Electron {version}")
        elif low == "libssh2":
            if _below(version, 1, 10):
                add(3.0, f"old libssh2 {version}")


def _finding_keyword_modifiers(rep: Any, add) -> None:
    for finding in _list(_get(rep, "findings")):
        title = str(_get(finding, "title", "") or "").lower()
        if "suspicious api" in title or "anti-debug" in title or \
                "antidebug" in title:
            add(3.0, "suspicious API usage reported")
            return
        if "network indicators" in title or "c2" in title:
            add(1.0, "network indicators reported")
            return


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------
def _band_for(score: int) -> str:
    for threshold, name in BANDS:
        if score >= threshold:
            return name
    return "low"


def _score(rep: Any) -> Dict[str, Any]:
    counts = {"info": 0, "notice": 0, "warn": 0, "risk": 0}
    for finding in _list(_get(rep, "findings")):
        counts[_severity(finding)] += 1

    reasons: List[Tuple[float, str]] = []

    def add(weight: float, text: str) -> None:
        try:
            weight = float(weight)
        except (TypeError, ValueError):
            return
        if weight <= 0 or not text:
            return
        reasons.append((weight, str(text)[:160]))

    # ---- 1. findings levels -------------------------------------------------
    finding_score = 0.0
    for level in ("risk", "warn", "notice", "info"):
        count = counts[level]
        if not count:
            continue
        contribution = min(LEVEL_CAPS[level], count * LEVEL_WEIGHTS[level])
        finding_score += contribution
        add(contribution, f"{count} {level} finding(s)")
    finding_score = min(FINDINGS_CAP, finding_score)

    # ---- 2. modifiers -------------------------------------------------------
    _hardening_modifiers(rep, add)
    _signing_modifiers(rep, add)
    _android_modifiers(rep, add)
    _packer_modifiers(rep, add)
    _component_modifiers(rep, add)
    _finding_keyword_modifiers(rep, add)

    # the findings part is capped as a whole and counted exactly once; the
    # remaining entries in ``reasons`` are the independent modifiers.
    modifier_total = sum(weight for weight, text in reasons
                         if not text.endswith("finding(s)"))
    score = int(round(min(100.0, finding_score + modifier_total)))
    score = max(0, min(100, score))
    band = _band_for(score)

    ordered = sorted(reasons, key=lambda item: (-item[0], item[1]))
    seen = set()
    top: List[str] = []
    for _weight, text in ordered:
        if text in seen:
            continue
        seen.add(text)
        top.append(text)
        if len(top) >= MAX_REASONS:
            break
    return {"score": score, "band": band, "reasons": top,
            "counts": counts}


def score_report(rep: Any) -> Dict[str, Any]:
    """Score one report (0-100).  Pure, deterministic, never raises."""
    try:
        return _score(rep)
    except Exception:  # pragma: no cover - defensive: risk must never break
        return {"score": 0, "band": "low", "reasons": [],
                "counts": {"info": 0, "notice": 0, "warn": 0, "risk": 0}}
