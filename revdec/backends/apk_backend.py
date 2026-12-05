"""APK / JAR / DEX container backend.

Unpacks the archive layout of an Android package (manifest, dex, native
libraries, assets, signatures), decompiles Dalvik bytecode to Java with
``jadx``, decodes resources + a human-readable ``AndroidManifest.xml`` with
``apktool`` and recurses into the native ``.so`` payloads.  When neither
external tool is usable it falls back to ``androguard`` so a manifest summary
is still produced.

Everything is best-effort: a broken APK or a missing tool only records an
error, it never aborts the pipeline.
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import zipfile
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from ..model import Report
from ..util import human_size
from .base import STAGE_CONTAINER, Backend, Context

ANDROID_NS = "http://schemas.android.com/apk/res/android"
A = "{%s}" % ANDROID_NS

# caps: keep a hostile/oversized package from eating the whole run
MAX_FILES = 4000                      # extracted files per container
MAX_ENTRY_BYTES = 200 * 1024 * 1024   # never extract single files larger than this
MAX_EXTRACT_BYTES = 512 * 1024 * 1024  # total bytes we are willing to unpack
MAX_SO_CHILDREN = 4
MAX_DEX_SAVED = 8
MAX_LIST_LINES = 4000
MAX_MANIFEST_BYTES = 32 * 1024 * 1024

COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")

# Permissions Android flags as "dangerous" (runtime prompt / personal data).
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.RECEIVE_MMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.ACCESS_MEDIA_LOCATION",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.BODY_SENSORS",
    "android.permission.BODY_SENSORS_BACKGROUND",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.USE_BIOMETRIC",
    "android.permission.USE_FINGERPRINT",
    "android.permission.ACCEPT_HANDLES",
}

# Sensitive-but-not-"dangerous" capabilities worth surfacing in a report.
SENSITIVE_PERMISSIONS = {
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.PACKAGE_USAGE_STATS",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.WRITE_SETTINGS",
    "android.permission.WRITE_SECURE_SETTINGS",
    "android.permission.MOUNT_UNMOUNT_FILESYSTEMS",
    "android.permission.READ_LOGS",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "android.permission.FOREGROUND_SERVICE",
}

NOTABLE_CLASS_RE = re.compile(
    r"(main|application|activity|service|receiver|provider|manager|client|"
    r"network|network|http|socket|webview|loader|native|login|auth|token|"
    r"crypt|cipher|key|proxy|vpn|root|shell|exec|inject|hook|plugin)",
    re.I,
)


_JAVA_PACKAGE_RE = re.compile(r"^\s*package\s+([\w.]+)\s*;")
_JAVA_TYPE_RE = re.compile(
    r"^\s*(?:(?:public|protected|private|abstract|final|static)\s+)*"
    r"(class|interface|enum|record)\s+(\w+)"
    r"(?:\s+extends\s+([\w.<>, ?]{1,120}?))?"
    r"(?:\s+implements\s+([\w.<>, ?]{1,160}?))?\s*\{?\s*$")
_JAVA_METHOD_RE = re.compile(
    r"^\s{4}(?:(?:public|protected|private|static|final|synchronized|native|"
    r"abstract|default|strictfp)\s+)*"
    r"(?:[\w<>\[\].,$?]+\s+)?(\w+)\s*\(([^)]*)\)\s*"
    r"(?:throws [\w., ]+)?\s*[{;]")

_JAVA_FIELD_RE = re.compile(
    r"^\s{4}(?:(?:public|protected|private|static|final|volatile|transient)\s+)*"
    r"[\w<>\[\].,$?]+\s+(\w+)\s*(?:=[^;]*)?;\s*$")
_SMALI_CLASS_RE = re.compile(r"^\.class\s+.*?(L[\w/$]+;)\s*$")
_SMALI_SUPER_RE = re.compile(r"^\.super\s+(L[\w/$]+;)\s*$")
_SMALI_IMPLEMENTS_RE = re.compile(r"^\.implements\s+(L[\w/$]+;)\s*$")
_SMALI_FIELD_RE = re.compile(r"^\.field\s+.*?([\w$]+):(\S+)\s*$")
_SMALI_METHOD_RE = re.compile(
    r"^\.method\s+.*?([\w$<>]+)\(([^)]*)\)(\S*)\s*$")


def _dump_java_classes(files: List[str], outdir: str,
                       max_classes: int = 4000) -> Tuple[str, List[str]]:
    """Build a class-dump style listing from jadx's decompiled Java sources."""
    entries: List[Dict[str, str]] = []
    for full in files[:max_classes]:
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(512_000)
        except OSError:
            continue
        package = ""
        kind = name = extends = implements = ""
        for line in text.splitlines():
            if not package:
                match = _JAVA_PACKAGE_RE.match(line)
                if match:
                    package = match.group(1)
                    continue
            match = _JAVA_TYPE_RE.match(line)
            if match and not name:
                kind = match.group(1)
                name = match.group(2)
                extends = (match.group(3) or "").strip()
                implements = (match.group(4) or "").strip()
                break
        if not name:
            continue
        methods: List[str] = []
        for line in text.splitlines():
            match = _JAVA_METHOD_RE.match(line)
            if not match:
                continue
            method = f"{match.group(1)}({match.group(2).strip()})"
            if len(methods) < 200 and method not in methods:
                methods.append(method)
        fields: List[str] = []
        for line in text.splitlines():
            match = _JAVA_FIELD_RE.match(line)
            if not match:
                continue
            name_part = match.group(1)
            prefix = line.strip()[: line.strip().rfind(name_part)].strip()
            if prefix and "(" not in prefix:
                fields.append(f"{prefix} {name_part}".strip())
        entries.append({"package": package, "kind": kind, "name": name,
                        "extends": extends, "implements": implements,
                        "methods": methods, "fields": fields[:200]})
    entries.sort(key=lambda item: (item["package"], item["name"]))
    lines = [f"// revdec Java classes: {os.path.basename(outdir)}",
             f"// classes: {len(entries)}", ""]
    current = None
    for item in entries:
        package = item["package"]
        if package != current:
            if current is not None:
                lines.append("}")
                lines.append("")
            lines.append(f"package {package or '(default)'} {{")
            current = package
        bases = []
        if item["extends"]:
            bases.append("extends " + item["extends"])
        if item["implements"]:
            bases.append("implements " + item["implements"])
        header = f"  {item['kind']} {item['name']}"
        if bases:
            header += " " + " ".join(bases)
        lines.append(header + " {")
        for field in item.get("fields") or []:
            lines.append(f"    {field};")
        for method in item["methods"]:
            lines.append(f"    {method};")
        lines.append("  }")
        lines.append("")
        if sum(len(x) + 1 for x in lines) > 2_000_000:
            lines.append("// … truncated")
            break
    if current is not None:
        lines.append("}")
    samples = [f"{item['package']}.{item['name']}" if item["package"]
               else item["name"] for item in entries[:40]]
    return "\n".join(lines), samples


def _smali_descriptor(value: str) -> str:
    text = (value or "").strip()
    if text.startswith("L") and text.endswith(";"):
        text = text[1:-1]
    return text.replace("/", ".")


_SMALI_PRIMITIVES = {
    "V": "void", "Z": "boolean", "B": "byte", "C": "char", "S": "short",
    "I": "int", "J": "long", "F": "float", "D": "double",
}


def _smali_type(descriptor: str) -> str:
    text = (descriptor or "").strip()
    if not text:
        return "void"
    if text.startswith("["):
        dims = len(text) - len(text.lstrip("["))
        return _smali_type(text.lstrip("[")) + "[]" * dims
    if text.startswith("L") and text.endswith(";"):
        return text[1:-1].replace("/", ".")
    return _SMALI_PRIMITIVES.get(text, text)


def _smali_method(name: str, args: str, ret: str) -> str:
    params: List[str] = []
    pos = 0
    while pos < len(args):
        start = pos
        while pos < len(args) and args[pos] == "[":
            pos += 1
        if pos < len(args) and args[pos] == "L":
            end = args.find(";", pos)
            pos = (end + 1) if end >= 0 else len(args)
        else:
            pos += 1
        params.append(_smali_type(args[start:pos]))
    return f"{_smali_type(ret)} {name}({', '.join(params)})"


def _dump_smali_classes(apktool_outdir: str,
                        max_classes: int = 4000) -> Tuple[str, List[str]]:
    """class-dump style listing from apktool's smali output (jadx fallback)."""
    entries: List[Dict[str, Any]] = []
    roots = [name for name in os.listdir(apktool_outdir)
             if name.startswith("smali") and
             os.path.isdir(os.path.join(apktool_outdir, name))] \
        if os.path.isdir(apktool_outdir) else []
    for root_name in sorted(roots):
        root = os.path.join(apktool_outdir, root_name)
        for dirpath, _dirs, filenames in os.walk(root):
            for filename in filenames:
                if not filename.endswith(".smali") or len(entries) >= max_classes:
                    continue
                path = os.path.join(dirpath, filename)
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as fh:
                        text = fh.read(256_000)
                except OSError:
                    continue
                class_name = ""
                super_name = ""
                interfaces: List[str] = []
                fields: List[str] = []
                methods: List[str] = []
                for line in text.splitlines():
                    match = _SMALI_CLASS_RE.match(line)
                    if match:
                        class_name = _smali_descriptor(match.group(1))
                        continue
                    match = _SMALI_SUPER_RE.match(line)
                    if match:
                        super_name = _smali_descriptor(match.group(1))
                        continue
                    match = _SMALI_IMPLEMENTS_RE.match(line)
                    if match:
                        interfaces.append(_smali_descriptor(match.group(1)))
                        continue
                    match = _SMALI_FIELD_RE.match(line)
                    if match:
                        fields.append(f"{_smali_type(match.group(2))} "
                                      f"{match.group(1)}")
                        continue
                    match = _SMALI_METHOD_RE.match(line)
                    if match:
                        methods.append(_smali_method(
                            match.group(1), match.group(2), match.group(3)))
                if not class_name:
                    continue
                namespace, _, simple = class_name.rpartition(".")
                entries.append({"package": namespace, "name": simple,
                                "kind": "class", "extends": super_name,
                                "implements": ", ".join(interfaces),
                                "methods": methods[:400],
                                "fields": fields[:300]})
    entries.sort(key=lambda item: (item["package"], item["name"]))
    lines = [f"// revdec Java classes (smali): {os.path.basename(apktool_outdir)}",
             f"// classes: {len(entries)}", ""]
    current = None
    for item in entries:
        if item["package"] != current:
            if current is not None:
                lines.append("}")
                lines.append("")
            lines.append(f"package {item['package'] or '(default)'} {{")
            current = item["package"]
        bases = []
        if item["extends"]:
            bases.append("extends " + item["extends"])
        if item["implements"]:
            bases.append("implements " + item["implements"])
        header = f"  {item['kind']} {item['name']}"
        if bases:
            header += " " + " ".join(bases)
        lines.append(header + " {")
        for field in item["fields"]:
            lines.append(f"    {field};")
        for method in item["methods"]:
            lines.append(f"    {method};")
        lines.append("  }")
        lines.append("")
        if sum(len(x) + 1 for x in lines) > 2_000_000:
            lines.append("// … truncated")
            break
    if current is not None:
        lines.append("}")
    samples = [f"{item['package']}.{item['name']}" if item["package"]
               else item["name"] for item in entries[:40]]
    return "\n".join(lines), samples


class ApkBackend(Backend):
    """APK/JAR/DEX extractor + Java decompiler backend."""

    name = "apk"
    stage = STAGE_CONTAINER
    priority = 10
    description = ("APK/JAR/DEX: zip layout, jadx Java sources, apktool "
                   "manifest/resources, native .so recursion")

    # ------------------------------------------------------------------ support
    def supports(self, rep: Report) -> bool:
        if rep.format == "dex":
            return True
        if rep.format == "javaclass":
            return os.path.isfile(rep.path)
        if rep.format in ("apk", "jar"):
            return os.path.isfile(rep.path)
        if rep.format == "zip":
            return _zip_has_android(rep.path)
        return False

    # --------------------------------------------------------------------- apply
    def apply(self, rep: Report, ctx: Context) -> None:
        path = rep.path
        if os.path.isdir(path):
            return
        try:
            if rep.format == "dex":
                self._apply_dex(rep, ctx)
            elif rep.format == "javaclass":
                self._apply_javaclass(rep, ctx)
            else:
                self._apply_zip(rep, ctx)
        except Exception as exc:  # never raise into the pipeline
            rep.error(self.name, f"{type(exc).__name__}: {exc}")

    # ---------------------------------------------------------------- dex-only
    def _apply_dex(self, rep: Report, ctx: Context) -> None:
        result = {"dex": {}, "jadx": {}}
        rep.tool_results["apk"] = result
        try:
            with open(rep.path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            rep.error(self.name, f"read failed: {exc}")
            return
        info = _dex_header(data)
        result["dex"] = info
        saved = ctx.save_bytes("classes.dex", data)
        rep.add_artifact("dex", saved, self.name, f"{len(data)} bytes")
        rep.tool_results["apk"]["java_classes"] = 0
        if info:
            rep.add_finding(
                "info", f"DEX {info.get('version', '')} bytecode",
                f"{info.get('classes', 0)} classes, {info.get('methods', 0)} "
                f"methods, {info.get('strings', 0)} strings", self.name)
        self._run_jadx(rep, ctx, result)

    # ------------------------------------------------------- single .class
    def _apply_javaclass(self, rep: Report, ctx: Context) -> None:
        result: Dict[str, Any] = {"javaclass": {}, "jadx": {}}
        rep.tool_results["apk"] = result
        rep.tool_results["apk"]["java_classes"] = 0
        try:
            with open(rep.path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            rep.error(self.name, f"read failed: {exc}")
            return
        info: Dict[str, Any] = {"size": len(data)}
        if data[:4] == b"\xca\xfe\xba\xbe" and len(data) >= 8:
            info["minor"] = struct.unpack_from(">H", data, 4)[0]
            info["major"] = struct.unpack_from(">H", data, 6)[0]
            info["java_version"] = _classjava_version(info["major"])
        result["javaclass"] = info
        if info.get("major"):
            rep.add_finding(
                "info", f"Java class v{info.get('major')}"
                        f" ({info.get('java_version') or '?'})",
                f"{info.get('size')} bytes, constant pool parsed by jadx",
                self.name)
        try:
            saved = ctx.save_bytes(os.path.basename(rep.path), data)
            rep.add_artifact("javaclass", saved, self.name,
                             f"Java class v{info.get('major', '?')}")
        except OSError as exc:
            rep.error(self.name, f"cannot save .class: {exc}")
        self._run_jadx(rep, ctx, result)
        java_classes = result.get("jadx", {}).get("java_classes") or 0
        result["javaclass"]["java_classes"] = java_classes
        if java_classes == 0 and not result.get("jadx", {}).get("available"):
            rep.add_finding("notice", "no Java decompiler available",
                            "install jadx to decompile .class files", self.name)
        # record the decompiled class name(s), jadx nests them under sources/
        jadx_out = result.get("jadx", {}).get("output") or ""
        if jadx_out and os.path.isdir(jadx_out):
            names = []
            for dirpath, _dirs, files in os.walk(jadx_out):
                for name in files:
                    if name.endswith(".java"):
                        rel = os.path.relpath(os.path.join(dirpath, name),
                                              jadx_out)
                        names.append(rel.replace("\\", "/"))
            result["javaclass"]["decompiled"] = names[:10]

    # --------------------------------------------------------------- zip/APK
    def _apply_zip(self, rep: Report, ctx: Context) -> None:
        result: Dict[str, Any] = {"zip": {}, "jadx": {}, "apktool": {},
                                  "manifest": {}, "androguard": {}}
        rep.tool_results["apk"] = result
        rep.tool_results["apk"]["java_classes"] = 0

        try:
            zf = zipfile.ZipFile(rep.path)
        except (zipfile.BadZipFile, OSError) as exc:
            rep.error(self.name, f"zip open failed: {exc}")
            return

        saved_paths: Dict[str, str] = {}
        manifest_binary: Optional[bytes] = None
        with zf:
            infos = zf.infolist()
            names = [i.filename for i in infos]
            lower = [n.lower() for n in names]
            total_uncompressed = sum(i.file_size for i in infos)
            manifest_name = next(
                (i.filename for i in infos
                 if i.filename.lower().endswith("androidmanifest.xml")), "")
            dex_infos = [i for i in infos
                         if re.match(r"(?i)^classes\d*\.dex$", i.filename)]
            so_infos = [i for i in infos
                        if i.filename.lower().endswith(".so")
                        and "/lib/" in "/" + i.filename.lower()]
            asset_infos = [i for i in infos if i.filename.lower().startswith("assets/")]
            res_infos = [i for i in infos if i.filename.lower().startswith("res/")]
            sig_names = [i.filename for i in infos
                         if i.filename.upper().startswith("META-INF/")
                         and i.filename.upper().endswith((".RSA", ".DSA", ".EC"))]
            abi: Dict[str, List[str]] = {}
            for info in so_infos:
                parts = info.filename.replace("\\", "/").split("/")
                if len(parts) >= 3 and parts[0] == "lib":
                    abi.setdefault(parts[1], []).append("/".join(parts[2:]))

            result["zip"] = {
                "entries": len(infos),
                "uncompressed_size": total_uncompressed,
                "manifest": manifest_name,
                "dex_files": [i.filename for i in dex_infos],
                "native_libs": [i.filename for i in so_infos],
                "native_abis": {k: len(v) for k, v in abi.items()},
                "assets": len(asset_infos),
                "assets_bytes": sum(i.file_size for i in asset_infos),
                "res_files": len(res_infos),
                "signature_files": sig_names,
                "signing_block": _has_apk_signing_block(rep.path),
                "has_manifest": bool(manifest_name),
            }
            if total_uncompressed:
                rep.tool_results["apk"]["zip"]["uncompressed_human"] = human_size(
                    total_uncompressed)

            # ---- raw AndroidManifest.xml (binary XML) -----------------------
            if manifest_name:
                try:
                    info = zf.getinfo(manifest_name)
                    if info.file_size <= MAX_MANIFEST_BYTES:
                        manifest_binary = zf.read(manifest_name)
                        saved = ctx.save_bytes("AndroidManifest.xml",
                                               manifest_binary)
                        rep.add_artifact("android-manifest-binary", saved,
                                         self.name, "binary XML from zip")
                        saved_paths["manifest"] = saved
                except (KeyError, OSError, zipfile.BadZipFile) as exc:
                    rep.error(self.name, f"manifest read failed: {exc}")

            # ---- dex files --------------------------------------------------
            extracted = 0
            extracted_bytes = 0
            dex_saved: List[str] = []
            for info in dex_infos[:MAX_DEX_SAVED]:
                if extracted >= MAX_FILES or info.file_size > MAX_ENTRY_BYTES:
                    continue
                if extracted_bytes + info.file_size > MAX_EXTRACT_BYTES:
                    break
                try:
                    payload = zf.read(info)
                except (KeyError, OSError, zipfile.BadZipFile) as exc:
                    rep.error(self.name, f"dex read failed: {exc}")
                    continue
                saved = ctx.save_bytes(os.path.basename(info.filename), payload)
                rep.add_artifact("dex", saved, self.name,
                                 f"{len(payload)} bytes")
                dex_saved.append(saved)
                extracted += 1
                extracted_bytes += len(payload)
            result["zip"]["dex_extracted"] = len(dex_saved)

            # ---- native libraries ------------------------------------------
            so_saved: List[str] = []
            for info in so_infos:
                if len(so_saved) >= MAX_SO_CHILDREN + 4:
                    break
                if extracted >= MAX_FILES or info.file_size > MAX_ENTRY_BYTES:
                    continue
                if extracted_bytes + info.file_size > MAX_EXTRACT_BYTES:
                    break
                try:
                    payload = zf.read(info)
                except (KeyError, OSError, zipfile.BadZipFile) as exc:
                    rep.error(self.name, f".so read failed: {exc}")
                    continue
                flat = info.filename.replace("/", "_")
                saved = ctx.save_bytes(flat, payload)
                rep.add_artifact("native-lib", saved, self.name,
                                 info.filename)
                so_saved.append(saved)
                extracted += 1
                extracted_bytes += len(payload)
                if info.filename not in rep.libraries:
                    rep.libraries.append(info.filename)
            result["zip"]["native_extracted"] = len(so_saved)

            # ---- listing-only content --------------------------------------
            if asset_infos:
                listing = "\n".join(i.filename for i in asset_infos)
                path = ctx.save_text("apk_assets.txt", _cap_listing(listing))
                rep.add_artifact("apk-assets-list", path, self.name,
                                 f"{len(asset_infos)} asset entries")
            if res_infos:
                listing = "\n".join(i.filename for i in res_infos)
                path = ctx.save_text("apk_res.txt", _cap_listing(listing))
                rep.add_artifact("apk-res-list", path, self.name,
                                 f"{len(res_infos)} resource entries")
                for info in res_infos[:200]:
                    rep.resources.append(_resource_from_zip(info))
            if sig_names:
                listing = "\n".join(sig_names)
                path = ctx.save_text("apk_signatures.txt", listing)
                rep.add_artifact("apk-signatures", path, self.name,
                                 ", ".join(sig_names))

        if result["zip"]["signature_files"]:
            rep.add_finding(
                "info", f"APK v1 signature present",
                ", ".join(result["zip"]["signature_files"][:6]), self.name)
        if result["zip"]["native_libs"]:
            abis = result["zip"]["native_abis"]
            rep.add_finding(
                "info", "native libraries",
                f"{len(result['zip']['native_libs'])} .so files (ABIs: "
                f"{', '.join(sorted(abis))})", self.name)

        # ---- decompile / decode --------------------------------------------
        self._run_jadx(rep, ctx, result)
        self._run_apktool(rep, ctx, result)
        self._smali_fallback(rep, ctx, result)

        # manifest fallback: apktool missing/failed -> androguard on raw AXML
        if not result.get("manifest", {}).get("package"):
            self._fallback_manifest(rep, ctx, result, saved_paths.get("manifest"))

        # ---- recurse: native libs (and one dex as a last resort) -----------
        children = 0
        for saved in so_saved[:MAX_SO_CHILDREN]:
            if children >= 5:
                break
            child = ctx.analyze_child(saved, "native-lib")
            if child is not None:
                rep.children.append(child)
                children += 1
        result["zip"]["children_analyzed"] = children
        if rep.format == "dex" or (children == 0 and dex_saved
                                   and not result.get("jadx", {}).get(
                                       "java_classes")):
            child = ctx.analyze_child(dex_saved[0], "dex")
            if child is not None:
                rep.children.append(child)

    # ------------------------------------------------------------------ jadx
    def _run_jadx(self, rep: Report, ctx: Context, result: Dict[str, Any]) -> None:
        jadx = ctx.tc.get("jadx") if ctx.tc.has("jadx") else None
        block: Dict[str, Any] = result.setdefault("jadx", {})
        if jadx is None:
            block.update({"available": False, "java_classes": 0,
                          "reason": "jadx not installed"})
            return
        outdir = os.path.join(ctx.outdir, "jadx")
        if os.path.isdir(outdir):
            shutil.rmtree(outdir, ignore_errors=True)
        os.makedirs(outdir, exist_ok=True)
        # jadx insists on creating ~/Library/Application Support/... for its
        # config/cache; point it somewhere writable so sandboxed runs work.
        cfg_dir = os.path.join(ctx.outdir, "intermediate", "jadx-config")
        cache_dir = os.path.join(ctx.outdir, "intermediate", "jadx-cache")
        for path in (cfg_dir, cache_dir):
            os.makedirs(path, exist_ok=True)
        timeout = max(float(ctx.opts.timeout), 60.0)
        ctx.emit(f"jadx: decompiling {os.path.basename(rep.path)}")
        try:
            res = jadx.run("-d", outdir, "-j", "4", "--no-res",
                           "--no-debug-info", rep.path, timeout=timeout,
                           env={"JADX_CONFIG_DIR": cfg_dir,
                                "JADX_CACHE_DIR": cache_dir})
        except Exception as exc:  # defensive: Tool.run usually does not raise
            block.update({"available": True, "java_classes": 0,
                          "error": f"{type(exc).__name__}: {exc}"})
            rep.error(self.name, f"jadx failed: {exc}")
            return
        java_files: List[str] = []
        for dirpath, _dirs, filenames in os.walk(outdir):
            for name in filenames:
                if name.endswith(".java"):
                    java_files.append(os.path.join(dirpath, name))
        packages: Dict[str, int] = {}
        notable: List[str] = []
        for full in java_files:
            rel = os.path.relpath(full, outdir)
            parts = rel.replace("\\", "/").split("/")
            if parts and parts[0] == "sources":
                parts = parts[1:]
            if len(parts) > 1:
                pkg = ".".join(parts[:-1])
            else:
                pkg = "(default)"
            # jadx nests packages as directories; collapse to first 2 levels
            top = ".".join(parts[:2]) if len(parts) > 2 else pkg
            packages[top] = packages.get(top, 0) + 1
            stem = os.path.splitext(parts[-1])[0]
            if NOTABLE_CLASS_RE.search(stem) and len(notable) < 30:
                notable.append(pkg + "." + stem if pkg != "(default)" else stem)
        block.update({
            "available": True,
            "java_classes": len(java_files),
            "output": outdir,
            "packages": [p for p, _n in sorted(packages.items(),
                                               key=lambda kv: -kv[1])[:15]],
            "notable_classes": notable,
            "returncode": res.returncode,
        })
        if java_files:
            class_dump, class_samples = _dump_java_classes(java_files, outdir)
            if class_dump.strip():
                dump_path = ctx.save_text("java-classes.txt", class_dump)
                rep.add_artifact("java-classes", dump_path, self.name,
                                 f"{len(class_samples)} class samples / "
                                 f"{len(java_files)} java files")
                block["class_dump"] = dump_path
                block["class_samples"] = class_samples
            listing = "\n".join(os.path.relpath(p, outdir) for p in java_files)
            manifest_path = ctx.save_text("jadx_java_files.txt",
                                          _cap_listing(listing))
            rep.add_artifact("jadx-java-list", manifest_path, self.name,
                             f"{len(java_files)} java files")
            rep.tool_results["apk"]["java_classes"] = len(java_files)
            rep.add_finding(
                "info", f"{len(java_files)} Java classes decompiled",
                "jadx output: " + ", ".join(block["packages"][:6])
                + f" (out: {outdir})", self.name)
            if notable:
                rep.add_finding("info", "notable classes",
                                ", ".join(notable[:12]), self.name)
        else:
            stderr = (res.stderr or b"").decode("utf-8", "replace").strip()
            block["error"] = stderr[-1500:] or f"jadx rc={res.returncode}"
            rep.error(self.name,
                      f"jadx produced no java sources (rc={res.returncode})")
        if res.returncode not in (0, 1) and java_files:
            block["warning"] = (res.stderr or b"").decode(
                "utf-8", "replace").strip()[-1000:]

    # ---------------------------------------------------------------- smali
    def _smali_fallback(self, rep: Report, ctx: Context,
                        result: Dict[str, Any]) -> None:
        """jadx missing/failed: build the class listing from apktool smali."""
        jadx = result.get("jadx") or {}
        if jadx.get("class_dump"):
            return
        apktool = result.get("apktool") or {}
        outdir = str(apktool.get("output") or "")
        if not apktool.get("decoded") or not outdir or not os.path.isdir(outdir):
            return
        text, samples = _dump_smali_classes(outdir)
        if not text.strip() or not samples:
            return
        try:
            path = ctx.save_text("java-classes.txt", text)
        except OSError:
            return
        reason = str(jadx.get("reason") or jadx.get("error") or "jadx unavailable")
        rep.add_artifact("java-classes", path, self.name,
                         f"{len(samples)} smali classes ({reason})")
        jadx["class_dump"] = path
        jadx["class_samples"] = samples
        jadx["class_source"] = "smali"
        jadx["java_classes"] = len(samples)
        result["jadx"] = jadx
        result["java_classes"] = len(samples)
        rep.tool_results["apk"]["java_classes"] = len(samples)
        rep.add_finding("info", f"{len(samples)} Java 类（smali 兜底）",
                        f"jadx 不可用（{reason}），类清单由 apktool smali 生成",
                        self.name)

    # ---------------------------------------------------------------- apktool
    def _run_apktool(self, rep: Report, ctx: Context,
                     result: Dict[str, Any]) -> None:
        block: Dict[str, Any] = result.setdefault("apktool", {})
        if rep.format != "apk":
            block["decoded"] = False
            block["reason"] = f"format {rep.format} is not a real APK"
            return
        tool = ctx.tc.get("apktool")
        if not (tool and tool.available):
            block.update({"decoded": False, "reason": "apktool not installed"})
            return
        outdir = os.path.join(ctx.outdir, "apktool")
        if os.path.isdir(outdir):
            shutil.rmtree(outdir, ignore_errors=True)
        # apktool wants a writable framework directory (default is
        # ~/Library/apktool/framework, which a sandbox refuses).
        frame_dir = os.path.join(ctx.outdir, "intermediate", "apktool-framework")
        os.makedirs(frame_dir, exist_ok=True)
        timeout = max(float(ctx.opts.timeout), 60.0)
        ctx.emit(f"apktool: decoding {os.path.basename(rep.path)}")
        try:
            res = tool.run("d", "-f", "-p", frame_dir, "-o", outdir, rep.path,
                           timeout=timeout)
        except Exception as exc:  # defensive
            block.update({"decoded": False,
                          "error": f"{type(exc).__name__}: {exc}"})
            rep.error(self.name, f"apktool failed: {exc}")
            return
        decoded_manifest = os.path.join(outdir, "AndroidManifest.xml")
        block.update({
            "decoded": os.path.isfile(decoded_manifest),
            "output": outdir,
            "returncode": res.returncode,
        })
        if res.returncode != 0:
            block["error"] = (res.stderr or b"").decode(
                "utf-8", "replace").strip()[-1500:]
        if not os.path.isfile(decoded_manifest):
            block["error"] = block.get("error") or "no decoded AndroidManifest.xml"
            return
        rep.add_artifact("android-manifest", decoded_manifest, self.name,
                         "decoded by apktool")
        smali = 0
        for _d, _s, filenames in os.walk(os.path.join(outdir, "smali")):
            smali += sum(1 for n in filenames if n.endswith(".smali"))
            if smali > 5000:
                break
        block["smali_files"] = smali
        overrides = _parse_apktool_yml(os.path.join(outdir, "apktool.yml"))
        if overrides:
            block["yml"] = overrides
        self._parse_manifest(rep, ctx, decoded_manifest, result,
                             overrides=overrides)

    # --------------------------------------------------------------- manifest
    def _parse_manifest(self, rep: Report, ctx: Context, manifest_path: str,
                        result: Dict[str, Any],
                        overrides: Optional[Dict[str, Any]] = None) -> None:
        try:
            tree = ET.parse(manifest_path)
            root = tree.getroot()
        except (ET.ParseError, OSError) as exc:
            rep.error(self.name, f"manifest parse failed: {exc}")
            return
        info: Dict[str, Any] = {
            "package": root.get("package") or "",
            "version_name": _attr(root, "versionName"),
            "version_code": _attr(root, "versionCode"),
            "install_location": _attr(root, "installLocation"),
            "shared_user_id": root.get("sharedUserId") or "",
        }
        uses_sdk = root.find("uses-sdk")
        if uses_sdk is not None:
            info["min_sdk"] = _attr(uses_sdk, "minSdkVersion")
            info["target_sdk"] = _attr(uses_sdk, "targetSdkVersion")
        permissions: List[str] = []
        for elem in root.iter():
            tag = _local(elem.tag)
            if tag in ("uses-permission", "uses-permission-sdk-23"):
                name = _attr(elem, "name") or ""
                if name and name not in permissions:
                    permissions.append(name)
        info["permissions"] = permissions
        overrides = overrides or {}
        for key, yml_key in (("version_name", "versionName"),
                             ("version_code", "versionCode"),
                             ("min_sdk", "minSdkVersion"),
                             ("target_sdk", "targetSdkVersion")):
            if not info.get(key) and overrides.get(yml_key):
                info[key] = overrides[yml_key]
        app = next((c for c in root if _local(c.tag) == "application"), None)
        if app is not None:
            info.update({
                "debuggable": _bool_attr(app, "debuggable"),
                "allow_backup": _bool_attr(app, "allowBackup"),
                "uses_cleartext_traffic": _bool_attr(app, "usesCleartextTraffic"),
                "network_security_config": _attr(app, "networkSecurityConfig"),
                "app_label": _attr(app, "label"),
                "theme": _attr(app, "theme"),
            })
        components: List[Dict[str, Any]] = []
        for elem in root.iter():
            tag = _local(elem.tag)
            if tag not in COMPONENT_TAGS:
                continue
            exported = _bool_attr(elem, "exported")
            intent_filter = any(_local(c.tag) == "intent-filter"
                                for c in elem)
            components.append({
                "type": tag,
                "name": _attr(elem, "name") or "",
                "exported": bool(exported),
                "intent_filter": intent_filter,
                "permission": _attr(elem, "permission") or "",
            })
        info["components"] = components[:300]
        info["component_count"] = len(components)
        exported = [c for c in components if c["exported"]]
        info["exported_components"] = exported[:100]
        info["exported_count"] = len(exported)
        result["manifest"] = info
        rep.tool_results["apk"]["manifest"] = info

        if info["package"]:
            rep.add_finding(
                "info", f"Android package {info['package']}",
                f"version {info.get('version_name') or '-'} "
                f"(code {info.get('version_code') or '-'}), "
                f"minSdk {info.get('min_sdk') or '-'}, "
                f"targetSdk {info.get('target_sdk') or '-'}", self.name)
        n = len(permissions)
        if n:
            rep.add_finding("info", f"{n} permissions requested",
                            ", ".join(_short_perm(p) for p in permissions[:20])
                            + (" ..." if n > 20 else ""), self.name)
        dangerous = [p for p in permissions if p in DANGEROUS_PERMISSIONS]
        if dangerous:
            rep.add_finding(
                "notice", f"{len(dangerous)} dangerous permissions",
                ", ".join(_short_perm(p) for p in dangerous[:20]), self.name)
        sensitive = [p for p in permissions if p in SENSITIVE_PERMISSIONS]
        if sensitive:
            rep.add_finding("notice", "sensitive permissions",
                            ", ".join(_short_perm(p) for p in sensitive[:20]),
                            self.name)
        if exported:
            detail = ", ".join(f"{c['type']}:{c['name'].rsplit('.', 1)[-1]}"
                               for c in exported[:12])
            rep.add_finding("notice", f"{len(exported)} exported components",
                            detail + (" ..." if len(exported) > 12 else ""),
                            self.name)
        if info.get("debuggable"):
            rep.add_finding("risk", "debuggable application",
                            "android:debuggable=true lets anyone attach a "
                            "debugger and read app-private data", self.name)
        if info.get("uses_cleartext_traffic"):
            rep.add_finding("notice", "cleartext traffic allowed",
                            "android:usesCleartextTraffic=true permits plain "
                            "HTTP traffic", self.name)
        if info.get("allow_backup"):
            rep.add_finding("info", "allowBackup enabled",
                            "android:allowBackup=true lets app data be copied "
                            "with adb backup", self.name)

    # ------------------------------------------------------- androguard fallback
    def _fallback_manifest(self, rep: Report, ctx: Context,
                           result: Dict[str, Any],
                           saved_manifest: Optional[str]) -> None:
        block = result.setdefault("androguard", {})
        manifest_xml: Optional[str] = None
        raw = None
        if saved_manifest and os.path.isfile(saved_manifest):
            try:
                with open(saved_manifest, "rb") as fh:
                    raw = fh.read()
            except OSError:
                raw = None
        if raw is None and result.get("zip", {}).get("manifest"):
            try:
                with zipfile.ZipFile(rep.path) as zf:
                    raw = zf.read(result["zip"]["manifest"])
            except Exception:
                raw = None
        if raw:
            manifest_xml = _axml_to_xml(raw, block)
        if manifest_xml:
            block["decoded_manifest_via"] = "androguard AXMLPrinter"
            try:
                tmp = os.path.join(ctx.outdir, "intermediate",
                                   "decoded_AndroidManifest.xml")
                os.makedirs(os.path.dirname(tmp), exist_ok=True)
                with open(tmp, "w", encoding="utf-8") as fh:
                    fh.write(manifest_xml)
                rep.add_artifact("android-manifest", tmp, self.name,
                                 "decoded by androguard AXMLPrinter")
                self._parse_manifest(rep, ctx, tmp, result)
            except (OSError, ET.ParseError) as exc:
                block["error"] = f"decode failed: {exc}"
        if result.get("manifest", {}).get("package"):
            return
        if rep.format != "apk":
            # androguard's APK wrapper only understands real APK containers
            block["fallback"] = f"not an APK ({rep.format}); skipping APK() fallback"
            return
        # last resort: let androguard's APK wrapper inspect the file
        try:
            from androguard.core.apk import APK  # type: ignore
        except Exception:
            block["fallback"] = "androguard unavailable"
            return
        _silence_androguard()
        try:
            apk = APK(rep.path, raw=True)
            package = apk.get_package() or ""
            perms = sorted(set(apk.get_permissions() or []))
            info = {
                "package": package,
                "version_name": apk.get_androidversion_name() or "",
                "version_code": apk.get_androidversion_code() or "",
                "permissions": perms,
                "main_activity": apk.get_main_activity() or "",
                "activities": sorted(apk.get_activities() or [])[:80],
                "services": sorted(apk.get_services() or [])[:80],
                "receivers": sorted(apk.get_receivers() or [])[:80],
                "providers": sorted(apk.get_providers() or [])[:80],
            }
            result["manifest"] = info
            rep.tool_results["apk"]["manifest"] = info
            block["used"] = True
            if package:
                rep.add_finding("info", f"Android package {package}",
                                f"version {info['version_name'] or '-'} "
                                f"(androguard fallback)", self.name)
            if perms:
                dangerous = [p for p in perms
                             if p in DANGEROUS_PERMISSIONS]
                rep.add_finding("info", f"{len(perms)} permissions requested",
                                ", ".join(_short_perm(p) for p in perms[:20]),
                                self.name)
                if dangerous:
                    rep.add_finding(
                        "notice", f"{len(dangerous)} dangerous permissions",
                        ", ".join(_short_perm(p) for p in dangerous[:20]),
                        self.name)
        except Exception as exc:
            block["error"] = f"{type(exc).__name__}: {exc}"
            rep.error(self.name, f"androguard fallback failed: {exc}")


# ----------------------------------------------------------------- helpers
def _zip_has_android(path: str) -> bool:
    try:
        with zipfile.ZipFile(path) as zf:
            for name in zf.namelist():
                low = name.lower()
                if low.endswith("androidmanifest.xml"):
                    return True
                if re.match(r"classes\d*\.dex$", low):
                    return True
    except (zipfile.BadZipFile, OSError):
        return False
    return False


def _has_apk_signing_block(path: str) -> bool:
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            fh.seek(max(0, size - 65536))
            tail = fh.read()
        return b"APK Sig Block 42" in tail
    except OSError:
        return False


def _cap_listing(text: str, max_lines: int = MAX_LIST_LINES) -> str:
    lines = text.splitlines()
    if len(lines) <= max_lines:
        return text
    return "\n".join(lines[:max_lines]) + f"\n... [{len(lines) - max_lines} more]"


def _classjava_version(major: int) -> str:
    mapping = {45: "1.1", 46: "1.2", 47: "1.3", 48: "1.4", 49: "5",
               50: "6", 51: "7", 52: "8", 53: "9", 54: "10", 55: "11",
               56: "12", 57: "13", 58: "14", 59: "15", 60: "16",
               61: "17", 62: "18", 63: "19", 64: "20", 65: "21"}
    return mapping.get(major, "")


def _dex_header(data: bytes) -> Dict[str, Any]:
    if not data.startswith(b"dex\n") or len(data) < 112:
        return {}
    try:
        return {
            "version": data[4:7].decode("latin-1"),
            "file_size": struct.unpack_from("<I", data, 32)[0],
            "strings": struct.unpack_from("<I", data, 56)[0],
            "types": struct.unpack_from("<I", data, 64)[0],
            "methods": struct.unpack_from("<I", data, 88)[0],
            "classes": struct.unpack_from("<I", data, 96)[0],
        }
    except struct.error:
        return {}


def _parse_apktool_yml(path: str) -> Dict[str, Any]:
    """Pull version/sdk metadata out of apktool.yml (no yaml dependency)."""
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(64 * 1024)
    except OSError:
        return {}
    info: Dict[str, Any] = {}
    patterns = {
        "versionCode": r"^\s*versionCode:\s*'?([^'\s]+)'?\s*$",
        "versionName": r"^\s*versionName:\s*'?([^'\n]+?)'?\s*$",
        "minSdkVersion": r"^\s*minSdkVersion:\s*'?([^'\s]+)'?\s*$",
        "targetSdkVersion": r"^\s*targetSdkVersion:\s*'?([^'\s]+)'?\s*$",
    }
    for key, pattern in patterns.items():
        match = re.search(pattern, text, re.M)
        if match:
            info[key] = match.group(1)
    framework = re.search(r"usesFramework:[\s\S]{0,200}?ids:\s*\n\s*-\s*(\d+)",
                          text)
    if framework:
        info["framework_id"] = framework.group(1)
    return info


def _resource_from_zip(info: zipfile.ZipInfo):
    from ..model import Resource
    return Resource(name=info.filename, kind="apk-res",
                    size=info.file_size, offset=info.header_offset, language="")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _attr(elem, name: str) -> Optional[str]:
    return elem.get(A + name) or elem.get(name)


def _bool_attr(elem, name: str) -> bool:
    value = _attr(elem, name)
    return str(value).strip().lower() in ("true", "1")


def _short_perm(perm: str) -> str:
    return perm.rsplit(".", 1)[-1]


def _silence_androguard() -> None:
    """androguard logs every AXML token at DEBUG level through loguru."""
    try:
        from loguru import logger  # type: ignore
        logger.remove()
    except Exception:
        pass


def _axml_to_xml(raw: bytes, block: Dict[str, Any]) -> Optional[str]:
    try:
        from androguard.core.axml import AXMLPrinter  # type: ignore
    except Exception:
        block["axml"] = "androguard not installed"
        return None
    _silence_androguard()
    try:
        printer = AXMLPrinter(raw)
        xml = printer.get_xml()
        if isinstance(xml, bytes):
            xml = xml.decode("utf-8", "replace")
        if xml and "<manifest" in xml:
            return xml
    except Exception as exc:
        block["axml_error"] = f"{type(exc).__name__}: {exc}"[:300]
    return None


BACKENDS = [ApkBackend]
