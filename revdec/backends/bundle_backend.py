"""macOS ``.app`` / Electron bundle container backend (v1.0 production).

Large real-world bundles (WeChat ~1.4 GB, Chrome ~700 MB, Electron apps with a
224 MB ``app.asar``) need a different approach than "analyse the first five
Mach-O files": first *discover everything cheaply*, then *prioritise* what is
worth an expensive pass under the profile's child budget, and always keep the
whole run inside ``--timeout``.

Pipeline implemented here, in order:

1. **Full inventory** (cheap, always): one ``os.scandir`` walk of
   ``Contents/`` classifies every file from extension + 4 KiB magic (Mach-O
   thin/fat, asar, zip/apk/jar, dmg, dylib/bundle, plist, scripts, ``.node``
   native modules, Chromium ``.pak``/``.bin``, images/fonts).  Sizes/counts
   per category, the biggest files, embedded frameworks / helper apps /
   XPCServices / PlugIns and nested ``.app`` bundles are recorded.
2. **Metadata** (cheap, always): Info.plist identity, ``codesign -d
   --verbose=4`` (authority, team, hardened-runtime flags, notarization
   ticket), ``codesign -d --entitlements``, ``otool -L`` dependency graph of
   the main executable, Electron runtime/``app.asar`` integrity detection,
   Chromium ``.pak``/``icudtl.dat`` runtime hints.
3. **Prioritised child analysis** (respects ``profile``/``child_budget``/
   ``timeout``): main executable, Electron ``app.asar`` (reserved, so the JS
   payload is never starved by framework binaries), helper apps / XPC /
   appex binaries, framework binaries (Electron/Chromium first), top-level
   dylibs, app-level archives, then the smallest remaining Mach-O files.
   Anything above the profile's size cap is *not* fed into the pipeline (a
   537 MB framework costs ~90 s in the generic path); its metadata (archs,
   ``otool -L`` deps, signing, runtime markers) is collected instead.
4. **Electron specifics**: runtime version from the ``Electron
   Framework`` Info.plist, ``ElectronAsarIntegrity`` coverage, asar
   extraction stats + ``package.json`` (name/version/main/electron) from the
   asar child report (or read back from the extracted tree as a fallback).
5. Deep profile extras: bounded ``nm -m``/byte scan on the main executable
   for Objective-C class names and Swift mangled symbols.

All failures are soft: a permission error, an unsigned app, a missing tool or
a timeout is recorded in ``tool_results["bundle"]``/findings, never raised.
"""
from __future__ import annotations

import glob
import os
import plistlib
import time
from typing import Any, Dict, List, Optional, Tuple

from .. import apple
from ..model import Report
from ..util import human_size
from .base import STAGE_CONTAINER, Backend, Context

# ---------------------------------------------------------------------------
# budget knobs (per profile)
# ---------------------------------------------------------------------------
#: maximum number of nested objects sent through the full pipeline
PROFILE_CHILD_CAP = {"fast": 4, "balanced": 15, "deep": 40}
#: files larger than this are inspected metadata-only (full generic analysis
#: of a 300-500 MB Mach-O costs minutes; measured: 168 MB ~20 s, 340 MB ~171 s)
PROFILE_SIZE_CAP_MIB = {"fast": 24, "balanced": 64, "deep": 192}
#: aggregate bytes of analysed children (keeps deep profiles bounded too)
PROFILE_BYTES_CAP_MIB = {"fast": 96, "balanced": 512, "deep": 1536}
#: how many bytes of a binary are scanned for runtime/version markers
PROFILE_MARKER_SCAN_MIB = {"fast": 16, "balanced": 64, "deep": 192}
#: profile depth caps for the cheap metadata pass over oversized binaries
PROFILE_OVERSIZED_META = {"fast": 3, "balanced": 6, "deep": 8}
#: never feed a single child larger than this into the pipeline
ABSOLUTE_CHILD_BYTES = 640 * 1024 * 1024
#: asar archives are extracted by the dedicated asar backend; allow up to
MAX_ASAR_CHILD_BYTES = 768 * 1024 * 1024
#: keep the asar JSON extraction tree self-evident
MAX_ASAR_JS_SCAN = 20_000

SUSPICIOUS_ENTITLEMENTS: Dict[str, Tuple[str, str, str]] = {
    "com.apple.security.cs.disable-library-validation":
        ("notice", "library validation disabled",
         "unsigned/third-party dylibs can be loaded (code-injection surface)"),
    "com.apple.security.cs.allow-unsigned-executable-memory":
        ("notice", "unsigned executable memory allowed",
         "JIT / self-modifying code possible"),
    "com.apple.security.cs.allow-dyld-environment-variables":
        ("notice", "DYLD environment variables allowed",
         "an attacker can inject dylibs via DYLD_* variables"),
    "com.apple.security.cs.disable-executable-page-protection":
        ("notice", "executable page protection disabled",
         "the process can write and execute its own code pages"),
    "com.apple.security.cs.debugger":
        ("notice", "debugger entitlement", "the process may debug others"),
    "com.apple.security.cs.allow-jit":
        ("info", "JIT allowed", "hardened-runtime JIT entitlement"),
    "com.apple.security.get-task-allow":
        ("risk", "debuggable (get-task-allow)",
         "any process with the same uid can attach a debugger"),
    "com.apple.security.app-sandbox":
        ("info", "app sandbox enabled", "bundle runs in the macOS App Sandbox"),
    "com.apple.security.network.client":
        ("info", "network client entitlement", "outbound network access"),
    "com.apple.security.network.server":
        ("info", "network server entitlement", "listens for inbound connections"),
    "com.apple.security.device.camera":
        ("info", "camera entitlement", "can capture from the camera"),
    "com.apple.security.device.audio-input":
        ("info", "microphone entitlement", "can capture the microphone"),
    "com.apple.security.device.usb":
        ("info", "USB device entitlement", "can talk to USB devices"),
    "com.apple.security.automation.apple-events":
        ("notice", "Apple-events automation",
         "the app can script/automate other applications"),
    "com.apple.security.files.user-selected.read-write":
        ("info", "user-selected file access", "sandboxed file access"),
    "com.apple.security.personal-information.location":
        ("info", "location access", "can read the user's location"),
}

#: framework primary binary: ``.../Foo.framework/[Versions/X/]Foo``
_FRAMEWORK_BIN_RE = __import__("re").compile(
    r"(?P<fw>[^/]+)\.framework/(?:Versions/(?P<ver>[^/]+)/)?(?P=fw)$")
_NESTED_EXE_RE = __import__("re").compile(
    r"\.(?:app|appex|xpc|bundle)/Contents/MacOS/[^/]+$")
_ASAR_POWERS = (b"app.asar", b"default_app.asar")


class BundleBackend(Backend):
    """macOS app bundle traversal backend (full inventory + priority budget)."""

    name = "bundle"
    stage = STAGE_CONTAINER
    priority = 5
    description = ("macOS .app/Electron: full inventory, Info.plist + "
                   "signing/entitlements/notarization, otool dependency graph, "
                   "prioritised helper/framework/asar recursion")

    # ------------------------------------------------------------------ support
    def supports(self, rep: Report) -> bool:
        return rep.format == "bundle" and os.path.isdir(rep.path)

    # ------------------------------------------------------------------- apply
    def apply(self, rep: Report, ctx: Context) -> None:
        try:
            self._apply(rep, ctx)
        except Exception as exc:  # never raise into the pipeline
            rep.error(self.name, f"{type(exc).__name__}: {exc}")

    # -------------------------------------------------------------------- work
    def _apply(self, rep: Report, ctx: Context) -> None:
        started = time.time()
        profile = self._profile(ctx)
        timeout = max(20.0, float(getattr(ctx.opts, "timeout", 240.0) or 240.0))
        deadline = started + timeout * 0.85
        root = rep.path
        contents = os.path.join(root, "Contents")
        result: Dict[str, Any] = {
            "kind": "app", "root": root, "profile": profile,
            "bundle_id": "", "bundle_name": "", "version": "",
            "short_version": "", "executable": "", "executable_path": "",
            "executable_size": 0, "minimum_os": "", "elapsed": 0.0,
        }
        rep.tool_results["bundle"] = result
        if not os.path.isdir(contents):
            inv = apple.inventory(root)
            result["inventory"] = self._inventory_result(inv)
            rep.add_finding("notice", "directory is not a standard macOS .app",
                            f"{root} has no Contents/ directory; ran inventory "
                            f"only ({inv.get('files', 0)} files)", self.name)
            result["elapsed"] = round(time.time() - started, 3)
            return

        # ------------------------------------------------------- 1. inventory
        inv = apple.inventory(contents)
        result["inventory"] = self._inventory_result(inv)
        result["layout"] = inv.get("top_dirs") or {}
        result["symlinks"] = inv.get("symlinks", 0)
        result["walk_seconds"] = inv.get("elapsed", 0.0)

        # ---------------------------------------------------- 2. metadata pass
        info = self._metadata(rep, ctx, root, contents, inv, result)
        self._signing(rep, ctx, contents, info, result)
        self._dylib_graph(rep, ctx, info, result)
        electron = apple.electron_info(contents, inv, info.get("_plist") or {})
        self._electron(rep, ctx, info, electron, result)
        self._runtime_markers(rep, ctx, info, inv, result)

        # ------------------------------------------------- 3. child scheduling
        plan = self._plan(inv, info, electron, profile, deadline,
                          ctx, result)
        self._analyze_children(rep, ctx, plan, profile, deadline, result)

        # ------------------------------------------- 4. oversized binary meta
        self._oversized_meta(rep, ctx, inv, plan, profile, result)

        # ------------------------------------------------ 5. deep symbols pass
        if profile == "deep":
            self._symbols_pass(rep, ctx, info, result, profile)

        # ------------------------------------------------------------ 6. findings
        self._findings(rep, ctx, info, electron, result, profile)
        result["elapsed"] = round(time.time() - started, 3)
        result["timings"] = {
            "inventory": round(result.get("walk_seconds", 0.0), 3),
            "total": result["elapsed"],
        }

    # ---------------------------------------------------------------- profiles
    def _profile(self, ctx: Context) -> str:
        profile = str(getattr(ctx.opts, "profile", "") or "balanced").lower()
        return profile if profile in PROFILE_CHILD_CAP else "balanced"

    def _budget(self, ctx: Context, profile: str) -> int:
        cap = PROFILE_CHILD_CAP.get(profile, 15)
        try:
            hard = int(getattr(ctx.opts, "child_budget", 0) or 0)
        except (TypeError, ValueError):
            hard = 0
        if hard > 0:
            cap = min(cap, hard)
        return max(0, cap)

    # ------------------------------------------------------------------ 1. inv
    def _inventory_result(self, inv: Dict[str, Any]) -> Dict[str, Any]:
        """Compact, JSON-friendly view of the full walk (the source of truth)."""
        categories = {name: {"count": int(v.get("count", 0)),
                             "bytes": int(v.get("bytes", 0))}
                      for name, v in (inv.get("categories") or {}).items()}
        inventory = {
            "files": inv.get("files", 0),
            "bytes": inv.get("bytes", 0),
            "dirs": inv.get("dirs", 0),
            "symlinks": inv.get("symlinks", 0),
            "permission_errors": inv.get("permission_errors", 0),
            "truncated": bool(inv.get("truncated")),
            "walk_seconds": inv.get("elapsed", 0.0),
            "categories": categories,
            "largest": list(inv.get("largest") or []),
            "entries_sample": list(inv.get("sample_entries") or []),
            "top_dirs": dict(inv.get("top_dirs") or {}),
            "asars": [{"rel": a.get("rel"), "size": a.get("size")}
                      for a in (inv.get("asars") or [])][:16],
            "archives": [{"rel": a.get("rel"), "size": a.get("size")}
                         for a in (inv.get("archives") or [])][:24],
            "special_files": {name: rels[:4] for name, rels in
                              (inv.get("special_files") or {}).items()},
            "framework_count": len(inv.get("frameworks") or []),
            "nested_app_count": len(inv.get("nested_apps") or []),
            "plugin_count": len(inv.get("plugins") or []),
        }
        return inventory

    def _save_inventory_artifact(self, rep: Report, ctx: Context,
                                 inv: Dict[str, Any]) -> None:
        """Persist the inventory as a JSON artifact for downstream tooling."""
        try:
            import json
            payload = {
                "files": inv.get("files", 0), "bytes": inv.get("bytes", 0),
                "categories": inv.get("categories") or {},
                "largest": inv.get("largest") or [],
                "frameworks": inv.get("frameworks") or [],
                "nested_apps": inv.get("nested_apps") or [],
                "plugins": inv.get("plugins") or [],
            }
            text = json.dumps(payload, ensure_ascii=False, indent=1,
                              default=str)
            path = ctx.save_text("bundle-inventory.json", text)
            rep.add_artifact("bundle-inventory", path, self.name,
                             "full .app inventory (files/bytes/categories)")
        except Exception:
            pass

    # -------------------------------------------------------------- 2. plist
    def _metadata(self, rep: Report, ctx: Context, root: str, contents: str,
                  inv: Dict[str, Any], result: Dict[str, Any],
                  ) -> Dict[str, Any]:
        info: Dict[str, Any] = {}
        plist_path = os.path.join(contents, "Info.plist")
        plist, raw = apple.read_plist(plist_path)
        if raw:
            try:
                saved = ctx.save_bytes("Info.plist", raw)
                rep.add_artifact("info-plist", saved, self.name,
                                 "bundle Info.plist")
            except Exception:
                pass
        if not os.path.isfile(plist_path):
            rep.add_finding("notice", "bundle without Info.plist",
                            "no Contents/Info.plist: not a well-formed "
                            "macOS application bundle", self.name)
        elif not plist:
            rep.add_finding("notice", "unparseable Info.plist",
                            "Contents/Info.plist could not be decoded",
                            self.name)
        ats = plist.get("NSAppTransportSecurity") or {}
        ats = ats if isinstance(ats, dict) else {}
        exception_domains = ats.get("NSExceptionDomains") or {}
        domains = []
        if isinstance(exception_domains, dict):
            for domain, rules in exception_domains.items():
                if not isinstance(rules, dict):
                    continue
                flags = [key for key, value in rules.items()
                         if value and key != "NSIncludesSubdomains"]
                if flags:
                    domains.append({"domain": str(domain), "flags": flags})
        info.update({
            "bundle_id": str(plist.get("CFBundleIdentifier") or ""),
            "bundle_name": str(plist.get("CFBundleName")
                               or plist.get("CFBundleDisplayName") or ""),
            "display_name": str(plist.get("CFBundleDisplayName") or ""),
            "executable": str(plist.get("CFBundleExecutable") or ""),
            "short_version": str(plist.get("CFBundleShortVersionString") or ""),
            "version": str(plist.get("CFBundleVersion") or ""),
            "minimum_os": str(plist.get("LSMinimumSystemVersion")
                              or plist.get("MinimumSystemVersion") or ""),
            "sdk": str(plist.get("DTSDKName") or ""),
            "sdk_build": str(plist.get("DTSDKBuild") or ""),
            "xcode": str(plist.get("DTXcode") or ""),
            "category": str(plist.get("LSApplicationCategoryType") or ""),
            "package_type": str(plist.get("CFBundlePackageType") or ""),
            "principal_class": str(plist.get("NSPrincipalClass") or ""),
            "high_res": bool(plist.get("NSHighResolutionCapable", False)),
            "ls_ui_element": bool(plist.get("LSUIElement", False)),
            "url_schemes": apple.string_list(
                scheme
                for entry in (plist.get("CFBundleURLTypes") or [])
                if isinstance(entry, dict)
                for scheme in entry.get("CFBundleURLSchemes") or []),
            "login_items": sorted(
                str(k) for k in (plist.get("SMPrivilegedExecutables") or {}))
            if isinstance(plist.get("SMPrivilegedExecutables"), dict) else [],
            "ats_arbitrary_loads": bool(ats.get("NSAllowsArbitraryLoads")),
            "ats_arbitrary_web": bool(ats.get("NSAllowsArbitraryLoadsInWebContent")
                                      or ats.get("NSAllowsArbitraryLoadsForMedia")),
            "ats_domains": domains[:20],
            "sparkle_feed": str(plist.get("SUFeedURL") or ""),
            "sparkle_public_key": str(plist.get("SUPublicEDKey")
                                      or plist.get("SUPublicDSAKeyFile") or ""),
            "electron_asar_integrity": plist.get("ElectronAsarIntegrity"),
            "ns_human_readable_copyright":
                str(plist.get("NSHumanReadableCopyright") or "")[:200],
            "build_machine_os": str(plist.get("BuildMachineOSBuild") or ""),
        })
        info["_plist"] = plist
        main_exe = apple.pick_main_executable(contents, plist)
        info["main_exe"] = main_exe
        result.update({
            "bundle_id": info["bundle_id"],
            "bundle_name": info["bundle_name"],
            "version": info["version"],
            "short_version": info["short_version"],
            "executable": info["executable"] or (
                os.path.basename(main_exe) if main_exe else ""),
            "executable_path": main_exe,
            "executable_size": apple.safe_size(main_exe) if main_exe else 0,
            "minimum_os": info["minimum_os"],
            "sdk": info["sdk"],
            "category": info["category"],
            "package_type": info["package_type"],
            "info_plist": {
                key: info[key] for key in (
                    "bundle_id", "bundle_name", "display_name",
                    "executable", "short_version", "version", "minimum_os",
                    "sdk", "category", "package_type", "principal_class",
                    "high_res", "url_schemes", "login_items",
                    "ats_arbitrary_loads", "ats_arbitrary_web", "ats_domains",
                    "sparkle_feed", "sparkle_public_key",
                    "ns_human_readable_copyright", "build_machine_os",
                ) if info.get(key) not in ("", None, False, [], {})
            },
            "ats": info["ats"] if "ats" in info else {
                "NSAppTransportSecurity": ats,
                "NSAllowsArbitraryLoads": bool(
                    ats.get("NSAllowsArbitraryLoads")),
                "exception_domains": domains,
            },
        })
        if isinstance(info.get("electron_asar_integrity"), dict):
            result["info_plist"]["electron_asar_integrity"] = \
                info["electron_asar_integrity"]
        # ------------------------------------------------- embedded bundles
        frameworks: List[Dict[str, Any]] = []
        for fw in (inv.get("frameworks") or []):
            binary = str(fw.get("binary") or "")
            frameworks.append({
                "rel": fw.get("rel"),
                "name": fw.get("name"),
                "bundle_id": fw.get("bundle_id"),
                "version": fw.get("version"),
                "binary_rel": (os.path.relpath(binary, contents)
                               if binary else ""),
                "binary_bytes": fw.get("binary_size", 0),
                "archs": fw.get("archs") or [],
            })
        nested: List[Dict[str, Any]] = []
        for app in (inv.get("nested_apps") or []):
            binary = str(app.get("binary") or "")
            nested.append({
                "rel": app.get("rel"), "kind": app.get("kind"),
                "bundle_id": app.get("bundle_id"),
                "version": app.get("version"),
                "executable": app.get("executable"),
                "binary_rel": (os.path.relpath(binary, contents)
                               if binary else ""),
                "binary_bytes": apple.safe_size(binary) if binary else 0,
            })
        plugins = [dict(p) for p in (inv.get("plugins") or [])][:120]
        result["embedded_frameworks"] = frameworks
        result["nested_apps"] = nested
        result["plugins"] = plugins
        result["pkg_info"] = self._pkg_info(contents)
        self._save_inventory_artifact(rep, ctx, inv)
        return info

    def _pkg_info(self, contents: str) -> str:
        try:
            with open(os.path.join(contents, "PkgInfo"), "rb") as fh:
                return fh.read(64).decode("ascii", "replace").strip()
        except OSError:
            return ""

    # -------------------------------------------------------------- 2. signing
    def _signing(self, rep: Report, ctx: Context, contents: str,
                 info: Dict[str, Any], result: Dict[str, Any]) -> None:
        codesign = ctx.tc.get("codesign") if ctx.tc.has("codesign") else None
        signature_dir = os.path.join(contents, "_CodeSignature")
        signed_dir = os.path.isdir(signature_dir)
        exe = info.get("main_exe") or ""
        details: Dict[str, Any] = {}
        if codesign is not None and exe and os.path.isfile(exe):
            details = apple.codesign_details(codesign, exe, timeout=10.0)
        ents: Dict[str, Any] = {}
        if codesign is not None and exe and os.path.isfile(exe):
            ents = apple.entitlements(codesign, exe, timeout=10.0)
        if not details and codesign is not None and os.path.isdir(contents):
            # fall back to the bundle itself (works even without a main exe)
            details = apple.codesign_details(codesign, rep.path, timeout=10.0)
        signed = bool(details.get("signed")) or signed_dir
        signing = {
            "signature_dir": signed_dir,
            "code_resources": apple.safe_size(
                os.path.join(contents, "_CodeSignature", "CodeResources")),
            "signed": signed,
            "unsigned": not signed,
            "adhoc": bool(details.get("adhoc")),
            "identifier": details.get("identifier", ""),
            "authorities": list(details.get("authorities") or []),
            "authority": details.get("authority", ""),
            "team_id": details.get("team_id", ""),
            "flags_hex": details.get("flags_hex", ""),
            "flags_text": details.get("flags_text", ""),
            "hardened_runtime": bool(details.get("hardened_runtime")),
            "library_validation": bool(details.get("library_validation")),
            "restrict": bool(details.get("restrict")),
            "get_task_allow_flag": bool(details.get("get_task_allow_flag")),
            "cdhash": details.get("cdhash", ""),
            "timestamp": details.get("timestamp", ""),
            "runtime_version": details.get("runtime_version", ""),
            "notarization_ticket": details.get("notarization_ticket", ""),
            "format": details.get("format", ""),
        }
        ticket = str(details.get("notarization_ticket") or "").lower()
        if ticket == "stapled":
            signing["notarization"] = "stapled"
        elif ticket:
            signing["notarization"] = "not_stapled"
        else:
            signing["notarization"] = "unknown"
        result["signing"] = signing
        result["entitlements"] = self._entitlement_summary(ents)
        if ents:
            try:
                blob = plistlib.dumps(ents, fmt=plistlib.FMT_XML)
                path = ctx.save_text("entitlements.plist",
                                     blob.decode("utf-8", "replace"))
                rep.add_artifact("entitlements", path, self.name,
                                 "parsed codesign entitlements")
            except Exception:
                pass

    def _entitlement_summary(self, ents: Dict[str, Any]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for key, value in ents.items():
            if isinstance(value, (list, tuple)):
                out[key] = [str(v)[:160] for v in value[:20]]
            elif isinstance(value, dict):
                out[key] = {str(k): str(v)[:160]
                            for k, v in list(value.items())[:20]}
            else:
                out[key] = str(value)[:200]
        return out

    # ---------------------------------------------------------- 2. dylib graph
    def _dylib_graph(self, rep: Report, ctx: Context, info: Dict[str, Any],
                     result: Dict[str, Any]) -> None:
        otool = ctx.tc.get("otool") if ctx.tc.has("otool") else None
        exe = info.get("main_exe") or ""
        graph: Dict[str, Any] = {"main_exe": "", "libs": [], "counts": {},
                                 "embedded_rpath": [], "others": []}
        if otool is not None and exe and os.path.isfile(exe):
            deps = apple.otool_deps(otool, exe, timeout=10.0)
            graph.update({
                "main_exe": os.path.basename(exe),
                "libs": deps.get("libs") or [],
                "counts": {key: int(deps.get(key, 0)) for key in
                           ("system", "rpath", "executable_path",
                            "loader_path", "absolute", "other")},
                "arch": deps.get("arch", ""),
                "error": deps.get("error", ""),
            })
            embedded = [lib["path"] for lib in (deps.get("libs") or [])
                        if lib.get("kind") in ("rpath", "executable_path",
                                               "loader_path")]
            graph["embedded_rpath"] = embedded[:40]
        result["dylib_graph"] = graph

    # ------------------------------------------------------------- 2. electron
    def _electron(self, rep: Report, ctx: Context, info: Dict[str, Any],
                  electron: Dict[str, Any], result: Dict[str, Any]) -> None:
        # electron_info already carries asar/integrity/runtime facts
        electron = dict(electron)
        result["electron"] = electron
        result["runtime"] = electron.get("runtime", "")
        result["asar_files"] = electron.get("asar_files") or []

    # ------------------------------------------------------- 2. runtime markers
    def _runtime_markers(self, rep: Report, ctx: Context,
                         info: Dict[str, Any], inv: Dict[str, Any],
                         result: Dict[str, Any]) -> None:
        profile = self._profile(ctx)
        cap = PROFILE_MARKER_SCAN_MIB.get(profile, 64) * 1024 * 1024
        markers: Dict[str, Any] = {}
        targets: List[Tuple[str, str, int]] = []
        exe = info.get("main_exe") or ""
        if exe and os.path.isfile(exe):
            targets.append(("main", exe, cap))
        # helper/nested app executables are tiny: scan a few of them too
        for app in (inv.get("nested_apps") or [])[:4]:
            binary = str(app.get("binary") or "")
            if binary and os.path.isfile(binary):
                targets.append((app.get("rel", ""), binary,
                                min(cap, 32 * 1024 * 1024)))
        for label, path, limit in targets:
            found = apple.scan_markers(path, max_bytes=limit)
            if found:
                markers[label] = found
        result["runtime_markers"] = markers
        version = self._electron_version_from_markers(markers)
        el = result.get("electron") or {}
        if version and not el.get("version"):
            el["version"] = version
            el["version_source"] = "binary marker scan"
            result["electron"] = el

    def _electron_version_from_markers(self, markers: Dict[str, Any]) -> str:
        import re
        found: List[str] = []
        for per_file in markers.values():
            for key in ("electron_version", "chrome_version",
                        "chromium_version", "cef_version"):
                for sample in (per_file.get(key) or {}).get("samples") or []:
                    match = re.search(r"/(\d+\.\d+(?:\.\d+)?(?:\.\d+)?)", sample)
                    if match:
                        found.append(match.group(1))
        return found[0] if found else ""

    # ------------------------------------------------------ 3. child scheduling
    def _plan(self, inv: Dict[str, Any], info: Dict[str, Any],
              electron: Dict[str, Any], profile: str, deadline: float,
              ctx: Context, result: Dict[str, Any]) -> Dict[str, Any]:
        budget = self._budget(ctx, profile)
        size_cap = PROFILE_SIZE_CAP_MIB.get(profile, 64) * 1024 * 1024
        bytes_cap = PROFILE_BYTES_CAP_MIB.get(profile, 512) * 1024 * 1024
        contents = os.path.join(result["root"], "Contents")
        main_exe = info.get("main_exe") or ""

        candidates: List[Dict[str, Any]] = []
        seen_paths: set = set()

        def _add(category: str, path: str, size: int, group: str,
                 rel: str = "", expected: float = 0.0) -> None:
            if not path or not os.path.isfile(path):
                return
            try:
                real = os.path.realpath(path)
            except OSError:
                real = path
            if real in seen_paths:
                return
            seen_paths.add(real)
            candidates.append({
                "path": path,
                "rel": rel or os.path.relpath(path, contents),
                "category": category, "group": group, "size": int(size),
                "expected": round(expected, 1),
            })

        # (a) main executable
        if main_exe:
            _add("mach-o", main_exe, apple.safe_size(main_exe), "main")
        # (c/reserved) asar resources - reserved so JS extraction never starves
        asars = sorted(inv.get("asars") or [],
                       key=lambda a: (0 if str(a.get("rel", "")).endswith(
                           "Resources/app.asar") else 1,
                           -int(a.get("size") or 0), str(a.get("rel"))))
        for asar in asars[:2]:
            path = str(asar.get("path") or "")
            size = int(asar.get("size") or 0)
            _add("asar", path, size, "asar", str(asar.get("rel") or ""),
                 expected=1.5 + size / (80.0 * 1024 * 1024))

        if profile != "fast":
            # (b) helper apps / XPC services / app extensions
            helpers: List[Dict[str, Any]] = []
            for app in (inv.get("nested_apps") or []):
                binary = str(app.get("binary") or "")
                if binary and os.path.isfile(binary):
                    helpers.append({"path": binary,
                                    "size": apple.safe_size(binary),
                                    "rel": app.get("rel", "")})
            helpers.sort(key=lambda h: (0 if "electron" in
                                        str(h["rel"]).lower() else 1,
                                        -h["size"]))
            for helper in helpers:
                _add("mach-o", helper["path"], helper["size"], "helper",
                     helper["rel"])
            # (b) framework primary binaries - Electron/Chromium first
            framework_bins: List[Dict[str, Any]] = []
            binaries = inv.get("binaries") or []
            for item in binaries:
                rel = str(item.get("rel") or "")
                match = _FRAMEWORK_BIN_RE.search(rel)
                if not match:
                    continue
                low = rel.lower()
                rank = 3.5
                if "electron" in match.group("fw").lower():
                    rank = 3.0
                elif "chrome" in low or "chromium" in low:
                    rank = 3.2
                framework_bins.append({"path": item.get("path"),
                                       "rel": rel, "size": item.get("size", 0),
                                       "rank": rank})
            framework_bins.sort(key=lambda f: (f["rank"], -int(f["size"])))
            for item in framework_bins:
                _add("mach-o", str(item["path"]), int(item["size"]),
                     "framework", item["rel"])
            # (b) top-level dylibs / framework Libraries
            dylibs: List[Dict[str, Any]] = []
            internal_libs: List[Dict[str, Any]] = []
            for item in binaries:
                if item.get("category") != apple.CAT_DYLIB:
                    continue
                rel = str(item.get("rel") or "")
                if rel.startswith("Frameworks/") and rel.count("/") == 1:
                    dylibs.append(item)
                elif "/Libraries/" in rel:
                    # Chromium/Electron implementation libraries live deep
                    # inside the framework; a single 16 MB swiftshader dylib
                    # can cost 2 minutes of r2 analysis, so they are only
                    # picked in the deep profile and small-first.
                    internal_libs.append(item)
            dylibs.sort(key=lambda d: -int(d.get("size") or 0))
            for item in dylibs[:10]:
                _add("dylib", str(item["path"]), int(item["size"]), "dylib",
                     str(item.get("rel") or ""))
            if profile == "deep":
                internal_libs.sort(key=lambda d: int(d.get("size") or 0))
                for item in internal_libs[:8]:
                    _add("dylib", str(item["path"]), int(item["size"]),
                         "dylib", str(item.get("rel") or ""))
            # (d) app-level archives (zip/jar/apk)
            archives = sorted(inv.get("archives") or [],
                              key=lambda a: int(a.get("size") or 0))
            for archive in archives[:6]:
                size = int(archive.get("size") or 0)
                _add("archive", str(archive.get("path") or ""), size,
                     "archive", str(archive.get("rel") or ""),
                     expected=1.0 + size / (40.0 * 1024 * 1024))
            # (e) remaining Mach-O: Resources first (small first for coverage)
            resources: List[Dict[str, Any]] = []
            for item in binaries:
                rel = str(item.get("rel") or "")
                if not rel.startswith("Resources/"):
                    continue
                if rel in {c["rel"] for c in candidates}:
                    continue
                resources.append(item)
            resources.sort(key=lambda d: int(d.get("size") or 0))
            for item in resources:
                _add("mach-o", str(item["path"]), int(item["size"]),
                     "resources", str(item.get("rel") or ""))
            # remaining binaries anywhere (small first)
            rest = [item for item in binaries
                    if str(item.get("rel") or "") not in
                    {c["rel"] for c in candidates}]
            rest.sort(key=lambda d: int(d.get("size") or 0))
            for item in rest:
                _add("mach-o", str(item["path"]), int(item["size"]),
                     "binary", str(item.get("rel") or ""))
        else:
            # fast profile analyses only the main executable + app.asar
            candidates = candidates[:3]

        # ------------------------------------------------------- selection
        selected: List[Dict[str, Any]] = []
        oversized: List[Dict[str, Any]] = []
        skipped_budget = 0
        skipped_timeout = 0
        bytes_used = 0
        now = time.time()
        for cand in candidates:
            size = int(cand["size"])
            cap = MAX_ASAR_CHILD_BYTES if cand["category"] == "asar" else size_cap
            if size > cap or size > ABSOLUTE_CHILD_BYTES:
                oversized.append(cand)
                continue
            if len(selected) >= budget:
                skipped_budget += 1
                continue
            if bytes_used + size > bytes_cap and cand["category"] != "asar":
                # asar extraction is a cheap structural pass (measured ~5 s
                # for a 224 MB archive) and is the whole point of an Electron
                # bundle report - never budget-starve it on aggregate bytes.
                skipped_budget += 1
                continue
            expected = cand["expected"] or self._estimate_seconds(
                cand["category"], size)
            remaining = deadline - time.time()
            if remaining < max(4.0, expected * 0.75) and selected:
                skipped_timeout += 1
                continue
            cand["expected"] = expected
            selected.append(cand)
            if cand["category"] != "asar":
                bytes_used += size
        # always cheap-meta the *biggest* oversized binaries, even when the
        # budget ran out before reaching them in priority order
        if oversized:
            pass
        else:
            for cand in candidates:
                size = int(cand["size"])
                cap = MAX_ASAR_CHILD_BYTES if cand["category"] == "asar" \
                    else size_cap
                if size > cap:
                    oversized.append(cand)
        oversized.sort(key=lambda c: -int(c["size"]))
        result["candidates_total"] = len(candidates)
        result["children_planned"] = len(selected)
        result["children_skipped_due_to_budget"] = skipped_budget
        result["children_skipped_due_to_timeout"] = skipped_timeout
        result["plan"] = {
            "profile": profile, "child_budget": budget,
            "child_size_cap_mib": round(size_cap / 1048576.0, 1),
            "child_bytes_cap_mib": round(bytes_cap / 1048576.0, 1),
            "deadline_seconds": round(max(0.0, deadline - now), 1),
            "candidates": len(candidates),
            "planned": [c["rel"] for c in selected],
            "oversized": [{"rel": c["rel"], "size": c["size"]}
                          for c in oversized[:12]],
        }
        return {"selected": selected, "oversized": oversized,
                "size_cap": size_cap, "profile": profile}

    def _estimate_seconds(self, category: str, size: int) -> float:
        if category == "asar":
            return 1.5 + size / (80.0 * 1024 * 1024)
        if category == "archive":
            return 1.0 + size / (40.0 * 1024 * 1024)
        if category == "mach-o":
            return 2.0 + size / (6.0 * 1024 * 1024)
        return 1.0 + size / (20.0 * 1024 * 1024)

    # ------------------------------------------------------ 3. analyse children
    def _analyze_children(self, rep: Report, ctx: Context,
                          plan: Dict[str, Any], profile: str,
                          deadline: float, result: Dict[str, Any]) -> None:
        selected = plan.get("selected") or []
        summaries: List[Dict[str, Any]] = []
        analyzed = 0
        saved_decompile = getattr(ctx.opts, "decompile", "auto")
        saved_profile = getattr(ctx.opts, "profile", "balanced")
        # wall-clock budget for the whole child phase: a single pathological
        # library must not eat the entire --timeout
        try:
            child_time_cap = max(30.0, float(
                getattr(ctx.opts, "timeout", 240.0) or 240.0) * 0.45)
        except (TypeError, ValueError):
            child_time_cap = 90.0
        child_seconds = 0.0
        result["child_profile_overrides"] = {}
        try:
            for index, cand in enumerate(selected):
                if child_seconds > child_time_cap:
                    result["children_skipped_due_to_timeout"] = int(
                        result.get("children_skipped_due_to_timeout", 0)) + \
                        (len(selected) - index)
                    result.setdefault("stop_reason",
                                      "children wall-clock budget reached")
                    break
                if time.time() > deadline:
                    result["children_skipped_due_to_timeout"] = int(
                        result.get("children_skipped_due_to_timeout", 0)) + \
                        (len(selected) - index)
                    break
                # Secondary children run with a cheaper budget profile:
                # balanced -> fast for everything after main+asar, deep ->
                # balanced after the primary executable.  The primary objects
                # keep the user-requested profile (incl. Ghidra in deep).
                child_profile = profile
                if profile == "balanced" and index >= 2:
                    child_profile = "fast"
                elif profile == "deep" and index > 0:
                    child_profile = "balanced"
                try:
                    ctx.opts.profile = child_profile
                except Exception:
                    pass
                if child_profile != profile:
                    result["child_profile_overrides"][cand["rel"]] = \
                        child_profile
                try:
                    # Deep profile: only the main executable keeps the
                    # user-requested Ghidra run; nested helpers/asar must stay
                    # on the cheap r2 path or a 40-child bundle takes hours.
                    if profile == "deep" and index > 0 and \
                            saved_decompile == "ghidra":
                        ctx.opts.decompile = "r2"
                    else:
                        ctx.opts.decompile = saved_decompile
                    started = time.time()
                    child = ctx.analyze_child(cand["path"],
                                              "bundle-" + cand["group"])
                    elapsed = round(time.time() - started, 2)
                    child_seconds += elapsed
                except Exception as exc:  # never abort the bundle
                    rep.error(self.name, f"child analysis failed for "
                                         f"{cand['rel']}: "
                                         f"{type(exc).__name__}: {exc}")
                    summaries.append({
                        "rel": cand["rel"], "path": cand["path"],
                        "group": cand["group"], "category": cand["category"],
                        "size": cand["size"], "format": "",
                        "functions": 0, "elapsed": 0.0,
                        "error": f"{type(exc).__name__}: {exc}"[:300],
                    })
                    continue
                if child is None:
                    summaries.append({
                        "rel": cand["rel"], "path": cand["path"],
                        "group": cand["group"], "category": cand["category"],
                        "size": cand["size"], "format": "",
                        "functions": 0, "elapsed": 0.0,
                        "skipped": "max depth reached",
                    })
                    continue
                rep.children.append(child)
                analyzed += 1
                fmt = child.format + (
                    "/" + child.subformat if child.subformat else "")
                summary: Dict[str, Any] = {
                    "rel": cand["rel"], "path": cand["path"],
                    "group": cand["group"], "category": cand["category"],
                    "size": cand["size"],
                    "format": fmt,
                    "arch": child.arch, "bits": child.bits,
                    "functions": len(child.functions),
                    "findings": len(child.findings),
                    "artifacts": len(child.artifacts),
                    "elapsed": elapsed,
                    "expected_seconds": cand.get("expected"),
                }
                errors = [str(e.get("error", ""))[:160]
                          for e in (child.errors or [])][:3]
                if errors:
                    summary["errors"] = errors
                if cand["category"] == "asar":
                    summary.update(self._asar_result(rep, ctx, cand, child))
                summaries.append(summary)
        finally:
            ctx.opts.decompile = saved_decompile
            try:
                ctx.opts.profile = saved_profile
            except Exception:
                pass
        result["children_time_cap_seconds"] = round(child_time_cap, 1)
        result["children_seconds"] = round(child_seconds, 2)
        result["children"] = summaries
        result["children_analyzed"] = analyzed
        result["children_analysed"] = analyzed  # legacy key (v0.3 tests)
        result["children_analyze_seconds"] = round(
            sum(float(s.get("elapsed") or 0) for s in summaries), 2)

    # ------------------------------------------------------------- asar result
    def _asar_result(self, rep: Report, ctx: Context, cand: Dict[str, Any],
                     child: Report) -> Dict[str, Any]:
        asar = (child.tool_results or {}).get("asar") or {}
        out: Dict[str, Any] = {
            "asar_header_format": asar.get("header_format", ""),
            "asar_files_total": asar.get("files_total", 0),
            "asar_files_extracted": asar.get("files_extracted", 0),
            "asar_truncated": bool(asar.get("truncated")),
            "asar_data_bytes": asar.get("data_bytes", 0),
            "asar_extracted_dir": asar.get("extracted_dir", ""),
            "asar_reported_data_offset": asar.get("data_offset", 0),
        }
        # -- independent header check: guards against pickled-header offset
        #    bugs (files shifted by 1-3 bytes) in the generic asar backend
        header_info = apple.asar_header(cand["path"])
        if header_info.get("header"):
            out["asar_correct_data_offset"] = header_info.get("data_offset", 0)
            reported = asar.get("data_offset") or 0
            correct = header_info.get("data_offset") or 0
            if reported and correct and int(reported) != int(correct):
                out["asar_misaligned"] = int(correct) - int(reported)
        package = asar.get("package") or {}
        needs_fix = bool(out.get("asar_misaligned")) or not package
        if needs_fix and header_info.get("header"):
            fixed = apple.extract_asar(
                cand["path"], header_info,
                os.path.join(ctx.outdir, "asar-fixed",
                             __import__("re").sub(r"[^A-Za-z0-9_.-]+", "_",
                                                  os.path.basename(
                                                      cand["path"]))),
                max_files=4000)
            out.update({
                "asar_selfheal": True,
                "asar_fixed_files_total": fixed.get("files_total", 0),
                "asar_fixed_files_extracted": fixed.get("files_extracted", 0),
                "asar_fixed_files_failed": fixed.get("files_failed", 0),
                "asar_fixed_truncated": fixed.get("files_truncated", False),
                "asar_fixed_extracted_dir": fixed.get("extracted_dir", ""),
                "asar_fixed_js": fixed.get("extracted_js", 0),
                "asar_fixed_json": fixed.get("extracted_json", 0),
            })
            if fixed.get("package"):
                package = fixed["package"]
                out["asar_fallback"] = True
            for target, rel in (fixed.get("artifact_targets") or [])[:400]:
                try:
                    rep.add_artifact("asar-file", target, self.name, rel)
                except Exception:
                    break
            if fixed.get("files_extracted"):
                out["asar_extracted_dir"] = fixed.get("extracted_dir", "") or \
                    out.get("asar_extracted_dir", "")
                out["asar_files_total"] = max(
                    int(out.get("asar_files_total") or 0),
                    int(fixed.get("files_total") or 0))
                out["asar_files_extracted"] = fixed.get("files_extracted", 0)
                out["asar_extracted_js"] = fixed.get("extracted_js", 0)
                out["asar_extracted_json"] = fixed.get("extracted_json", 0)
                out["asar_extracted_native_modules"] = fixed.get(
                    "extracted_native", 0)
            if out.get("asar_misaligned"):
                rep.add_finding(
                    "notice", "asar header offset mismatch detected",
                    f"{os.path.basename(cand['path'])}: generic asar backend "
                    f"reported data offset {out.get('asar_reported_data_offset')}"
                    f" but the pickled header puts it at "
                    f"{out.get('asar_correct_data_offset')} "
                    f"({out.get('asar_misaligned'):+d} bytes); re-extracted the "
                    f"archive with the corrected offset "
                    f"({out.get('asar_fixed_files_extracted')} files)",
                    self.name)
        if not package:
            fallback = self._asar_fallback(ctx, cand)
            if fallback:
                package = fallback.get("package") or {}
                out["asar_fallback"] = True
                out.update({key: fallback[key] for key in fallback
                            if key not in ("package",)})
        if package:
            out["asar_package"] = package
            out["asar_name"] = package.get("name", "")
            out["asar_version"] = package.get("version", "")
            out["asar_main"] = package.get("main", "")
            out["asar_package_valid"] = True
        extracted_dir = str(out.get("asar_extracted_dir") or "")
        if extracted_dir and os.path.isdir(extracted_dir):
            counts = self._count_extracted(extracted_dir)
            out.update(counts)
            # the extraction cap (1500-4000 entries) can cut JS trees off
            # before the package.json "main" entry: fetch that entry explicitly
            main_rel = str(package.get("main") or "").replace("\\", "/")
            main_rel = main_rel.lstrip("./")
            if main_rel and header_info.get("header"):
                variants = [main_rel]
                for suffix in (".js", ".mjs", ".cjs", "/index.js"):
                    variants.append(main_rel + suffix)
                present = [rel for rel in variants
                           if os.path.isfile(os.path.join(extracted_dir, rel))]
                if not present:
                    fetched = apple.extract_asar_selected(
                        cand["path"], header_info, extracted_dir, variants)
                    for item in fetched.get("extracted") or []:
                        out["asar_main_extracted"] = item["rel"]
                        out["asar_main_path"] = item["path"]
                        try:
                            rep.add_artifact("asar-main", item["path"],
                                             self.name,
                                             f"asar main entry {item['rel']}")
                        except Exception:
                            pass
                    if fetched.get("missing") and \
                            not out.get("asar_main_extracted"):
                        out["asar_main_missing"] = fetched["missing"][:3]
                else:
                    out["asar_main_extracted"] = present[0]
                    out["asar_main_path"] = os.path.join(extracted_dir,
                                                         present[0])
            pkg_path = os.path.join(extracted_dir, "package.json")
            if os.path.isfile(pkg_path) and not out.get("asar_package_valid"):
                fallback = self._asar_fallback(ctx, cand)
                if fallback and fallback.get("package"):
                    package = fallback["package"]
                    out["asar_package"] = package
                    out["asar_name"] = package.get("name", "")
                    out["asar_version"] = package.get("version", "")
                    out["asar_main"] = package.get("main", "")
                    out["asar_package_valid"] = True
        return out

    def _count_extracted(self, extracted_dir: str) -> Dict[str, Any]:
        """Count extracted JS/JSON/native files (bounded walk)."""
        js = 0
        json_files = 0
        native = 0
        total = 0
        try:
            for _dirpath, _dirnames, filenames in os.walk(extracted_dir):
                for name in filenames:
                    total += 1
                    low = name.lower()
                    if low.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts")):
                        js += 1
                    elif low.endswith(".json"):
                        json_files += 1
                    elif low.endswith(".node"):
                        native += 1
                if total >= MAX_ASAR_JS_SCAN:
                    break
        except OSError:
            pass
        return {"asar_extracted_files": total, "asar_extracted_js": js,
                "asar_extracted_json": json_files,
                "asar_extracted_native_modules": native}

    def _asar_fallback(self, ctx: Context,
                       cand: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Read ``package.json`` back from the asar extraction tree.

        ``asar_backend`` normally records the package itself; this fallback
        keeps the bundle report useful if the child pipeline failed before it
        got that far (or was skipped), by locating the already extracted tree.
        """
        import json
        basename = os.path.basename(cand["path"])
        patterns = [
            os.path.join(ctx.outdir, "children", f"*-{basename}", "asar"),
            os.path.join(ctx.outdir, "children", f"*-{basename}", "asar",
                         "*"),
        ]
        extracted: Optional[str] = None
        for pattern in patterns:
            for path in sorted(glob.glob(pattern)):
                if os.path.isdir(path):
                    extracted = path
                    break
            if extracted:
                break
        if not extracted:
            return None
        package: Dict[str, Any] = {}
        pkg_path = os.path.join(extracted, "package.json")
        if not os.path.isfile(pkg_path):
            for path in sorted(glob.glob(os.path.join(extracted, "*",
                                                      "package.json")))[:3]:
                pkg_path = path
                break
        if os.path.isfile(pkg_path):
            try:
                with open(pkg_path, "r", encoding="utf-8",
                          errors="replace") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    deps = data.get("dependencies")
                    dev = data.get("devDependencies")
                    electron = ""
                    for table in (deps, dev):
                        if isinstance(table, dict) and table.get("electron"):
                            electron = str(table["electron"])
                    package = {
                        "name": data.get("name") or "",
                        "version": data.get("version") or "",
                        "main": data.get("main") or "",
                        "electron": electron,
                        "dependencies": list(deps.keys())[:120]
                        if isinstance(deps, dict) else [],
                    }
            except (OSError, ValueError):
                package = {}
        main_rel = str(package.get("main") or "").replace("\\", "/").lstrip("./")
        main_exists = False
        if main_rel:
            for suffix in ("", ".js", ".mjs", ".cjs", "/index.js"):
                if os.path.exists(os.path.join(extracted, main_rel + suffix)):
                    main_exists = True
                    break
        return {"package": package, "asar_extracted_dir": extracted,
                "asar_main_entry_exists": main_exists}

    # --------------------------------------------------- 4. oversized binaries
    def _oversized_meta(self, rep: Report, ctx: Context,
                        inv: Dict[str, Any], plan: Dict[str, Any],
                        profile: str, result: Dict[str, Any]) -> None:
        oversized = plan.get("oversized") or []
        limit = PROFILE_OVERSIZED_META.get(profile, 6)
        otool = ctx.tc.get("otool") if ctx.tc.has("otool") else None
        codesign = ctx.tc.get("codesign") if ctx.tc.has("codesign") else None
        meta_cap = PROFILE_MARKER_SCAN_MIB.get(profile, 64) * 1024 * 1024
        meta: List[Dict[str, Any]] = []
        for index, cand in enumerate(oversized[:limit]):
            entry: Dict[str, Any] = {
                "rel": cand["rel"], "path": cand["path"],
                "category": cand["category"], "size": cand["size"],
                "reason": "above the full-analysis size cap; metadata only",
            }
            item = None
            for binary in inv.get("binaries") or []:
                if binary.get("rel") == cand["rel"]:
                    item = binary
                    break
            if item:
                entry["archs"] = item.get("archs") or []
                entry["fat"] = bool(item.get("fat"))
            if otool is not None and index < limit:
                deps = apple.otool_deps(otool, cand["path"], timeout=10.0)
                entry["dylib_counts"] = {
                    key: int(deps.get(key, 0)) for key in
                    ("system", "rpath", "executable_path", "loader_path",
                     "absolute", "other")}
                entry["dylibs_sample"] = [lib["path"] for lib in
                                          (deps.get("libs") or [])[:15]]
            if codesign is not None and index < 4:
                details = apple.codesign_details(codesign, cand["path"],
                                                 timeout=10.0)
                entry["signing"] = {
                    "authority": details.get("authority", ""),
                    "team_id": details.get("team_id", ""),
                    "hardened_runtime": bool(details.get("hardened_runtime")),
                    "notarization_ticket": details.get("notarization_ticket",
                                                       ""),
                }
            found = apple.scan_markers(cand["path"], max_bytes=meta_cap)
            if found:
                entry["runtime_markers"] = found
            meta.append(entry)
        result["oversized_binaries"] = meta
        result["oversized_count"] = len(oversized)
        if oversized:
            top = ", ".join(f"{os.path.basename(c['rel'])} "
                            f"({human_size(int(c['size']))})"
                            for c in oversized[:4])
            rep.add_finding(
                "notice", f"{len(oversized)} oversized binaries metadata-only",
                f"above the {profile} size cap "
                f"({human_size(plan.get('size_cap') or 0)}): {top}. "
                f"Full analysis of such binaries costs minutes; run "
                f"`revdec analyze <path>` directly if needed.", self.name)

    # ------------------------------------------------------ 5. deep symbols pass
    def _symbols_pass(self, rep: Report, ctx: Context, info: Dict[str, Any],
                      result: Dict[str, Any], profile: str) -> None:
        exe = info.get("main_exe") or ""
        if not exe or not os.path.isfile(exe):
            return
        size = apple.safe_size(exe)
        scan_cap = 192 * 1024 * 1024
        scan = apple.objc_swift_scan(exe, max_bytes=min(scan_cap, size + 1))
        nm = ctx.tc.get("nm") if ctx.tc.has("nm") else None
        nm_info: Dict[str, Any] = {}
        if nm is not None and size <= 64 * 1024 * 1024:
            nm_info = apple.nm_symbol_sample(nm, exe, timeout=20.0)
            # nm sees the symbol table only; raw __objc_classname is richer
            if nm_info.get("objc_class_count") and \
                    nm_info["objc_class_count"] > scan.get("objc_class_count", 0):
                scan["objc_class_count"] = nm_info["objc_class_count"]
                scan["objc_classes"] = nm_info.get("objc_classes") or []
                scan["method"] = "nm+byte-scan"
            if nm_info.get("swift_symbols"):
                scan["swift_symbols"] = max(int(scan.get("swift_symbols", 0)),
                                            int(nm_info["swift_symbols"]))
        result["objc_swift"] = scan
        if scan.get("objc_class_count"):
            sample = ", ".join((scan.get("objc_classes") or [])[:8])
            rep.add_finding(
                "info", f"Objective-C classes: {scan['objc_class_count']}",
                f"main executable {os.path.basename(exe)}: {sample}"
                + (" ..." if scan["objc_class_count"] > 8 else ""), self.name)
        if scan.get("swift_symbols"):
            rep.add_finding(
                "info", f"Swift symbols: {scan['swift_symbols']}",
                "mangled ``_$s`` symbol strings found in the main executable",
                self.name)

    # ---------------------------------------------------------------- findings
    def _findings(self, rep: Report, ctx: Context, info: Dict[str, Any],
                  electron: Dict[str, Any], result: Dict[str, Any],
                  profile: str) -> None:
        inv = result.get("inventory") or {}
        signing = result.get("signing") or {}
        bundle_id = info.get("bundle_id") or ""
        version = info.get("short_version") or info.get("version") or ""
        label = " ".join(part for part in (bundle_id, version) if part) \
            or os.path.basename(result["root"])
        rep.add_finding(
            "info", f"macOS app bundle: {label}",
            f"executable {os.path.basename(info.get('main_exe') or '-')} "
            f"({human_size(info.get('executable_size')
                           or apple.safe_size(info.get('main_exe') or ''))}), "
            f"minOS {info.get('minimum_os') or '-'}, "
            f"{inv.get('files', 0)} files / {human_size(inv.get('bytes', 0))}, "
            f"{len(result.get('embedded_frameworks') or [])} frameworks, "
            f"{len(result.get('nested_apps') or [])} nested apps, "
            f"{len(result.get('plugins') or [])} plug-ins", self.name)
        if not bundle_id:
            rep.add_finding("notice", "bundle without CFBundleIdentifier",
                            "Info.plist has no bundle identifier", self.name)
        # ------------------------------------------------------------ signing
        if signing.get("unsigned"):
            rep.add_finding("notice", "unsigned bundle",
                            "no code signature: Gatekeeper cannot verify "
                            "integrity (possible tampering / repack)", self.name)
        elif signing.get("adhoc"):
            rep.add_finding("notice", "ad-hoc signed bundle",
                            "signature has no certificate chain; the app "
                            "cannot be notarized", self.name)
        elif signing.get("signed"):
            authority = signing.get("authority") or "-"
            team = signing.get("team_id") or "-"
            notarized = signing.get("notarization")
            detail = (f"authority: {authority}, team: {team}, "
                      f"notarization: {notarized}")
            if signing.get("hardened_runtime"):
                rep.add_finding("info", "code signature (hardened runtime)",
                                detail, self.name)
            else:
                rep.add_finding("notice", "code signature without hardened "
                                          "runtime", detail, self.name)
        if signing.get("signed") and signing.get("notarization") == \
                "not_stapled":
            rep.add_finding("notice", "notarization ticket not stapled",
                            "the app is signed but the notarization ticket "
                            "is not attached (offline Gatekeeper checks may "
                            "still pass via the online service)", self.name)
        # ------------------------------------------------------- entitlements
        ents = result.get("entitlements") or {}
        for key, (level, title, detail) in SUSPICIOUS_ENTITLEMENTS.items():
            if key not in ents:
                continue
            value = ents[key]
            if key == "com.apple.security.app-sandbox" and not value:
                continue
            if isinstance(value, str) and value.lower() in ("false", "0"):
                continue
            rep.add_finding(level, title, detail, self.name)
        if not ents and signing.get("signed"):
            rep.add_finding("info", "no entitlements",
                            "the signed executable carries an empty "
                            "entitlements blob", self.name)
        # ------------------------------------------------------------- ATS
        if info.get("ats_arbitrary_loads"):
            rep.add_finding(
                "notice", "ATS allows arbitrary loads",
                "NSAppTransportSecurity/NSAllowsArbitraryLoads=true permits "
                "plain HTTP connections", self.name)
        if info.get("ats_domains"):
            domains = ", ".join(d["domain"] for d in info["ats_domains"][:8])
            rep.add_finding("notice", "ATS exception domains",
                            f"{len(info['ats_domains'])} domain override(s): "
                            f"{domains}", self.name)
        if info.get("url_schemes"):
            rep.add_finding("info", "URL schemes",
                            ", ".join(info["url_schemes"][:10]), self.name)
        if info.get("login_items"):
            rep.add_finding("info", "privileged helper/login items",
                            ", ".join(info["login_items"][:10]), self.name)
        if info.get("sparkle_feed"):
            rep.add_finding(
                "info", "Sparkle auto-updater",
                f"app updates are fetched from {info['sparkle_feed']} "
                f"(embedded Sparkle framework)", self.name)
        # ------------------------------------------------------ dylib graph
        graph = result.get("dylib_graph") or {}
        counts = graph.get("counts") or {}
        if graph.get("libs"):
            non_system = [lib for lib in graph["libs"]
                          if lib.get("kind") != "system"]
            sample = ", ".join(os.path.basename(lib["path"])
                               for lib in non_system[:8])
            rep.add_finding(
                "info", f"main executable depends on {len(graph['libs'])} "
                        f"dylibs",
                f"system {counts.get('system', 0)}, @rpath "
                f"{counts.get('rpath', 0)}, absolute "
                f"{counts.get('absolute', 0)}"
                + (f"; non-system: {sample}" if sample else ""), self.name)
        # ------------------------------------------------------------ electron
        if electron.get("is_electron"):
            version_text = electron.get("version") or "unknown"
            detail = (f"Electron version {version_text}"
                      f" ({electron.get('version_source') or 'unknown source'})")
            asars = electron.get("asar_files") or []
            if asars:
                detail += "; asar: " + ", ".join(
                    f"{a['rel']} ({human_size(int(a.get('size') or 0))})"
                    for a in asars[:3])
            if electron.get("asar_integrity"):
                covered = bool(electron.get("asar_integrity_covers_app_asar"))
                detail += ("; ElectronAsarIntegrity present"
                           + (", covers app.asar" if covered
                              else ", does NOT cover resources/app.asar"))
            elif asars:
                detail += ("; no ElectronAsarIntegrity (asar is not "
                           "hash-verified by the runtime)")
            rep.add_finding("info", "Electron app", detail, self.name)
        elif electron.get("runtime"):
            evidence = ", ".join(electron.get("runtime_evidence") or [])
            rep.add_finding(
                "info", f"Chromium/CEF-based runtime ({electron['runtime']})",
                f"evidence: {evidence or 'pak/icudtl resources'}", self.name)
        asar_summary = self._asar_children_summary(result)
        if asar_summary:
            rep.add_finding("info", "Electron asar extracted",
                            asar_summary, self.name)
        # --------------------------------------------------------- inventory
        frameworks = result.get("embedded_frameworks") or []
        if frameworks:
            names = ", ".join(str(f.get("name")) for f in frameworks[:10])
            rep.add_finding(
                "info", f"{len(frameworks)} embedded frameworks",
                names + (" ..." if len(frameworks) > 10 else ""), self.name)
        nested = result.get("nested_apps") or []
        if nested:
            names = ", ".join(f"{a.get('bundle_id') or a.get('rel')}"
                              f" {a.get('version') or ''}".strip()
                              for a in nested[:8])
            rep.add_finding("info", f"{len(nested)} nested app bundle(s)",
                            names + (" ..." if len(nested) > 8 else ""),
                            self.name)
        if result.get("plugins"):
            names = ", ".join(str(p.get("rel")) for p in
                              result["plugins"][:8])
            rep.add_finding("info", f"{len(result['plugins'])} plug-in(s)",
                            names, self.name)
        big_data = [e for e in (inv.get("largest") or [])
                    if e.get("category") in ("asar", "pak", "data",
                                             "image", "archive")]
        if big_data:
            rep.add_finding(
                "info", "largest embedded resources",
                ", ".join(f"{os.path.basename(e['rel'])} "
                          f"({human_size(int(e.get('size') or 0))})"
                          for e in big_data[:6]), self.name)
        if inv.get("truncated"):
            rep.add_finding("notice", "bundle inventory truncated",
                            f"walk stopped at {inv.get('files')} files "
                            f"(safety cap)", self.name)
        # ----------------------------------------------------------- children
        planned = result.get("children_planned", 0)
        analyzed = result.get("children_analyzed", 0)
        skipped_budget = result.get("children_skipped_due_to_budget", 0)
        skipped_timeout = result.get("children_skipped_due_to_timeout", 0)
        detail = (f"{analyzed}/{planned} planned child objects analysed "
                  f"({profile} profile); skipped {skipped_budget} over "
                  f"budget, {skipped_timeout} over time, "
                  f"{result.get('oversized_count', 0)} oversized binaries "
                  f"metadata-only")
        rep.add_finding("info", f"bundle children analysed: {analyzed}",
                        detail, self.name)

    def _asar_children_summary(self, result: Dict[str, Any]) -> str:
        parts: List[str] = []
        for summary in result.get("children") or []:
            if summary.get("category") != "asar":
                continue
            name = summary.get("rel", "")
            extracted = summary.get("asar_files_extracted", 0)
            total = summary.get("asar_files_total", 0)
            js = summary.get("asar_extracted_js", 0)
            pkg = summary.get("asar_package") or {}
            text = f"{name}: {extracted}/{total} files extracted"
            if summary.get("asar_truncated"):
                text += " (truncated at the asar extraction cap)"
            if js:
                text += f", {js} JS files"
            if pkg.get("name"):
                text += f", package {pkg.get('name')} {pkg.get('version') or ''}"
            if pkg.get("product_name"):
                text += f" ({pkg['product_name']})"
            if pkg.get("main"):
                text += f", main {pkg['main']}"
            if summary.get("asar_selfheal"):
                text += ("; re-extracted with corrected pickle offset "
                         f"({summary.get('asar_fixed_files_extracted', 0)} "
                         "files)")
            parts.append(text)
        return "; ".join(parts[:4])


BACKENDS = [BundleBackend]
