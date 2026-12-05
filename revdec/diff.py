"""Structured diff between two revdec reports (v1.1).

Public API::

    diff_reports(old, new) -> dict      # compare two report dicts / Reports
    diff_files(old_path, new_path) -> dict
    render_markdown(diff) -> str
    render_json(diff) -> str

The comparison is pure and deterministic: inputs are never modified and the
same pair of reports always yields the same output (all lists are sorted).
Missing keys, ``None`` values and partially filled reports never raise.

Large reports are bounded: at most :data:`MAX_FUNCTIONS_COMPARED` functions are
matched per side (report order, which revdec emits VA-sorted); the remainder is
summarised by count.  Detail lists embedded in the returned dict are capped as
well and carry ``truncated``/``n_total`` bookkeeping.

Matching heuristics for functions
---------------------------------
1. exact VA match (identity; detects size changes and VA-stable renames),
2. exact name match between the leftovers (detects "moved" symbols),
3. *shift* heuristic: within each equal-count size bucket of the leftovers,
   functions paired by a constant ``old_va - new_va`` shift are treated as the
   same code that was relocated (``kind="shifted"``).  This is deliberately
   conservative and capped; it is skipped for very large leftovers.

Bumped schema stability note: fields are only ever added, never renamed.
"""
from __future__ import annotations

import json
import os
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple

from .util import human_size

# --------------------------------------------------------------------- limits
MAX_FUNCTIONS_COMPARED = 100_000
MAX_FUNCTION_DETAILS = 2_000
MAX_LIST_DETAILS = 5_000
MAX_STRING_SAMPLES = 25
MAX_CHILD_DETAILS = 500
MAX_COMPONENT_DETAILS = 500
# shift-heuristic bounds (keeps the worst case cheap and low-noise)
_HEURISTIC_MAX_LEFTOVERS = 20_000
_HEURISTIC_MAX_GROUP = 400

_IDENTITY_FIELDS = ("path", "size", "sha256", "md5")
_TRIAGE_FIELDS = ("format", "subformat", "arch", "bits", "endian", "machine",
                  "entrypoint", "image_base", "subsystem", "compiler")

_INTERESTING_MARKERS = (
    "http://", "https://", "://", "cmd", "powershell", "wscript", "mshta",
    "\\\\", "c:\\", "/etc/", "/tmp/", "/system/", "appdata", "programdata",
    "hkey", "registry", "token", "password", "passwd", "secret", "api_key",
    "apikey", "private", "cert", "cookie", "session", "sql", "select ",
    "insert ", "delete ", "update ", "exec(", "system(", "createprocess",
    "shellexecute", "loadlibrary", "getprocaddress", "virtualalloc",
    ".dll", ".so", ".dylib", ".exe", ".ps1", ".bat", ".vbs", ".js",
    "base64", "aes", "rsa", "xor", "decrypt", "encrypt", "licens", "serial",
    "wechat", "chrome", "electron", "debug", "admin", "root", "127.0.0.1",
)


# ------------------------------------------------------------------- coercion
def _coerce_report(report: Any) -> Dict[str, Any]:
    """Accept a report dict, a ``Report`` dataclass or a path to JSON."""
    if isinstance(report, dict):
        return report
    if isinstance(report, str):
        try:
            with open(report, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            return loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError):
            return {}
    to_dict = getattr(report, "to_dict", None)
    if callable(to_dict):
        try:
            out = to_dict()
        except Exception:  # noqa: BLE001 - diff must never raise
            return {}
        return out if isinstance(out, dict) else {}
    return {}


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return default


def _get_dict(obj: Any, key: str) -> Dict[str, Any]:
    value = _get(obj, key)
    return value if isinstance(value, dict) else {}


def _get_list(obj: Any, key: str) -> List[Any]:
    value = _get(obj, key)
    return value if isinstance(value, list) else []


def _to_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return default
    return default


def _to_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return default
    return default


def _to_hex(value: Any) -> str:
    if value in (None, "", 0, "0", "0x0"):
        return ""
    if isinstance(value, bool):
        return ""
    if isinstance(value, int):
        return hex(value)
    text = str(value)
    if text.lower().startswith("0x"):
        return text.lower()
    try:
        return hex(int(text, 0))
    except ValueError:
        return text


def _safe_str(value: Any, limit: int = 0) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        text = value.decode("utf-8", "replace")
    else:
        text = str(value)
    return text[:limit] if limit else text


def _row(*cells: Any) -> str:
    return "| " + " | ".join("" if c is None else str(c) for c in cells) + " |"


def _clip(value: Any, limit: int) -> str:
    text = "" if value is None else str(value)
    text = text.replace("|", "\\|").replace("\n", " ")
    if len(text) > limit:
        text = text[: max(0, limit - 1)] + "…"
    return text


def _sorted_dict_keys(mapping: Dict[Any, Any]) -> List[Any]:
    try:
        return sorted(mapping)
    except TypeError:
        return sorted(mapping, key=str)


# ---------------------------------------------------------------- per-section
def _report_summary(rep: Dict[str, Any]) -> Dict[str, Any]:
    findings = _get_list(rep, "findings")
    levels = {"risk": 0, "warn": 0, "notice": 0, "info": 0}
    for finding in findings:
        level = _safe_str(_get(finding, "level")).lower() or "info"
        levels[level] = levels.get(level, 0) + 1
    budget = _get_dict(_get_dict(rep, "tool_results"), "budget")
    bundle = _get_dict(_get_dict(rep, "tool_results"), "bundle")
    profile = _safe_str(budget.get("profile") or bundle.get("profile")
                        or _get(rep, "profile") or "")
    risk = _risk_of(rep)
    components = _components_of(rep)
    return {
        "name": os.path.basename(_safe_str(_get(rep, "path")) or "") or "(unnamed)",
        "path": _safe_str(_get(rep, "path")),
        "size": _to_int(_get(rep, "size")),
        "size_human": human_size(_to_int(_get(rep, "size"))),
        "sha256": _safe_str(_get(rep, "sha256")),
        "md5": _safe_str(_get(rep, "md5")),
        "format": _safe_str(_get(rep, "format")),
        "subformat": _safe_str(_get(rep, "subformat")),
        "arch": _safe_str(_get(rep, "arch")),
        "bits": _to_int(_get(rep, "bits")),
        "entrypoint": _to_hex(_get(rep, "entrypoint")),
        "image_base": _to_hex(_get(rep, "image_base")),
        "compiler": _safe_str(_get(rep, "compiler")),
        "packed": sorted({_safe_str(p) for p in _get_list(rep, "packed") if p}),
        "profile": profile,
        "sections": len(_get_list(rep, "sections")),
        "imports": len(_get_list(rep, "imports")),
        "exports": len(_get_list(rep, "exports")),
        "functions": len(_get_list(rep, "functions")),
        "strings": len(_get_list(rep, "strings")),
        "children": len(_get_list(rep, "children")),
        "artifacts": len(_get_list(rep, "artifacts")),
        "findings": len(findings),
        "findings_by_level": levels,
        "errors": len(_get_list(rep, "errors")),
        "risk": {"score": risk.get("score"), "band": risk.get("band"),
                 "present": bool(risk.get("present"))},
        "components": len(components),
        "elapsed": _to_float(_get(rep, "elapsed")),
    }


def _diff_identity(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    changed: Dict[str, Any] = {}
    for field in _IDENTITY_FIELDS + _TRIAGE_FIELDS:
        old_value = _get(old, field)
        new_value = _get(new, field)
        if field in ("entrypoint", "image_base"):
            old_value, new_value = _to_hex(old_value), _to_hex(new_value)
        if old_value != new_value:
            changed[field] = {"old": old_value, "new": new_value}
    old_packed = sorted({_safe_str(p).lower() for p in _get_list(old, "packed") if p})
    new_packed = sorted({_safe_str(p).lower() for p in _get_list(new, "packed") if p})
    if old_packed != new_packed:
        changed["packed"] = {"old": old_packed, "new": new_packed}
    return changed


def _normalise_function(func: Any, index: int) -> Dict[str, Any]:
    return {
        "i": index,
        "va": _to_int(_get(func, "va")),
        "name": _safe_str(_get(func, "name")),
        "size": _to_int(_get(func, "size")),
        "n_instr": _to_int(_get(func, "n_instr")),
        "decompiler": _safe_str(_get(func, "decompiler")),
    }


def _normalise_functions(rep: Dict[str, Any], cap: int) -> Tuple[List[Dict[str, Any]], int]:
    raw = _get_list(rep, "functions")
    total = len(raw)
    out: List[Dict[str, Any]] = []
    for func in raw[:cap]:
        if isinstance(func, dict):
            out.append(_normalise_function(func, len(out)))
    return out, total


def _fn_brief(rec: Dict[str, Any]) -> Dict[str, Any]:
    return {"name": rec["name"], "va": _to_hex(rec["va"]),
            "size": rec["size"], "n_instr": rec["n_instr"]}


def _function_matches(old_fns: List[Dict[str, Any]],
                      new_fns: List[Dict[str, Any]]) -> Dict[str, Any]:
    old_by_va: Dict[int, Dict[str, Any]] = {}
    new_by_va: Dict[int, Dict[str, Any]] = {}
    for rec in old_fns:
        if rec["va"]:
            old_by_va.setdefault(rec["va"], rec)
    for rec in new_fns:
        if rec["va"]:
            new_by_va.setdefault(rec["va"], rec)

    matched_old = set()
    matched_new = set()
    renamed: List[Dict[str, Any]] = []
    resized: List[Dict[str, Any]] = []

    common_vas = _sorted_dict_keys({va: True for va in
                                    set(old_by_va) & set(new_by_va)})
    for va in common_vas:
        old_rec, new_rec = old_by_va[va], new_by_va[va]
        matched_old.add(old_rec["i"])
        matched_new.add(new_rec["i"])
        if old_rec["size"] != new_rec["size"]:
            resized.append({
                "name": new_rec["name"] or old_rec["name"],
                "va": _to_hex(va),
                "old_size": old_rec["size"], "new_size": new_rec["size"],
                "delta": new_rec["size"] - old_rec["size"],
                "n_instr_delta": new_rec["n_instr"] - old_rec["n_instr"],
            })
        if old_rec["name"] != new_rec["name"]:
            renamed.append({
                "kind": "renamed", "confidence": "va",
                "old_name": old_rec["name"], "new_name": new_rec["name"],
                "old_va": _to_hex(old_rec["va"]), "new_va": _to_hex(new_rec["va"]),
                "va": _to_hex(va), "size": new_rec["size"],
            })

    # ---- 2) name match among the leftovers --------------------------------
    left_old = [rec for rec in old_fns if rec["i"] not in matched_old]
    left_new = [rec for rec in new_fns if rec["i"] not in matched_new]
    old_by_name: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    new_by_name: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for rec in left_old:
        if rec["name"]:
            old_by_name[rec["name"]].append(rec)
    for rec in left_new:
        if rec["name"]:
            new_by_name[rec["name"]].append(rec)
    for name in _sorted_dict_keys({n: True for n in
                                   set(old_by_name) & set(new_by_name)}):
        for old_rec, new_rec in zip(old_by_name[name], new_by_name[name]):
            matched_old.add(old_rec["i"])
            matched_new.add(new_rec["i"])
            if old_rec["va"] != new_rec["va"]:
                renamed.append({
                    "kind": "moved", "confidence": "name",
                    "old_name": old_rec["name"], "new_name": new_rec["name"],
                    "old_va": _to_hex(old_rec["va"]),
                    "new_va": _to_hex(new_rec["va"]),
                    "va": "", "size": new_rec["size"],
                })
            if old_rec["size"] != new_rec["size"]:
                resized.append({
                    "name": new_rec["name"], "va": _to_hex(new_rec["va"]),
                    "old_size": old_rec["size"], "new_size": new_rec["size"],
                    "delta": new_rec["size"] - old_rec["size"],
                    "n_instr_delta": new_rec["n_instr"] - old_rec["n_instr"],
                })

    # ---- 3) conservative constant-shift heuristic ------------------------
    left_old = [rec for rec in old_fns if rec["i"] not in matched_old]
    left_new = [rec for rec in new_fns if rec["i"] not in matched_new]
    heuristic_skipped = False
    if len(left_old) > _HEURISTIC_MAX_LEFTOVERS or len(left_new) > _HEURISTIC_MAX_LEFTOVERS:
        heuristic_skipped = True
    else:
        old_by_size: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
        new_by_size: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
        for rec in left_old:
            if rec["size"] > 0 and rec["va"]:
                old_by_size[rec["size"]].append(rec)
        for rec in left_new:
            if rec["size"] > 0 and rec["va"]:
                new_by_size[rec["size"]].append(rec)
        common_sizes = _sorted_dict_keys({s: True for s in
                                         set(old_by_size) & set(new_by_size)})
        for size in common_sizes:
            olds = old_by_size[size]
            news = new_by_size[size]
            if len(olds) != len(news) or len(olds) > _HEURISTIC_MAX_GROUP or len(olds) < 1:
                continue
            shift_votes: Counter = Counter()
            for old_rec in olds:
                for new_rec in news:
                    shift_votes[old_rec["va"] - new_rec["va"]] += 1
            shift, votes = shift_votes.most_common(1)[0]
            if votes != len(olds):
                continue  # not a clean constant-shift bucket: skip
            for old_rec in olds:
                target = old_rec["va"] - shift
                for new_rec in news:
                    if new_rec["va"] == target:
                        matched_old.add(old_rec["i"])
                        matched_new.add(new_rec["i"])
                        renamed.append({
                            "kind": "shifted", "confidence": "size+shift",
                            "old_name": old_rec["name"], "new_name": new_rec["name"],
                            "old_va": _to_hex(old_rec["va"]),
                            "new_va": _to_hex(new_rec["va"]),
                            "va": "", "size": size, "shift": shift,
                        })
                        break

    added = sorted((rec for rec in new_fns if rec["i"] not in matched_new),
                   key=lambda r: (-r["size"], r["va"], r["name"]))
    removed = sorted((rec for rec in old_fns if rec["i"] not in matched_old),
                     key=lambda r: (-r["size"], r["va"], r["name"]))
    renamed.sort(key=lambda r: (r["kind"], r.get("old_va") or "", r["old_name"]))
    resized.sort(key=lambda r: (-abs(r["delta"]), r["name"], r["va"]))

    n_renamed = len(renamed)
    n_resized = len(resized)
    return {
        "added": [_fn_brief(rec) for rec in added[:MAX_FUNCTION_DETAILS]],
        "removed": [_fn_brief(rec) for rec in removed[:MAX_FUNCTION_DETAILS]],
        "renamed": renamed[:MAX_FUNCTION_DETAILS],
        "resized": resized[:MAX_FUNCTION_DETAILS],
        "counts": {
            "added": len(added),
            "removed": len(removed),
            "renamed": n_renamed,
            "resized": n_resized,
            "matched": len(matched_old),
            "old_total": len(old_fns),
            "new_total": len(new_fns),
        },
        "truncated": {
            "added": len(added) > MAX_FUNCTION_DETAILS,
            "removed": len(removed) > MAX_FUNCTION_DETAILS,
            "renamed": n_renamed > MAX_FUNCTION_DETAILS,
            "resized": n_resized > MAX_FUNCTION_DETAILS,
        },
        "heuristic_skipped": heuristic_skipped,
    }


def _diff_sections(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    def normalise(rep: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for section in _get_list(rep, "sections"):
            name = _safe_str(_get(section, "name"))
            key = name or f"<unnamed:{len(out)}>"
            if key in out:
                key = f"{key}#{len(out)}"
            out[key] = {
                "name": name,
                "va": _to_hex(_get(section, "va")),
                "vsize": _to_int(_get(section, "vsize")),
                "raw_size": _to_int(_get(section, "raw_size")),
                "entropy": round(_to_float(_get(section, "entropy")), 3),
                "flags": [_safe_str(f) for f in _get_list(section, "flags")],
                "md5": _safe_str(_get(section, "md5")),
            }
        return out

    old_sections = normalise(old)
    new_sections = normalise(new)
    added = [new_sections[key] for key in new_sections if key not in old_sections]
    removed = [old_sections[key] for key in old_sections if key not in new_sections]
    changed: List[Dict[str, Any]] = []
    for key in _sorted_dict_keys({k: True for k in
                                  set(old_sections) & set(new_sections)}):
        old_rec, new_rec = old_sections[key], new_sections[key]
        fields: List[str] = []
        if old_rec["vsize"] != new_rec["vsize"]:
            fields.append("vsize")
        if old_rec["raw_size"] != new_rec["raw_size"]:
            fields.append("raw_size")
        entropy_delta = round(new_rec["entropy"] - old_rec["entropy"], 3)
        if abs(entropy_delta) >= 0.001:
            fields.append("entropy")
        if sorted(old_rec["flags"]) != sorted(new_rec["flags"]):
            fields.append("flags")
        if old_rec["md5"] and new_rec["md5"] and old_rec["md5"] != new_rec["md5"]:
            fields.append("md5")
        if fields:
            changed.append({
                "name": new_rec["name"],
                "fields": fields,
                "entropy_delta": entropy_delta,
                "vsize_delta": new_rec["vsize"] - old_rec["vsize"],
                "raw_size_delta": new_rec["raw_size"] - old_rec["raw_size"],
                "old": old_rec, "new": new_rec,
            })
    changed.sort(key=lambda item: (-abs(item["entropy_delta"]),
                                   item["name"]))
    return {
        "added": added[:MAX_LIST_DETAILS],
        "removed": removed[:MAX_LIST_DETAILS],
        "changed": changed[:MAX_LIST_DETAILS],
        "counts": {"added": len(added), "removed": len(removed),
                   "changed": len(changed),
                   "old_total": len(old_sections), "new_total": len(new_sections)},
    }


def _diff_imports(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    def normalise(rep: Dict[str, Any]) -> Dict[Tuple[str, str], Dict[str, Any]]:
        out: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for imp in _get_list(rep, "imports"):
            module = _safe_str(_get(imp, "module"))
            name = _safe_str(_get(imp, "name"))
            ordinal = _get(imp, "ordinal")
            if name:
                key = (module.lower(), name.lower())
            else:
                key = (module.lower(), f"#{_safe_str(ordinal)}")
            out.setdefault(key, {"module": module, "name": name,
                                 "ordinal": ordinal})
        return out

    old_imports, new_imports = normalise(old), normalise(new)
    added = [new_imports[key] for key in new_imports if key not in old_imports]
    removed = [old_imports[key] for key in old_imports if key not in new_imports]
    old_modules = {key[0] for key in old_imports}
    new_modules = {key[0] for key in new_imports}
    added.sort(key=lambda item: (item["module"].lower(), item["name"].lower()))
    removed.sort(key=lambda item: (item["module"].lower(), item["name"].lower()))
    return {
        "added": added[:MAX_LIST_DETAILS],
        "removed": removed[:MAX_LIST_DETAILS],
        "modules_added": sorted(new_modules - old_modules)[:MAX_LIST_DETAILS],
        "modules_removed": sorted(old_modules - new_modules)[:MAX_LIST_DETAILS],
        "counts": {"added": len(added), "removed": len(removed),
                   "old_total": len(old_imports), "new_total": len(new_imports),
                   "old_modules": len(old_modules), "new_modules": len(new_modules)},
        "truncated": len(added) > MAX_LIST_DETAILS or len(removed) > MAX_LIST_DETAILS,
    }


def _diff_exports(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    def normalise(rep: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for export in _get_list(rep, "exports"):
            name = _safe_str(_get(export, "name"))
            ordinal = _get(export, "ordinal")
            key = name.lower() if name else f"#{_safe_str(ordinal)}"
            out.setdefault(key, {
                "name": name, "va": _to_hex(_get(export, "va")),
                "ordinal": ordinal, "kind": _safe_str(_get(export, "kind")),
            })
        return out

    old_exports, new_exports = normalise(old), normalise(new)
    added = [new_exports[key] for key in new_exports if key not in old_exports]
    removed = [old_exports[key] for key in old_exports if key not in new_exports]
    changed: List[Dict[str, Any]] = []
    for key in _sorted_dict_keys({k: True for k in
                                  set(old_exports) & set(new_exports)}):
        old_rec, new_rec = old_exports[key], new_exports[key]
        if old_rec["va"] != new_rec["va"] or old_rec["kind"] != new_rec["kind"]:
            changed.append({
                "name": new_rec["name"] or old_rec["name"],
                "old_va": old_rec["va"], "new_va": new_rec["va"],
                "old_kind": old_rec["kind"], "new_kind": new_rec["kind"],
            })
    added.sort(key=lambda item: item["name"].lower())
    removed.sort(key=lambda item: item["name"].lower())
    return {
        "added": added[:MAX_LIST_DETAILS],
        "removed": removed[:MAX_LIST_DETAILS],
        "changed": changed[:MAX_LIST_DETAILS],
        "counts": {"added": len(added), "removed": len(removed),
                   "changed": len(changed), "old_total": len(old_exports),
                   "new_total": len(new_exports)},
        "truncated": len(added) > MAX_LIST_DETAILS or len(removed) > MAX_LIST_DETAILS,
    }


def _string_value(entry: Any) -> str:
    if isinstance(entry, dict):
        return _safe_str(entry.get("value"))
    return _safe_str(entry)


def _string_score(value: str) -> int:
    lowered = value.lower()
    score = min(len(value), 200) // 4
    for marker in _INTERESTING_MARKERS:
        if marker in lowered:
            score += 12
    if any(ord(char) > 127 for char in value):
        score += 2
    return score


def _diff_strings(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    old_entries = _get_list(old, "strings")
    new_entries = _get_list(new, "strings")
    old_counter = Counter(_string_value(entry) for entry in old_entries
                          if _string_value(entry))
    new_counter = Counter(_string_value(entry) for entry in new_entries
                          if _string_value(entry))
    added_counter = new_counter - old_counter
    removed_counter = old_counter - new_counter
    added_total = sum(added_counter.values())
    removed_total = sum(removed_counter.values())

    seen_added: set = set()
    sample_added: List[Dict[str, Any]] = []
    interesting: List[Tuple[int, str]] = []
    for entry in new_entries:
        value = _string_value(entry)
        if not value or value not in added_counter or value in seen_added:
            continue
        seen_added.add(value)
        if len(sample_added) < MAX_STRING_SAMPLES * 2:
            sample_added.append({"value": value[:400],
                                 "kind": _safe_str(_get(entry, "kind")),
                                 "offset": _to_int(_get(entry, "offset"))})
        interesting.append((_string_score(value), value))
    seen_removed: set = set()
    sample_removed: List[Dict[str, Any]] = []
    for entry in old_entries:
        value = _string_value(entry)
        if not value or value not in removed_counter or value in seen_removed:
            continue
        seen_removed.add(value)
        if len(sample_removed) < MAX_STRING_SAMPLES:
            sample_removed.append({"value": value[:400],
                                   "kind": _safe_str(_get(entry, "kind")),
                                   "offset": _to_int(_get(entry, "offset"))})
    interesting.sort(key=lambda item: (-item[0], item[1]))
    top_interesting = [{"value": value[:400], "score": score}
                       for score, value in interesting[:MAX_STRING_SAMPLES]]
    categories = _get_dict(_get_dict(new, "tool_results"), "strings_categories")
    return {
        "added": added_total,
        "removed": removed_total,
        "sample_added": sample_added[:MAX_STRING_SAMPLES],
        "sample_removed": sample_removed,
        "top_interesting": top_interesting,
        "counts": {
            "old": len(old_entries), "new": len(new_entries),
            "old_unique": len(old_counter), "new_unique": len(new_counter),
        },
        "categories": categories if isinstance(categories, dict) else {},
    }


def _finding_key(finding: Any) -> Tuple[str, str]:
    title = _safe_str(_get(finding, "title")).strip()
    detail = _safe_str(_get(finding, "detail")).strip()
    return title, detail[:300]


def _finding_brief(finding: Any) -> Dict[str, Any]:
    return {
        "level": _safe_str(_get(finding, "level")) or "info",
        "title": _safe_str(_get(finding, "title")),
        "detail": _safe_str(_get(finding, "detail")),
        "source": _safe_str(_get(finding, "source")),
    }


def _diff_findings(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    old_findings = _get_list(old, "findings")
    new_findings = _get_list(new, "findings")
    old_map: Dict[Tuple[str, str], Any] = {}
    for finding in old_findings:
        old_map.setdefault(_finding_key(finding), finding)
    new_map: Dict[Tuple[str, str], Any] = {}
    for finding in new_findings:
        new_map.setdefault(_finding_key(finding), finding)
    added = [_finding_brief(new_map[key]) for key in new_map if key not in old_map]
    removed = [_finding_brief(old_map[key]) for key in old_map if key not in new_map]
    changed: List[Dict[str, Any]] = []
    for key in _sorted_dict_keys({k: True for k in set(old_map) & set(new_map)}):
        old_rec, new_rec = old_map[key], new_map[key]
        old_level = _safe_str(_get(old_rec, "level")) or "info"
        new_level = _safe_str(_get(new_rec, "level")) or "info"
        if old_level != new_level:
            changed.append({"title": _safe_str(_get(new_rec, "title")),
                            "detail": _safe_str(_get(new_rec, "detail")),
                            "old_level": old_level, "new_level": new_level})
    level_order = {"risk": 0, "warn": 1, "notice": 2, "info": 3}
    added.sort(key=lambda f: (level_order.get(f["level"], 9), f["title"]))
    removed.sort(key=lambda f: (level_order.get(f["level"], 9), f["title"]))
    risk_added = sum(1 for f in added if f["level"] == "risk")
    return {
        "added": added[:MAX_LIST_DETAILS],
        "removed": removed[:MAX_LIST_DETAILS],
        "changed": changed[:MAX_LIST_DETAILS],
        "counts": {"added": len(added), "removed": len(removed),
                   "changed": len(changed), "old_total": len(old_findings),
                   "new_total": len(new_findings),
                   "risk_added": risk_added},
    }


def _diff_artifacts(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    def normalise(rep: Dict[str, Any]) -> Dict[Tuple[str, str], Dict[str, Any]]:
        out: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for artifact in _get_list(rep, "artifacts"):
            kind = _safe_str(_get(artifact, "kind"))
            path = _safe_str(_get(artifact, "path"))
            key = (kind, os.path.basename(path) or path)
            out.setdefault(key, {"kind": kind, "path": path,
                                 "size": _to_int(_get(artifact, "size"))})
        return out

    old_artifacts, new_artifacts = normalise(old), normalise(new)
    added = [new_artifacts[key] for key in new_artifacts if key not in old_artifacts]
    removed = [old_artifacts[key] for key in old_artifacts if key not in new_artifacts]
    old_total = len(_get_list(old, "artifacts"))
    new_total = len(_get_list(new, "artifacts"))
    return {
        "added": added[:MAX_LIST_DETAILS],
        "removed": removed[:MAX_LIST_DETAILS],
        "old": old_total, "new": new_total, "delta": new_total - old_total,
        "counts": {"added": len(added), "removed": len(removed)},
    }


def _child_display_name(child: Any, index: int) -> str:
    path = _safe_str(_get(child, "path"))
    name = os.path.basename(path.rstrip("/")) if path else ""
    return name or _safe_str(_get(child, "format")) or f"child#{index}"


def _child_key(child: Any, index: int) -> Tuple[str, str, str, int]:
    return (_child_display_name(child, index).lower(),
            _safe_str(_get(child, "format")),
            _safe_str(_get(child, "subformat")), index)


def _child_brief(child: Any, name: str) -> Dict[str, Any]:
    return {
        "name": name,
        "path": _safe_str(_get(child, "path")),
        "format": _safe_str(_get(child, "format")),
        "subformat": _safe_str(_get(child, "subformat")),
        "arch": _safe_str(_get(child, "arch")),
        "size": _to_int(_get(child, "size")),
        "size_human": human_size(_to_int(_get(child, "size"))),
        "functions": len(_get_list(child, "functions")),
        "imports": len(_get_list(child, "imports")),
        "strings": len(_get_list(child, "strings")),
        "findings": len(_get_list(child, "findings")),
        "children": len(_get_list(child, "children")),
    }


def _diff_children(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    old_children = [_child_brief(child, _child_display_name(child, i))
                    for i, child in enumerate(_get_list(old, "children"))
                    if isinstance(child, dict)]
    new_children = [_child_brief(child, _child_display_name(child, i))
                    for i, child in enumerate(_get_list(new, "children"))
                    if isinstance(child, dict)]
    old_map: Dict[str, Dict[str, Any]] = {}
    for child in old_children:
        key = f"{child['name']}|{child['format']}|{child['subformat']}"
        old_map.setdefault(key, child)
    new_map: Dict[str, Dict[str, Any]] = {}
    for child in new_children:
        key = f"{child['name']}|{child['format']}|{child['subformat']}"
        new_map.setdefault(key, child)
    added = [new_map[key] for key in new_map if key not in old_map]
    removed = [old_map[key] for key in old_map if key not in new_map]
    changed: List[Dict[str, Any]] = []
    for key in _sorted_dict_keys({k: True for k in set(old_map) & set(new_map)}):
        old_rec, new_rec = old_map[key], new_map[key]
        delta = {field: new_rec[field] - old_rec[field]
                 for field in ("size", "functions", "imports", "strings", "findings")
                 if new_rec[field] != old_rec[field]}
        if delta:
            changed.append({"name": new_rec["name"], "format": new_rec["format"],
                            "delta": delta, "old": old_rec, "new": new_rec})
    added.sort(key=lambda c: c["name"])
    removed.sort(key=lambda c: c["name"])
    return {
        "added": added[:MAX_CHILD_DETAILS],
        "removed": removed[:MAX_CHILD_DETAILS],
        "changed": changed[:MAX_CHILD_DETAILS],
        "counts": {"added": len(added), "removed": len(removed),
                   "changed": len(changed), "old_total": len(old_children),
                   "new_total": len(new_children)},
    }


# --------------------------------------------------------------- risk / sbom
def _risk_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    tool_results = _get_dict(rep, "tool_results")
    raw = tool_results.get("risk")
    if raw is None:
        raw = rep.get("risk")
    if raw is None:
        return {"present": False, "score": None, "band": "", "reasons": []}
    if isinstance(raw, bool):
        return {"present": False, "score": None, "band": "", "reasons": []}
    if isinstance(raw, (int, float)):
        score = float(raw)
        return {"present": True, "score": score, "band": "",
                "reasons": []}
    if isinstance(raw, dict):
        reasons = raw.get("reasons")
        if not isinstance(reasons, list):
            reasons = []
        return {
            "present": True,
            "score": _to_float(raw.get("score")),
            "band": _safe_str(raw.get("band")),
            "reasons": [str(reason) for reason in reasons if reason is not None],
        }
    return {"present": False, "score": None, "band": "", "reasons": []}


def _diff_risk(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    old_risk = _risk_of(old)
    new_risk = _risk_of(new)
    present = old_risk["present"] or new_risk["present"]
    old_reasons = set(old_risk["reasons"])
    new_reasons = set(new_risk["reasons"])
    delta: Optional[float] = None
    if old_risk["present"] and new_risk["present"]:
        delta = round(_to_float(new_risk["score"]) - _to_float(old_risk["score"]), 2)
    return {
        "present": present,
        "old": old_risk,
        "new": new_risk,
        "delta": delta,
        "band_changed": bool(new_risk["band"] and old_risk["band"]
                             and new_risk["band"] != old_risk["band"]),
        "reasons_added": sorted(new_reasons - old_reasons)[:MAX_LIST_DETAILS],
        "reasons_removed": sorted(old_reasons - new_reasons)[:MAX_LIST_DETAILS],
    }


def _components_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    tool_results = _get_dict(rep, "tool_results")
    raw = tool_results.get("components")
    # tool_results["components"] is a wrapper dict: {"components": [...], ...}
    if isinstance(raw, dict):
        raw = raw.get("components")
    if not isinstance(raw, list):
        raw = rep.get("components")
        if isinstance(raw, dict):
            raw = raw.get("components")
    if not isinstance(raw, list):
        apk = tool_results.get("apk")
        raw = apk.get("components") if isinstance(apk, dict) else None
    out: List[Dict[str, Any]] = []
    for item in raw or []:
        if isinstance(item, str):
            out.append({"name": item, "version": "", "confidence": "",
                        "source": "", "evidence": ""})
        elif isinstance(item, dict):
            out.append({
                "name": _safe_str(item.get("name") or item.get("product")),
                "version": _safe_str(item.get("version")),
                "confidence": _safe_str(item.get("confidence")),
                "source": _safe_str(item.get("source")),
                "evidence": _safe_str(item.get("evidence")),
            })
    return out


def _component_key(component: Dict[str, Any]) -> Tuple[str, str]:
    return (component["name"].lower(), component["version"].lower())


def _component_brief(component: Dict[str, Any]) -> Dict[str, Any]:
    return {"name": component["name"], "version": component["version"],
            "confidence": component["confidence"], "source": component["source"]}


def _diff_components(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    old_components = _components_of(old)
    new_components = _components_of(new)
    old_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for component in old_components:
        if component["name"]:
            old_map.setdefault(_component_key(component), component)
    new_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for component in new_components:
        if component["name"]:
            new_map.setdefault(_component_key(component), component)
    old_names = {component["name"].lower() for component in old_map.values()}
    new_names = {component["name"].lower() for component in new_map.values()}
    added = [component for key, component in new_map.items()
             if key not in old_map and component["name"].lower() not in old_names]
    removed = [component for key, component in old_map.items()
               if key not in new_map and component["name"].lower() not in new_names]
    # same product, different version (reported under ``changed``, not +/-)
    old_by_name: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    new_by_name: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for component in old_map.values():
        old_by_name[component["name"].lower()].append(component)
    for component in new_map.values():
        new_by_name[component["name"].lower()].append(component)
    changed: List[Dict[str, Any]] = []
    for name in _sorted_dict_keys({n: True for n in
                                   set(old_by_name) & set(new_by_name)}):
        old_versions = sorted({c["version"] for c in old_by_name[name]})
        new_versions = sorted({c["version"] for c in new_by_name[name]})
        if old_versions != new_versions:
            changed.append({
                "name": new_by_name[name][0]["name"],
                "old_version": ", ".join(old_versions),
                "new_version": ", ".join(new_versions),
                "source": new_by_name[name][0]["source"],
            })
    added.sort(key=lambda c: (c["name"].lower(), c["version"]))
    removed.sort(key=lambda c: (c["name"].lower(), c["version"]))
    return {
        "added": [_component_brief(c) for c in added[:MAX_COMPONENT_DETAILS]],
        "removed": [_component_brief(c) for c in removed[:MAX_COMPONENT_DETAILS]],
        "changed": changed[:MAX_COMPONENT_DETAILS],
        "counts": {"added": len(added), "removed": len(removed),
                   "changed": len(changed),
                   "old_total": len(old_components),
                   "new_total": len(new_components)},
    }


# --------------------------------------------------------------------- public
def diff_reports(old: Any, new: Any) -> Dict[str, Any]:
    """Compare two reports and return a stable, deterministic diff dict.

    ``old``/``new`` may be report dicts (``Report.to_dict()`` shape), ``Report``
    objects or paths to ``report.json`` files.  Never raises on malformed input.
    """
    old_report = _coerce_report(old)
    new_report = _coerce_report(new)

    old_summary = _report_summary(old_report)
    new_summary = _report_summary(new_report)
    changed = _diff_identity(old_report, new_report)
    old_fns, _old_fns_total = _normalise_functions(old_report, MAX_FUNCTIONS_COMPARED)
    new_fns, _new_fns_total = _normalise_functions(new_report, MAX_FUNCTIONS_COMPARED)
    functions = _function_matches(old_fns, new_fns)
    sections = _diff_sections(old_report, new_report)
    imports = _diff_imports(old_report, new_report)
    exports = _diff_exports(old_report, new_report)
    strings = _diff_strings(old_report, new_report)
    findings = _diff_findings(old_report, new_report)
    artifacts = _diff_artifacts(old_report, new_report)
    children = _diff_children(old_report, new_report)
    risk = _diff_risk(old_report, new_report)
    components = _diff_components(old_report, new_report)

    old_omitted = max(0, old_summary["functions"] - functions["counts"]["old_total"])
    new_omitted = max(0, new_summary["functions"] - functions["counts"]["new_total"])
    counts = functions["counts"]
    summary: Dict[str, Any] = {
        "same_sha256": bool(old_summary["sha256"]
                            and old_summary["sha256"] == new_summary["sha256"]),
        "same_path": old_summary["path"] == new_summary["path"],
        "old_functions": old_summary["functions"],
        "new_functions": new_summary["functions"],
        "n_added_functions": counts["added"],
        "n_removed_functions": counts["removed"],
        "n_renamed_functions": counts["renamed"],
        "n_resized_functions": counts["resized"],
        "n_matched_functions": counts["matched"],
        "n_omitted_functions_old": old_omitted,
        "n_omitted_functions_new": new_omitted,
        "n_added_imports": imports["counts"]["added"],
        "n_removed_imports": imports["counts"]["removed"],
        "n_added_exports": exports["counts"]["added"],
        "n_removed_exports": exports["counts"]["removed"],
        "n_added_sections": sections["counts"]["added"],
        "n_removed_sections": sections["counts"]["removed"],
        "n_changed_sections": sections["counts"]["changed"],
        "n_new_findings": findings["counts"]["added"],
        "n_gone_findings": findings["counts"]["removed"],
        "n_risk_level_findings_added": findings["counts"]["risk_added"],
        "n_added_strings": strings["added"],
        "n_removed_strings": strings["removed"],
        "n_added_children": children["counts"]["added"],
        "n_removed_children": children["counts"]["removed"],
        "n_changed_children": children["counts"]["changed"],
        "n_added_components": components["counts"]["added"],
        "n_removed_components": components["counts"]["removed"],
        "n_changed_components": components["counts"]["changed"],
        "size_delta": new_summary["size"] - old_summary["size"],
        "risk_delta": risk["delta"],
        "risk_band_changed": risk["band_changed"],
        "has_changes": False,
    }
    summary["has_changes"] = _has_changes(summary, changed)
    summary["verdict"] = _verdict(summary, changed)
    return {
        "old": old_summary,
        "new": new_summary,
        "changed": changed,
        "findings_added": findings["added"],
        "findings_removed": findings["removed"],
        "findings_changed": findings["changed"],
        "functions": functions,
        "sections": sections,
        "imports": imports,
        "exports": exports,
        "strings": strings,
        "findings": findings,
        "artifacts": artifacts,
        "children": children,
        "risk": risk,
        "components": components,
        "summary": summary,
        "limits": {
            "max_functions_compared": MAX_FUNCTIONS_COMPARED,
            "max_function_details": MAX_FUNCTION_DETAILS,
            "max_list_details": MAX_LIST_DETAILS,
            "heuristic_skipped": functions.get("heuristic_skipped", False),
        },
    }


def diff_files(old_path: str, new_path: str) -> Dict[str, Any]:
    """Load two ``report.json`` files and diff them."""
    return diff_reports(_coerce_report(old_path), _coerce_report(new_path))


def _has_changes(summary: Dict[str, Any], changed: Dict[str, Any]) -> bool:
    if changed:
        return True
    for key, value in summary.items():
        if key in ("same_sha256", "same_path", "has_changes", "verdict",
                   "old_functions", "new_functions", "n_matched_functions",
                   "n_omitted_functions_old", "n_omitted_functions_new",
                   "risk_delta", "risk_band_changed"):
            continue
        if isinstance(value, bool):
            if value:
                return True
        elif isinstance(value, (int, float)) and value:
            return True
    return False


def _verdict(summary: Dict[str, Any], changed: Dict[str, Any]) -> str:
    if not summary["has_changes"]:
        if summary["same_sha256"]:
            return "两个报告完全一致（sha256 相同），无差异。"
        return "文件内容不同但结构化差异为空（仅元数据/时间戳等非结构化字段变化）。"
    parts: List[str] = []

    def add(label: str, count: int) -> None:
        if count:
            parts.append(f"{count:+d} {label}")

    add("函数", summary["n_added_functions"] - summary["n_removed_functions"])
    if summary["n_renamed_functions"]:
        parts.append(f"~{summary['n_renamed_functions']} 函数改名/移动")
    if summary["n_resized_functions"]:
        parts.append(f"±{summary['n_resized_functions']} 函数大小变化")
    add("导入", summary["n_added_imports"] - summary["n_removed_imports"])
    add("导出", summary["n_added_exports"] - summary["n_removed_exports"])
    if summary["n_new_findings"]:
        detail = f"新增 {summary['n_new_findings']} 个发现项"
        if summary["n_risk_level_findings_added"]:
            detail += f"（{summary['n_risk_level_findings_added']} 个风险级）"
        parts.append(detail)
    if summary["n_gone_findings"]:
        parts.append(f"消失 {summary['n_gone_findings']} 个发现项")
    if summary["n_changed_sections"]:
        parts.append(f"{summary['n_changed_sections']} 个 section 变化")
    if summary["n_added_strings"] or summary["n_removed_strings"]:
        parts.append(f"字符串 +{summary['n_added_strings']}/-{summary['n_removed_strings']}")
    if summary["risk_delta"] not in (None, 0, 0.0):
        parts.append(f"风险分 {summary['risk_delta']:+.1f}")
    if summary["risk_band_changed"]:
        parts.append("风险等级变化")
    if summary["n_added_components"] or summary["n_removed_components"]:
        parts.append(f"组件 +{summary['n_added_components']}/-{summary['n_removed_components']}")
    if summary["n_changed_components"]:
        parts.append(f"{summary['n_changed_components']} 个组件版本变化")
    if not parts and changed:
        fields = ", ".join(sorted(changed)[:6])
        extra = "" if len(changed) <= 6 else f" 等 {len(changed)} 项"
        parts.append(f"元数据/格式字段变化（{fields}{extra}）")
    same_scope = (summary["n_added_functions"] == 0
                  and summary["n_removed_functions"] == 0)
    if summary["same_sha256"] or same_scope:
        prefix = "版本差异"
    elif summary["n_added_functions"] >= summary["n_removed_functions"]:
        prefix = "版本升级"
    else:
        prefix = "版本回退"
    if not parts:
        return "版本差异：结构化字段无变化。"
    return prefix + "：" + " / ".join(parts)


# --------------------------------------------------------------- rendering
def render_json(diff: Dict[str, Any]) -> str:
    """Stable JSON rendering of a diff (UTF-8, pretty printed)."""
    return json.dumps(diff, ensure_ascii=False, indent=2, default=str)


def _fmt_hex(value: Any) -> str:
    text = _safe_str(value)
    return f"`{text}`" if text else "—"


def render_markdown(diff: Dict[str, Any]) -> str:
    """Human-friendly Markdown rendering of :func:`diff_reports` output."""
    diff = diff if isinstance(diff, dict) else {}
    summary = _get_dict(diff, "summary")
    old = _get_dict(diff, "old")
    new = _get_dict(diff, "new")
    lines: List[str] = []
    add = lines.append

    add(f"# revdec diff: `{_clip(old.get('name') or 'old', 80)}` → "
        f"`{_clip(new.get('name') or 'new', 80)}`")
    add("")
    add(f"**{summary.get('verdict') or '无差异'}**")
    add("")

    add("## 报告概览 (identity)")
    add("")
    add(_row("field", "old", "new"))
    add(_row("---", "---", "---"))
    for label, key in (("file", "name"), ("path", "path"), ("sha256", "sha256"),
                       ("size", "size_human"), ("format", "format"),
                       ("arch", "arch"), ("compiler", "compiler"),
                       ("entrypoint", "entrypoint"),
                       ("image base", "image_base"), ("profile", "profile"),
                       ("functions", "functions"), ("imports", "imports"),
                       ("exports", "exports"), ("strings", "strings"),
                       ("sections", "sections"), ("children", "children"),
                       ("findings", "findings"), ("artifacts", "artifacts")):
        old_value = old.get(key)
        new_value = new.get(key)
        if key in ("entrypoint", "image_base"):
            old_value, new_value = _fmt_hex(old_value), _fmt_hex(new_value)
        marker = ""
        if old_value != new_value:
            marker = " **Δ**"
        add(_row(label, _clip(old_value, 120) or "—",
                 (_clip(new_value, 120) or "—") + marker))
    old_size = _to_int(old.get("size"))
    new_size = _to_int(new.get("size"))
    if old_size != new_size:
        add("")
        add(f"size: {human_size(old_size)} → {human_size(new_size)} "
            f"({new_size - old_size:+d} bytes)")
    if summary.get("same_sha256"):
        add("")
        add("> sha256 相同：两份报告来自同一个二进制（可能只是分析 profile 不同）。")

    changed = _get_dict(diff, "changed")
    if changed:
        add("")
        add(f"## 变更字段 (changed fields: {len(changed)})")
        add("")
        add(_row("field", "old", "new"))
        add(_row("---", "---", "---"))
        for field in _sorted_dict_keys(changed):
            item = changed[field] if isinstance(changed[field], dict) else {}
            add(_row(field, _clip(item.get("old"), 160) or "—",
                     _clip(item.get("new"), 160) or "—"))

    # ---- sections --------------------------------------------------------
    sections = _get_dict(diff, "sections")
    section_counts = _get_dict(sections, "counts")
    add("")
    add(f"## Sections (+{section_counts.get('added', 0)} / "
        f"-{section_counts.get('removed', 0)} / "
        f"~{section_counts.get('changed', 0)})")
    add("")
    changed_sections = _get_list(sections, "changed")
    if changed_sections:
        add(_row("name", "fields", "vsize Δ", "entropy old→new (Δ)", "flags"))
        add(_row("---", "---", "---", "---", "---"))
        for item in changed_sections[:40]:
            old_rec = _get_dict(item, "old")
            new_rec = _get_dict(item, "new")
            add(_row(_clip(item.get("name"), 60),
                     ", ".join(_get_list(item, "fields")),
                     f"{new_rec.get('vsize', 0) - old_rec.get('vsize', 0):+d}",
                     f"{old_rec.get('entropy', 0):.3f} → "
                     f"{new_rec.get('entropy', 0):.3f} "
                     f"({_to_float(item.get('entropy_delta')):+.3f})",
                     _clip(", ".join(_get_list(new_rec, "flags")), 60)))
        if len(changed_sections) > 40:
            add(f"\n_... {len(changed_sections) - 40} more changed sections_")
    for label, key in (("新增 sections", "added"), ("删除 sections", "removed")):
        entries = _get_list(sections, key)
        if entries:
            add("")
            add(f"**{label}**: " + ", ".join(
                f"`{_clip(entry.get('name'), 40)}`" for entry in entries[:40]))
            if len(entries) > 40:
                add(f"_... {len(entries) - 40} more_")

    # ---- imports ---------------------------------------------------------
    imports = _get_dict(diff, "imports")
    import_counts = _get_dict(imports, "counts")
    add("")
    add(f"## Imports (+{import_counts.get('added', 0)} / "
        f"-{import_counts.get('removed', 0)})")
    add("")
    added_imports = _get_list(imports, "added")
    removed_imports = _get_list(imports, "removed")
    modules_added = _get_list(imports, "modules_added")
    modules_removed = _get_list(imports, "modules_removed")
    if modules_added:
        add("**新增模块**: " + ", ".join(f"`{m}`" for m in modules_added[:20]))
    if modules_removed:
        add("**消失模块**: " + ", ".join(f"`{m}`" for m in modules_removed[:20]))
    if added_imports or removed_imports:
        add("")
        add(_row("change", "module", "name"))
        add(_row("---", "---", "---"))
        for item in added_imports[:40]:
            add(_row("+", _clip(item.get("module"), 40),
                     _clip(item.get("name") or f"#{item.get('ordinal')}", 60)))
        for item in removed_imports[:40]:
            add(_row("-", _clip(item.get("module"), 40),
                     _clip(item.get("name") or f"#{item.get('ordinal')}", 60)))
        remaining = (len(added_imports) + len(removed_imports)) - 80
        if remaining > 0:
            add(f"\n_... {remaining} more import changes_")
    else:
        add("_无导入变化_")

    # ---- exports ---------------------------------------------------------
    exports = _get_dict(diff, "exports")
    export_counts = _get_dict(exports, "counts")
    if (export_counts.get("added") or export_counts.get("removed")
            or export_counts.get("changed")):
        add("")
        add(f"## Exports (+{export_counts.get('added', 0)} / "
            f"-{export_counts.get('removed', 0)} / "
            f"~{export_counts.get('changed', 0)})")
        add("")
        for item in _get_list(exports, "added")[:30]:
            add(f"* + `{_clip(item.get('name'), 80)}` @ "
                f"{_fmt_hex(item.get('va'))}")
        for item in _get_list(exports, "removed")[:30]:
            add(f"* - `{_clip(item.get('name'), 80)}` @ "
                f"{_fmt_hex(item.get('va'))}")
        for item in _get_list(exports, "changed")[:20]:
            add(f"* ~ `{_clip(item.get('name'), 80)}`: "
                f"{_fmt_hex(item.get('old_va'))} → {_fmt_hex(item.get('new_va'))}")

    # ---- functions -------------------------------------------------------
    functions = _get_dict(diff, "functions")
    fn_counts = _get_dict(functions, "counts")
    add("")
    add(f"## Functions (+{fn_counts.get('added', 0)} / "
        f"-{fn_counts.get('removed', 0)} / "
        f"~{fn_counts.get('renamed', 0)} renamed / "
        f"±{fn_counts.get('resized', 0)} resized; "
        f"matched {fn_counts.get('matched', 0)} of "
        f"{fn_counts.get('old_total', 0)}→{fn_counts.get('new_total', 0)})")
    if functions.get("heuristic_skipped"):
        add("")
        add("> 函数数量过大，已跳过\"常量位移\"重命名启发式（仅做 VA/名字匹配）。")
    added_functions = _get_list(functions, "added")
    removed_functions = _get_list(functions, "removed")
    if added_functions:
        add("")
        add(f"### 新增函数 Top {min(len(added_functions), 20)}（按大小）")
        add("")
        add(_row("name", "va", "size", "instr"))
        add(_row("---", "---", "---", "---"))
        for item in added_functions[:20]:
            add(_row(_clip(item.get("name"), 70), _fmt_hex(item.get("va")),
                     item.get("size"), item.get("n_instr")))
        if fn_counts.get("added", 0) > 20:
            add(f"\n_... {fn_counts.get('added', 0) - 20} more added functions_")
    if removed_functions:
        add("")
        add(f"### 删除函数 Top {min(len(removed_functions), 20)}（按大小）")
        add("")
        add(_row("name", "va", "size", "instr"))
        add(_row("---", "---", "---", "---"))
        for item in removed_functions[:20]:
            add(_row(_clip(item.get("name"), 70), _fmt_hex(item.get("va")),
                     item.get("size"), item.get("n_instr")))
        if fn_counts.get("removed", 0) > 20:
            add(f"\n_... {fn_counts.get('removed', 0) - 20} more removed functions_")
    renamed = _get_list(functions, "renamed")
    if renamed:
        add("")
        add(f"### 改名 / 移动 ({len(renamed)} shown)")
        add("")
        add(_row("kind", "old", "new", "va / shift", "size"))
        add(_row("---", "---", "---", "---", "---"))
        for item in renamed[:30]:
            va_text = _fmt_hex(item.get("old_va"))
            if item.get("shift") is not None:
                va_text = f"shift {_to_int(item.get('shift')):+#x}"
            add(_row(item.get("kind"), _clip(item.get("old_name"), 60),
                     _clip(item.get("new_name"), 60),
                     f"{_fmt_hex(item.get('old_va'))} → "
                     f"{_fmt_hex(item.get('new_va'))}", item.get("size")))
        if len(renamed) > 30:
            add(f"\n_... {len(renamed) - 30} more_")
    resized = _get_list(functions, "resized")
    if resized:
        add("")
        add(f"### 大小变化 Top {min(len(resized), 20)}")
        add("")
        add(_row("name", "va", "old size", "new size", "Δ", "instr Δ"))
        add(_row("---", "---", "---", "---", "---", "---"))
        for item in resized[:20]:
            add(_row(_clip(item.get("name"), 70), _fmt_hex(item.get("va")),
                     item.get("old_size"), item.get("new_size"),
                     f"{_to_int(item.get('delta')):+d}",
                     f"{_to_int(item.get('n_instr_delta')):+d}"))
        if len(resized) > 20:
            add(f"\n_... {len(resized) - 20} more resized functions_")

    # ---- strings ---------------------------------------------------------
    strings = _get_dict(diff, "strings")
    add("")
    add(f"## Strings (unique values +{strings.get('added', 0)} / "
        f"-{strings.get('removed', 0)})")
    add("")
    top_interesting = _get_list(strings, "top_interesting")
    if top_interesting:
        add("新增字符串（interesting Top 15）:")
        add("")
        for item in top_interesting[:15]:
            add(f"* `{_clip(item.get('value'), 200)}` _(score {item.get('score')})_")
    else:
        add("_无新增字符串_")
    sample_removed = _get_list(strings, "sample_removed")
    if sample_removed:
        add("")
        add("消失字符串（前 10）:")
        add("")
        for item in sample_removed[:10]:
            add(f"* `{_clip(item.get('value'), 160)}`")

    # ---- findings --------------------------------------------------------
    findings = _get_dict(diff, "findings")
    finding_counts = _get_dict(findings, "counts")
    add("")
    add(f"## Findings (新增 {finding_counts.get('added', 0)} / "
        f"消失 {finding_counts.get('removed', 0)} / "
        f"等级变化 {finding_counts.get('changed', 0)})")
    add("")
    icons = {"risk": "🔴", "warn": "🟠", "notice": "🔵", "info": "·"}
    added_findings = _get_list(findings, "added")
    removed_findings = _get_list(findings, "removed")
    if not added_findings and not removed_findings:
        add("_无发现项变化_")
    for finding in added_findings[:60]:
        icon = icons.get(finding.get("level"), "·")
        detail = finding.get("detail")
        detail_text = f" — {_clip(detail, 300)}" if detail else ""
        add(f"* {icon} **新增** {_clip(finding.get('title'), 120)}"
            f"{detail_text}  _({_clip(finding.get('source'), 40)})_")
    if len(added_findings) > 60:
        add(f"\n_... {len(added_findings) - 60} more new findings_")
    for finding in removed_findings[:60]:
        icon = icons.get(finding.get("level"), "·")
        detail = finding.get("detail")
        detail_text = f" — {_clip(detail, 300)}" if detail else ""
        add(f"* {icon} ~~**消失** {_clip(finding.get('title'), 120)}"
            f"{detail_text}~~  _({_clip(finding.get('source'), 40)})_")
    if len(removed_findings) > 60:
        add(f"\n_... {len(removed_findings) - 60} more gone findings_")
    for change in _get_list(findings, "changed")[:20]:
        add(f"* 等级变化 `{_clip(change.get('title'), 100)}`: "
            f"{change.get('old_level')} → {change.get('new_level')}")

    # ---- risk ------------------------------------------------------------
    risk = _get_dict(diff, "risk")
    if risk.get("present"):
        old_risk = _get_dict(risk, "old")
        new_risk = _get_dict(risk, "new")
        add("")
        add("## Risk")
        add("")
        add(_row("field", "old", "new"))
        add(_row("---", "---", "---"))
        add(_row("score", old_risk.get("score"), new_risk.get("score")))
        add(_row("band", old_risk.get("band") or "—",
                 new_risk.get("band") or "—"))
        delta = risk.get("delta")
        if delta not in (None, 0, 0.0):
            add("")
            add(f"风险分变化: **{_to_float(delta):+.1f}**")
        reasons_added = _get_list(risk, "reasons_added")
        reasons_removed = _get_list(risk, "reasons_removed")
        for reason in reasons_added[:20]:
            add(f"* + {_clip(reason, 200)}")
        for reason in reasons_removed[:20]:
            add(f"* - ~~{_clip(reason, 200)}~~")

    # ---- components ------------------------------------------------------
    components = _get_dict(diff, "components")
    component_counts = _get_dict(components, "counts")
    if (component_counts.get("added") or component_counts.get("removed")
            or component_counts.get("changed")):
        add("")
        add(f"## Components (+{component_counts.get('added', 0)} / "
            f"-{component_counts.get('removed', 0)} / "
            f"~{component_counts.get('changed', 0)} version)")
        add("")
        add(_row("change", "component", "version", "confidence", "source"))
        add(_row("---", "---", "---", "---", "---"))
        for item in _get_list(components, "added")[:30]:
            add(_row("+", _clip(item.get("name"), 60),
                     _clip(item.get("version"), 30),
                     _clip(item.get("confidence"), 20),
                     _clip(item.get("source"), 30)))
        for item in _get_list(components, "removed")[:30]:
            add(_row("-", _clip(item.get("name"), 60),
                     _clip(item.get("version"), 30),
                     _clip(item.get("confidence"), 20),
                     _clip(item.get("source"), 30)))
        for item in _get_list(components, "changed")[:30]:
            add(_row("~", _clip(item.get("name"), 60),
                     _clip(item.get("old_version"), 30) + " → " +
                     _clip(item.get("new_version"), 30),
                     "—", _clip(item.get("source"), 30)))

    # ---- children --------------------------------------------------------
    children = _get_dict(diff, "children")
    child_counts = _get_dict(children, "counts")
    if (child_counts.get("added") or child_counts.get("removed")
            or child_counts.get("changed")):
        add("")
        add(f"## Children (+{child_counts.get('added', 0)} / "
            f"-{child_counts.get('removed', 0)} / "
            f"~{child_counts.get('changed', 0)})")
        add("")
        for item in _get_list(children, "added")[:25]:
            add(f"* + `{_clip(item.get('name'), 70)}` — "
                f"{item.get('format')}/{item.get('subformat') or '-'} — "
                f"{item.get('size_human')}")
        for item in _get_list(children, "removed")[:25]:
            add(f"* - `{_clip(item.get('name'), 70)}` — "
                f"{item.get('format')}/{item.get('subformat') or '-'} — "
                f"{item.get('size_human')}")
        for item in _get_list(children, "changed")[:25]:
            delta = _get_dict(item, "delta")
            delta_text = ", ".join(f"{key} {_to_int(value):+d}"
                                   for key, value in delta.items())
            add(f"* ~ `{_clip(item.get('name'), 70)}`: {delta_text}")

    # ---- artifacts -------------------------------------------------------
    artifacts = _get_dict(diff, "artifacts")
    if artifacts.get("delta"):
        add("")
        add(f"## Artifacts ({artifacts.get('old', 0)} → "
            f"{artifacts.get('new', 0)})")
        add("")
        for item in _get_list(artifacts, "added")[:15]:
            add(f"* + [{item.get('kind')}] `{_clip(item.get('path'), 120)}`")
        for item in _get_list(artifacts, "removed")[:15]:
            add(f"* - [{item.get('kind')}] `{_clip(item.get('path'), 120)}`")

    # ---- limits ----------------------------------------------------------
    summary_omitted = (summary.get("n_omitted_functions_old", 0),
                       summary.get("n_omitted_functions_new", 0))
    if any(summary_omitted):
        add("")
        add(f"> 函数比较上限 {MAX_FUNCTIONS_COMPARED}：old 省略 "
            f"{summary_omitted[0]} 个，new 省略 {summary_omitted[1]} 个函数"
            f"（仅按数量汇总）。")
    add("")
    add(f"_revdec diff · generated deterministically; "
        f"old sha256=`{_clip(old.get('sha256'), 64) or '?'}` "
        f"new sha256=`{_clip(new.get('sha256'), 64) or '?'}`_")
    add("")
    return "\n".join(lines)


__all__ = ["diff_reports", "diff_files", "render_markdown", "render_json",
           "MAX_FUNCTIONS_COMPARED"]
