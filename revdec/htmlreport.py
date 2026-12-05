"""Self-contained single-file HTML report for a revdec report (v1.1).

Public API::

    render_html(report, out_path="", title="") -> str   # returns the HTML
    write_html(report, path, title="") -> str           # returns written path

The output embeds **all** CSS/JS/data inline (no CDN, no external files) so it
can be copied, attached or archived as one artifact.  Large tables are shipped
as compact JSON and rendered/paginated/filtered client-side by a tiny vanilla
script; the Python side caps how much is embedded so a report with tens of
thousands of functions still yields a manageable file (<20 MB by design, usually
a few hundred KB to a few MB).

Security: every piece of report text is passed through :func:`html.escape` (or
``textContent`` in JS); the JSON data block is escaped against ``</script>``
breakout.  A report containing ``<script>`` strings cannot inject markup.
"""
from __future__ import annotations

import html
import json
import os
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .util import human_size

VERSION = "1.1"

# --------------------------------------------------------------------- limits
MAX_TABLE_ROWS = 5_000          # rows embedded per big table (functions/imports/...)
MAX_CODE_BYTES = 2_000_000      # total decompiled-code bytes embedded
MAX_CODE_FUNCTIONS = 200        # decompiled functions embedded
MAX_ARTIFACTS = 500
MAX_CHILDREN = 200
MAX_FINDINGS = 500
MAX_STRING_PREVIEW = 500
MAX_TOOL_JSON = 120_000
MAX_TOOL_VALUE_PREVIEW = 5_000

_LEVEL_CN = {"risk": "风险", "warn": "警告", "notice": "注意", "info": "信息"}
_LEVEL_ORDER = {"risk": 0, "warn": 1, "notice": 2, "info": 3}
_BAND_CN = {"low": "低", "medium": "中", "high": "高", "critical": "严重",
            "info": "低", "none": "低"}


# ------------------------------------------------------------------- coercion
def _coerce_report(report: Any) -> Dict[str, Any]:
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
        except Exception:  # noqa: BLE001 - rendering must never raise
            return {}
        return out if isinstance(out, dict) else {}
    return {}


def _get(obj: Any, key: str, default: Any = None) -> Any:
    return obj.get(key, default) if isinstance(obj, dict) else default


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


def _hex(value: Any) -> str:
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


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _esc(value: Any) -> str:
    return html.escape(_text(value), quote=True)


def _brief(value: Any, limit: int = MAX_STRING_PREVIEW) -> str:
    text = _text(value)
    if len(text) <= limit:
        return text
    return text[:limit] + "…"


def _json_safe(value: Any, limit: int = MAX_TOOL_VALUE_PREVIEW) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = _text(value)
    if len(text) > limit:
        text = text[:limit] + f"… ({len(text) - limit} chars truncated)"
    return text


def _json_for_script(value: Any) -> str:
    """Compact JSON that cannot break out of an HTML ``<script>`` block.

    Escaping every ``<`` as ``\\u003c`` neutralises ``</script>``, ``<script>``
    and ``<!--`` sequences coming from report strings; ``U+2028/U+2029`` are
    escaped too because they are line terminators in older JS engines.  The
    result is still valid JSON (``json.loads`` round-trips it).
    """
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                      default=str)
    return (text.replace("<", "\\u003c")
                .replace("\u2028", "\\u2028")
                .replace("\u2029", "\\u2029"))


def _row_cells(cells: Sequence[Any], raw: bool = False) -> str:
    parts = []
    for cell in cells:
        if raw:
            parts.append(f"<td>{cell}</td>")
        else:
            parts.append(f"<td>{_esc(cell)}</td>")
    return "<tr>" + "".join(parts) + "</tr>"


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]],
           head_raw: bool = False, row_raw: bool = False,
           classes: str = "") -> str:
    out: List[str] = [f'<div class="tbl-wrap"><table class="static {classes}">']
    out.append("<thead><tr>" + "".join(
        f"<th>{h if head_raw else _esc(h)}</th>" for h in headers) + "</tr></thead>")
    out.append("<tbody>")
    for row in rows:
        out.append(_row_cells(row, raw=row_raw))
    out.append("</tbody></table></div>")
    return "".join(out)


def _card(label: str, value_html: str, extra_class: str = "") -> str:
    return (f'<div class="card {extra_class}"><div class="k">{_esc(label)}</div>'
            f'<div class="v">{value_html}</div></div>')


def _risk_info(report: Dict[str, Any]) -> Dict[str, Any]:
    tool_results = _get_dict(report, "tool_results")
    raw = tool_results.get("risk")
    if raw is None:
        raw = report.get("risk")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return {"present": True, "score": float(raw), "band": "",
                "reasons": []}
    if isinstance(raw, dict):
        reasons = raw.get("reasons")
        return {
            "present": True,
            "score": _to_float(raw.get("score")),
            "band": _text(raw.get("band")).lower(),
            "reasons": [_text(reason) for reason in reasons] if isinstance(reasons, list) else [],
        }
    return {"present": False, "score": None, "band": "", "reasons": []}


def _signature_info(report: Dict[str, Any]) -> str:
    """Best-effort human-readable signing status from any backend."""
    tool_results = _get_dict(report, "tool_results")
    bundle = _get_dict(tool_results, "bundle")
    signing = _get_dict(bundle, "signing")
    if signing:
        signed = bool(signing.get("signed"))
        adhoc = bool(signing.get("adhoc"))
        authority = _text(signing.get("authority") or "")
        if not authority:
            authorities = signing.get("authorities")
            if isinstance(authorities, list) and authorities:
                authority = _text(authorities[0])
        team = _text(signing.get("team_id") or "")
        if adhoc:
            return "adhoc 签名"
        if signed:
            text = f"已签名 · {_brief(authority, 70)}"
            if team:
                text += f" ({team})"
            return text
        return "未签名"
    for key in ("signature", "codesign"):
        value = tool_results.get(key)
        if isinstance(value, dict) and value:
            return _brief(_json_safe(value, 120), 120)
        if isinstance(value, str) and value.strip():
            return _brief(value, 120)
    security = _get_dict(tool_results, "security")
    if str(security.get("code_signature", "")).lower() in ("true", "1", "yes"):
        return "已签名（code signature 存在）"
    apk = _get_dict(tool_results, "apk")
    if apk.get("signed") is True:
        return "APK 已签名"
    if apk.get("signed") is False:
        return "APK 未签名"
    return "—"


def _profile_info(report: Dict[str, Any]) -> str:
    tool_results = _get_dict(report, "tool_results")
    budget = _get_dict(tool_results, "budget")
    bundle = _get_dict(tool_results, "bundle")
    profile = _text(budget.get("profile") or bundle.get("profile")
                    or report.get("profile") or "")
    bits: List[str] = []
    if profile:
        bits.append(profile)
    if budget:
        size_class = _text(budget.get("size_class"))
        if size_class:
            bits.append(size_class)
        max_functions = budget.get("max_functions")
        if max_functions:
            bits.append(f"max {_to_int(max_functions)} fn")
    return " · ".join(bits) or "—"


def _format_name(report: Dict[str, Any]) -> str:
    fmt = _text(_get(report, "format")) or "unknown"
    sub = _text(_get(report, "subformat"))
    return fmt + (f"/{sub}" if sub else "")


def _arch_name(report: Dict[str, Any]) -> str:
    arch = _text(_get(report, "arch"))
    bits = _to_int(_get(report, "bits"))
    if bits:
        return f"{arch} {bits}-bit".strip()
    return arch or "—"


def _basename(path: str) -> str:
    if not path:
        return ""
    return os.path.basename(path.rstrip("/")) or path


# ------------------------------------------------------------------ assets
_CSS = """
:root{--bg:#f6f7f9;--panel:#fff;--ink:#1c2430;--muted:#6b7787;--line:#dde2e9;
--accent:#2563eb;--accent-ink:#fff;--risk:#dc2626;--warn:#d97706;--notice:#2563eb;
--info:#64748b;--ok:#059669;--code:#0f172a}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:var(--bg);color:var(--ink);font:14px/1.55 -apple-system,BlinkMacSystemFont,
"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",Roboto,Helvetica,Arial,sans-serif}
code,pre,.mono{font-family:"SFMono-Regular",Consolas,"Liberation Mono",Menlo,monospace}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.hdr{background:linear-gradient(120deg,#16213b,#1e3a5f 55%,#274b73);color:#fff;padding:22px 28px}
.hdr h1{margin:0 0 4px;font-size:21px;font-weight:650;word-break:break-all}
.hdr .sub{color:#b8c6da;font-size:12.5px;word-break:break-all}
.hdr-meta{margin-top:10px;display:flex;flex-wrap:wrap;gap:8px}
.chip{display:inline-block;border-radius:999px;padding:2px 10px;font-size:12px;
background:rgba(255,255,255,.14);border:1px solid rgba(255,255,255,.22)}
main{max-width:1400px;margin:0 auto;padding:18px 22px 60px}
h2{font-size:16px;margin:0 0 10px;display:flex;gap:8px;align-items:baseline}
h2 .muted{font-size:12.5px;font-weight:400;color:var(--muted)}
.muted{color:var(--muted)}
section.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;
padding:16px 18px;margin:0 0 16px;box-shadow:0 1px 2px rgba(16,24,40,.04)}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:10px;margin-bottom:16px}
.card.kv{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin:0}
.card.kv .k{font-size:11.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.card.kv .v{margin-top:3px;font-size:13.5px;word-break:break-all}
.card.kv .v .mono{font-size:12px}
.risk-low{border-left:4px solid var(--ok)}
.risk-medium{border-left:4px solid var(--warn)}
.risk-high{border-left:4px solid #ea580c}
.risk-critical{border-left:4px solid var(--risk)}
.risk-badge{display:inline-block;padding:0 8px;border-radius:999px;color:#fff;font-size:12px}
.rb-low{background:var(--ok)}.rb-medium{background:var(--warn)}
.rb-high{background:#ea580c}.rb-critical{background:var(--risk)}.rb-none{background:var(--info)}
.badge{display:inline-block;padding:0 7px;border-radius:5px;font-size:12px;font-weight:600;color:#fff}
.b-risk{background:var(--risk)}.b-warn{background:var(--warn)}
.b-notice{background:var(--notice)}.b-info{background:var(--info)}
.tbl-wrap{overflow:auto;border:1px solid var(--line);border-radius:8px;max-height:70vh}
table{border-collapse:collapse;width:100%;font-size:13px}
table.static th,table.static td{padding:6px 9px;border-bottom:1px solid #edf0f4;text-align:left;vertical-align:top}
table.static th{background:#f2f5f9;position:sticky;top:0;font-weight:600;white-space:nowrap}
table.static tr:hover td{background:#f8fafc}
td.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.tbl-wrap table td{font-family:"SFMono-Regular",Consolas,monospace;font-size:12.2px;word-break:break-all}
table.static tr:last-child td{border-bottom:none}
.dt-tools{display:flex;gap:10px;align-items:center;margin-bottom:8px;flex-wrap:wrap}
.dt-tools input[type=search]{flex:1;min-width:220px;max-width:420px;padding:6px 10px;border:1px solid var(--line);
border-radius:7px;font-size:13px;background:#fbfcfe}
.dt-info{font-size:12px;color:var(--muted)}
.dt-foot{margin-top:8px;display:flex;justify-content:center}
button.more{padding:5px 16px;border:1px solid var(--line);border-radius:7px;background:#fff;cursor:pointer;font-size:13px}
button.more:hover{border-color:var(--accent);color:var(--accent)}
thead th.sorted-asc:after{content:" ▲";font-size:10px}
thead th.sorted-desc:after{content:" ▼";font-size:10px}
#dt-functions thead th,#dt-exports thead th,#dt-imports thead th,
#dt-strings thead th{cursor:pointer;user-select:none}
.section-note{font-size:12px;color:var(--muted);margin:6px 0 0}
.entbar{display:inline-block;height:8px;border-radius:4px;background:linear-gradient(90deg,#38bdf8,#f59e0b,#dc2626);
vertical-align:middle;margin-right:6px;min-width:1px}
details.code{border:1px solid var(--line);border-radius:8px;margin:6px 0;background:#fbfcfe}
details.code summary{cursor:pointer;padding:7px 10px;font-size:13px;font-weight:600;word-break:break-all}
details.code pre{margin:0;padding:10px 12px;background:var(--code);color:#e2e8f0;font-size:12px;
line-height:1.45;overflow:auto;max-height:460px;border-radius:0 0 8px 8px}
details.child{border:1px solid var(--line);border-radius:8px;margin:6px 0;padding:0 10px;background:#fbfcfe}
details.child summary{cursor:pointer;padding:8px 0;font-weight:600;font-size:13px}
details.child .inner{padding:0 0 10px}
details.tooljson summary{cursor:pointer;font-weight:600;color:var(--accent)}
details.tooljson pre{background:#f8fafc;border:1px solid var(--line);border-radius:8px;padding:10px;
font-size:11.5px;line-height:1.4;max-height:420px;overflow:auto;white-space:pre-wrap;word-break:break-all}
ul.list{margin:4px 0 0;padding-left:20px}
ul.list li{margin:1px 0;word-break:break-all}
.foot{color:var(--muted);font-size:12px;text-align:center;padding:18px 0 6px}
.empty{color:var(--muted);font-size:13px;padding:6px 0}
@media (max-width:720px){main{padding:12px}.hdr{padding:16px}}
@media print{.hdr{background:#16213b!important;-webkit-print-color-adjust:exact}.tbl-wrap{max-height:none}
button,#dt-search{display:none}}
"""

_JS = r"""
(function(){
  "use strict";
  var D = window.__REVDEC__ || {};
  var CHUNK = 200;
  function setup(id, spec){
    var root = document.getElementById(id);
    if (!root) return;
    var tbody = root.querySelector("tbody");
    var search = root.querySelector("input[type=search]");
    var info = root.querySelector(".dt-info");
    var more = root.querySelector("button.more");
    var heads = root.querySelectorAll("thead th");
    var cols = spec.columns || [];
    var rows = spec.rows || [];
    var cache = rows.map(function(r){ return r.join("\u0001").toLowerCase(); });
    var filtered = null, shown = 0, sortCol = -1, sortDir = 1;
    function val(col, row){
      var v = row[col.i];
      return (v === undefined || v === null) ? "" : v;
    }
    function cmpCol(col){
      return function(a, b){
        var va = val(col, a), vb = val(col, b);
        if (col.t === "n"){ va = Number(va) || 0; vb = Number(vb) || 0;
          return va < vb ? -1 : (va > vb ? 1 : 0); }
        if (col.t === "h"){ va = parseInt(va, 16) || 0; vb = parseInt(vb, 16) || 0;
          return va < vb ? -1 : (va > vb ? 1 : 0); }
        va = String(va).toLowerCase(); vb = String(vb).toLowerCase();
        return va < vb ? -1 : (va > vb ? 1 : 0);
      };
    }
    function render(){
      var frag = document.createDocumentFragment();
      var upto = Math.min(shown, filtered ? filtered.length : 0);
      for (var i = 0; i < upto; i++){
        var row = filtered[i];
        var tr = document.createElement("tr");
        for (var c = 0; c < cols.length; c++){
          var td = document.createElement("td");
          if (cols[c].t === "n") td.className = "num";
          td.textContent = String(val(cols[c], row));
          tr.appendChild(td);
        }
        frag.appendChild(tr);
      }
      tbody.textContent = "";
      tbody.appendChild(frag);
      if (info){
        info.textContent = filtered && filtered.length
          ? "显示 " + upto + " / " + filtered.length + "（共 " + rows.length + "）"
          : (rows.length ? "无匹配" : "无数据");
      }
      if (more) more.style.display = (filtered && upto < filtered.length) ? "" : "none";
    }
    function apply(){
      var q = search ? search.value.trim().toLowerCase() : "";
      if (!q){
        filtered = rows.slice();
      } else {
        filtered = [];
        for (var i = 0; i < rows.length; i++){
          if (cache[i].indexOf(q) >= 0) filtered.push(rows[i]);
        }
      }
      if (sortCol >= 0){
        var cmp = cmpCol(cols[sortCol]);
        filtered.sort(function(a, b){ return sortDir * cmp(a, b); });
      }
      shown = Math.min(CHUNK, filtered.length);
      render();
    }
    if (search){
      var timer = null;
      search.addEventListener("input", function(){
        if (timer) clearTimeout(timer);
        timer = setTimeout(apply, 90);
      });
    }
    for (var h = 0; h < heads.length; h++){
      (function(idx){
        heads[idx].addEventListener("click", function(){
          if (sortCol === idx) sortDir = -sortDir; else { sortCol = idx; sortDir = 1; }
          for (var k = 0; k < heads.length; k++){
            heads[k].classList.remove("sorted-asc", "sorted-desc");
          }
          heads[idx].classList.add(sortDir > 0 ? "sorted-asc" : "sorted-desc");
          apply();
        });
      })(h);
    }
    if (more){
      more.addEventListener("click", function(){
        shown = Math.min(shown + CHUNK * 2, filtered.length);
        render();
      });
    }
    apply();
  }
  var tables = D.tables || {};
  for (var key in tables){
    if (Object.prototype.hasOwnProperty.call(tables, key)) setup("dt-" + key, tables[key]);
  }
})();
"""


# ------------------------------------------------------------------ builders
def _table_spec(columns: Sequence[Tuple[str, str, str]],
                rows: Sequence[Sequence[Any]], total: int) -> Dict[str, Any]:
    """Build the compact JSON spec consumed by the inline table JS."""
    return {
        "columns": [{"i": index, "l": label, "t": kind}
                    for index, (label, kind) in enumerate(columns)],
        "rows": rows,
        "total": total,
    }


def _columns(*items: Tuple[str, str]) -> List[Tuple[str, str, str]]:
    """``[(label, type), ...]`` with ``type`` in ``s`` (string), ``n`` (number),
    ``h`` (hex address)."""
    return list(items)


def _data_table(key: str, columns: Sequence[Tuple[str, str, str]],
                rows: Sequence[Sequence[Any]], total: int,
                title: str, subtitle: str = "") -> str:
    head = "".join(f"<th>{_esc(label)}</th>" for label, _kind in columns)
    spec = _table_spec(columns, rows, total)
    data = _json_for_script(spec)
    note = ""
    if total > len(rows):
        note = (f'<p class="section-note">仅内嵌前 {len(rows)} / 共 {total} 行；'
                f'完整数据请查看 report.json 或 <code>revdec analyze --all-functions</code>。</p>')
    return (
        f'<section class="card" id="sec-{key}"><h2>{_esc(title)}'
        f'<span class="muted">{_esc(subtitle)}</span></h2>'
        f'<div class="dt" id="dt-{key}" data-total="{total}">'
        f'<div class="dt-tools"><input type="search" '
        f'placeholder="搜索 / filter rows... (支持任意列)">'
        f'<span class="dt-info"></span></div>'
        f'<div class="tbl-wrap"><table class="dt"><thead><tr>{head}</tr></thead>'
        f'<tbody></tbody></table></div>'
        f'<div class="dt-foot"><button class="more" type="button">显示更多</button></div>'
        f'<script type="application/json" class="dt-data" id="data-{key}">{data}</script>'
        f'</div>{note}</section>'
    )


def _collect_table_payload(html_parts: List[str],
                           payload: Dict[str, Any]) -> None:
    """Move the per-table JSON blocks into one compact payload script.

    The inline blocks are removed from the HTML so data is shipped once.
    """
    kept: List[str] = []
    for part in html_parts:
        start = part.find('<script type="application/json" class="dt-data"')
        if start < 0:
            kept.append(part)
            continue
        open_end = part.find(">", start)
        close = part.find("</script>", open_end)
        if open_end < 0 or close < 0:
            kept.append(part)
            continue
        key_start = part.find('id="data-', start)
        key_end = part.find('"', key_start + len('id="data-'))
        if key_start < 0 or key_end < 0:
            kept.append(part)
            continue
        key = part[key_start + len('id="data-'):key_end]
        payload[key] = json.loads(part[open_end + 1:close])
        kept.append(part[:start] + part[close + len("</script>"):])
    html_parts[:] = kept


def _render_static_sections(report: Dict[str, Any], *,
                            max_findings: int = MAX_FINDINGS,
                            max_children: int = MAX_CHILDREN,
                            max_artifacts: int = MAX_ARTIFACTS) -> List[str]:
    """Small tables rendered server-side (findings/sections/resources/...)."""
    parts: List[str] = []
    tool_results = _get_dict(report, "tool_results")

    # ---- findings --------------------------------------------------------
    findings = [finding for finding in _get_list(report, "findings")
                if isinstance(finding, dict)]
    parts.append('<section class="card" id="sec-findings">')
    parts.append(f'<h2>发现项 Findings<span class="muted">({len(findings)})</span></h2>')
    if findings:
        ordered = sorted(findings, key=lambda f: (
            _LEVEL_ORDER.get(_text(f.get("level")).lower(), 9),
            _text(f.get("title"))))
        rows = []
        for finding in ordered[:max_findings]:
            level = _level_key(_text(finding.get("level")))
            rows.append([
                f'<span class="badge b-{level}">'
                f'{_esc(_LEVEL_CN.get(level, level))}</span>',
                _esc(_brief(finding.get("title"), 240)),
                _esc(_brief(finding.get("detail"), 1200)),
                _esc(_brief(finding.get("source"), 60)),
            ])
        if len(ordered) > max_findings:
            rows.append(["…", f"其余 {len(ordered) - max_findings} 条已省略", "", ""])
        parts.append(_table(["级别", "标题", "详情", "来源"], rows, row_raw=True))
    else:
        parts.append('<p class="empty">无发现项。</p>')
    parts.append("</section>")

    # ---- security profile ------------------------------------------------
    security = _get_dict(tool_results, "security")
    if security:
        rows = []
        for key, value in security.items():
            if isinstance(value, (bool, str, int, float)):
                rows.append([key, _text(value)])
        if rows:
            parts.append('<section class="card" id="sec-security">'
                         '<h2>安全特性 Security profile</h2>')
            parts.append(_table(["特性", "状态"], rows))
            parts.append("</section>")

    # ---- apple runtime metadata -----------------------------------------
    apple = _get_dict(tool_results, "apple_meta")
    if apple and not apple.get("skipped"):
        swift = _get_dict(apple, "swift")
        objc = _get_dict(apple, "objc")
        counts = _get_dict(apple, "counts")
        types = [item for item in _get_list(swift, "types") if isinstance(item, dict)]
        classes = [item for item in _get_list(objc, "classes") if isinstance(item, dict)]
        categories = [item for item in _get_list(objc, "categories") if isinstance(item, dict)]
        protocol_details = [p for p in _get_list(objc, "protocol_details")
                            if isinstance(p, dict)]
        parts.append('<section class="card" id="sec-apple">'
                     '<h2>Apple 元数据 Swift/ObjC<span class="muted">'
                     f'({_esc(apple.get("arch") or "")})</span></h2>')
        parts.append(_table(["指标", "数值"], [
            ["Swift 类型", counts.get("swift_types", len(types))],
            ["Swift 协议", counts.get("swift_protocols", 0)],
            ["Swift 字段", counts.get("swift_fields", 0)],
            ["Swift 遵循关系", counts.get("swift_conformances", 0)],
            ["Swift 成员", counts.get("swift_members", 0)],
            ["Swift demangle 符号", counts.get("swift_symbols_demangled", 0)],
            ["ObjC 类", counts.get("objc_classes", len(classes))],
            ["ObjC 分类", counts.get("objc_categories", len(categories))],
            ["ObjC 方法", counts.get("objc_methods", 0)],
            ["协议方法", counts.get("objc_protocol_methods", 0)],
            ["IMP 改名", counts.get("objc_method_names", 0)],
        ]))
        if types:
            rows = []
            for item in types[:20]:
                fields = item.get("fields") or []
                rendered = ", ".join(str(f.get("name")) for f in fields[:5])
                if len(fields) > 5:
                    rendered += f" …(+{len(fields) - 5})"
                conforms = ", ".join(item.get("conforms_to") or [])
                rows.append([_esc(item.get("kind")), _esc(item.get("name")),
                             _esc(conforms), _esc(rendered)])
            parts.append('<h3>Swift 类型</h3>')
            parts.append(_table(["kind", "name", "conforms", "fields"], rows, row_raw=True))
        if classes:
            rows = []
            for item in classes[:20]:
                methods = item.get("methods") or []
                selectors = ", ".join(str(m.get("selector")) for m in methods[:4])
                total = len(methods) + len(item.get("class_methods") or [])
                rows.append([_esc(item.get("name")), _esc(item.get("superclass") or ""),
                             _esc(total), _esc(selectors)])
            parts.append('<h3>ObjC 类</h3>')
            parts.append(_table(["class", "superclass", "methods", "sample selectors"],
                                rows, row_raw=True))
        if categories:
            rows = []
            for item in categories[:20]:
                methods = item.get("methods") or []
                selectors = ", ".join(str(m.get("selector")) for m in methods[:4])
                rows.append([_esc(f"{item.get('class') or '?'}({item.get('name')})"),
                             _esc(len(methods) + len(item.get("class_methods") or [])),
                             _esc(selectors)])
            parts.append('<h3>ObjC 分类</h3>')
            parts.append(_table(["class(category)", "methods", "sample selectors"],
                                rows, row_raw=True))
        if protocol_details:
            with_methods = sum(1 for p in protocol_details
                               if p.get("methods") or p.get("class_methods"))
            parts.append(f'<p class="muted">协议 {len(protocol_details)} 个，'
                         f'其中 {with_methods} 个带方法表。</p>')
        parts.append("</section>")

    # ---- managed metadata (.NET) -----------------------------------------
    net = _get_dict(tool_results, "dotnet")
    if net and net.get("present") and net.get("types_dumped"):
        parts.append('<section class="card" id="sec-dotnet">'
                     '<h2>托管元数据 (.NET)</h2>')
        parts.append(_table(["指标", "数值"], [
            ["Assembly", f"{net.get('name', '')} {net.get('version', '')}".strip()],
            ["Runtime", net.get("runtime_version", "")],
            ["Classes", net.get("classes", 0)],
            ["Methods", net.get("methods", 0)],
            ["Types dumped", net.get("types_dumped", 0)],
        ]))
        samples = [item for item in _get_list(net, "type_samples")
                   if isinstance(item, dict)][:15]
        if samples:
            rows = [[_esc(item.get("name")), _esc(item.get("kind")),
                     _esc(item.get("base") or ""),
                     _esc(item.get("methods", 0)), _esc(item.get("fields", 0))]
                    for item in samples]
            parts.append('<h3>类型</h3>')
            parts.append(_table(["type", "kind", "base", "methods", "fields"],
                                rows, row_raw=True))
        parts.append("</section>")

    apk = _get_dict(tool_results, "apk")
    jadx = _get_dict(apk, "jadx") if apk else {}
    if jadx and jadx.get("class_dump"):
        parts.append('<section class="card" id="sec-java">'
                     '<h2>Java 类清单</h2>')
        parts.append(_table(["指标", "数值"], [
            ["Java 类", jadx.get("java_classes", 0)],
            ["包", ", ".join(jadx.get("packages") or [])],
            ["Artifact", jadx.get("class_dump", "")],
        ]))
        samples = [str(name) for name in _get_list(jadx, "class_samples")][:15]
        if samples:
            parts.append('<h3>类</h3><ul class="list">'
                         + "".join(f"<li><code>{_esc(name)}</code></li>"
                                   for name in samples) + "</ul>")
        parts.append("</section>")

    # ---- DWARF debug info ------------------------------------------------
    dwarf = _get_dict(tool_results, "debug_info")
    if dwarf and not dwarf.get("skipped"):
        counts = _get_dict(dwarf, "counts")
        parts.append('<section class="card" id="sec-dwarf">'
                     '<h2>调试信息 DWARF</h2>')
        parts.append(_table(["指标", "数值"], [
            ["编译单元", counts.get("compile_units", 0)],
            ["子程序", counts.get("functions", 0)],
            ["类型", counts.get("types", 0)],
            ["struct/union", counts.get("structs", 0)],
            ["枚举", counts.get("enums", 0)],
            ["按 low_pc 改名", dwarf.get("renamed_functions", 0)],
        ]))
        structs = [item for item in _get_list(dwarf, "types")
                   if isinstance(item, dict) and item.get("members")
                   and item.get("kind") in ("struct", "class", "union")][:12]
        if structs:
            rows = []
            for item in structs:
                members = ", ".join(
                    f"{m.get('name')}: {m.get('type')}"
                    for m in (item.get("members") or [])[:8])
                rows.append([_esc(f"{item.get('kind')} {item.get('name')}"),
                             _esc(members)])
            parts.append('<h3>结构体</h3>')
            parts.append(_table(["type", "members"], rows, row_raw=True))
        functions = [item for item in _get_list(dwarf, "functions")
                     if isinstance(item, dict)][:12]
        if functions:
            rows = []
            for item in functions:
                location = os.path.basename(str(item.get("file") or ""))
                if item.get("line"):
                    location += f":{item['line']}"
                rows.append([_esc(item.get("signature")), _esc(location)])
            parts.append('<h3>子程序</h3>')
            parts.append(_table(["signature", "source"], rows, row_raw=True))
        parts.append("</section>")

    pdb = _get_dict(tool_results, "pdb_info")
    if pdb and not pdb.get("skipped"):
        counts = _get_dict(pdb, "counts")
        parts.append('<section class="card" id="sec-pdb">'
                     '<h2>PDB 调试信息 (Windows)</h2>')
        parts.append(_table(["指标", "数值"], [
            ["PDB", os.path.basename(str(pdb.get("pdb") or ""))],
            ["类型", counts.get("types", 0)],
            ["struct/union", counts.get("structs", 0)],
            ["枚举", counts.get("enums", 0)],
            ["typedef", counts.get("typedefs", 0)],
            ["子程序", counts.get("functions", 0)],
            ["public 符号", counts.get("public_symbols", 0)],
            ["按 PDB 改名", pdb.get("renamed_functions", 0)],
        ]))
        structs = [item for item in _get_list(pdb, "types")
                   if isinstance(item, dict) and item.get("members")
                   and item.get("kind") in ("struct", "class", "union")][:12]
        if structs:
            rows = []
            for item in structs:
                members = ", ".join(
                    f"{m.get('name')}: {m.get('type')}"
                    for m in (item.get("members") or [])[:8])
                rows.append([_esc(f"{item.get('kind')} {item.get('name')}"),
                             _esc(members)])
            parts.append('<h3>结构体</h3>')
            parts.append(_table(["type", "members"], rows, row_raw=True))
        functions = [item for item in _get_list(pdb, "functions")
                     if isinstance(item, dict)][:12]
        if functions:
            rows = []
            for item in functions:
                text = item.get("prototype") or str(item.get("name"))
                address = f"0x{int(item['va']):x}" if item.get("va") is not None else ""
                source = ""
                if item.get("file"):
                    source = os.path.basename(str(item["file"]))
                    if item.get("line"):
                        source += f":{item['line']}"
                rows.append([_esc(text), _esc(address), _esc(source)])
            parts.append('<h3>子程序</h3>')
            parts.append(_table(["prototype", "address", "source"],
                                rows, row_raw=True))
        parts.append("</section>")

    rust = _get_dict(tool_results, "rust_names")
    if rust and (rust.get("demangled_functions") or rust.get("demangled_symbols")):
        parts.append('<section class="card" id="sec-rust">'
                     '<h2>Rust 符号 demangle</h2>')
        parts.append(_table(["指标", "数值"], [
            ["函数改名", rust.get("demangled_functions", 0)],
            ["符号改名", rust.get("demangled_symbols", 0)],
        ]))
        parts.append("</section>")

    # ---- sections --------------------------------------------------------
    sections = [section for section in _get_list(report, "sections")
                if isinstance(section, dict)]
    parts.append('<section class="card" id="sec-sections">')
    parts.append(f'<h2>Sections<span class="muted">({len(sections)})</span></h2>')
    if sections:
        parts.append(_entropy_table(sections))
    else:
        parts.append('<p class="empty">无 sections。</p>')
    parts.append("</section>")

    # ---- resources -------------------------------------------------------
    resources = [resource for resource in _get_list(report, "resources")
                 if isinstance(resource, dict)]
    if resources:
        parts.append('<section class="card" id="sec-resources">'
                     f'<h2>资源 Resources<span class="muted">({len(resources)})</span></h2>')
        rows = [[_esc(resource.get("kind")), _esc(_brief(resource.get("name"), 200)),
                 _esc(_hex(resource.get("offset"))),
                 _esc(resource.get("size")),
                 _esc(resource.get("language"))] for resource in resources[:500]]
        if len(resources) > 500:
            rows.append(["…", f"其余 {len(resources) - 500} 条已省略", "", "", ""])
        parts.append(_table(["类型", "名称", "偏移", "大小", "语言"], rows, row_raw=True))
        parts.append("</section>")

    # ---- libraries -------------------------------------------------------
    libraries = [lib for lib in _get_list(report, "libraries") if lib]
    if libraries:
        items = "".join(f"<li><code>{_esc(_brief(lib, 240))}</code></li>"
                        for lib in libraries[:800])
        more = ""
        if len(libraries) > 800:
            more = f'<li class="muted">… 其余 {len(libraries) - 800} 条已省略</li>'
        parts.append('<section class="card" id="sec-libraries">'
                     f'<h2>依赖库 Libraries<span class="muted">({len(libraries)})</span></h2>'
                     f'<ul class="list">{items}{more}</ul></section>')

    # ---- children --------------------------------------------------------
    children = [child for child in _get_list(report, "children")
                if isinstance(child, dict)]
    if children:
        parts.append('<section class="card" id="sec-children">')
        parts.append(f'<h2>子对象 Children<span class="muted">({len(children)})</span></h2>')
        rows = []
        for index, child in enumerate(children[:max_children]):
            name = _basename(_text(child.get("path"))) or f"child-{index + 1}"
            rows.append([
                f'<a href="#child-{index + 1}">{_esc(name)}</a>',
                _esc(_format_name(child)),
                _esc(_arch_name(child)),
                _esc(human_size(_to_int(child.get("size")))),
                _esc(len(_get_list(child, "functions"))),
                _esc(len(_get_list(child, "imports"))),
                _esc(len(_get_list(child, "strings"))),
                _esc(len(_get_list(child, "findings"))),
                _esc(_to_int(child.get("depth"))),
            ])
        if len(children) > max_children:
            rows.append([f"… 其余 {len(children) - max_children} 个已省略", "", "", "", "", "", "", "", ""])
        parts.append(_table(["名称", "格式", "架构", "大小", "函数", "导入",
                             "字符串", "发现项", "深度"], rows, row_raw=True))
        for index, child in enumerate(children[:max_children]):
            name = _basename(_text(child.get("path"))) or f"child-{index + 1}"
            parts.append(_render_child(index + 1, name, child))
        parts.append("</section>")

    # ---- artifacts -------------------------------------------------------
    artifacts = [artifact for artifact in _get_list(report, "artifacts")
                 if isinstance(artifact, dict)]
    if artifacts:
        parts.append('<section class="card" id="sec-artifacts">')
        parts.append(f'<h2>产物 Artifacts<span class="muted">({len(artifacts)})</span></h2>')
        rows = [[_esc(artifact.get("kind")),
                 f'<code>{_esc(_brief(artifact.get("path"), 400))}</code>',
                 _esc(human_size(_to_int(artifact.get("size")))),
                 _esc(_brief(artifact.get("source"), 80)),
                 _esc(_brief(artifact.get("detail"), 240))]
                for artifact in artifacts[:max_artifacts]]
        if len(artifacts) > max_artifacts:
            rows.append(["…", f"其余 {len(artifacts) - max_artifacts} 条已省略", "", "", ""])
        parts.append(_table(["类型", "路径", "大小", "来源", "说明"], rows, row_raw=True))
        parts.append("</section>")

    # ---- errors ----------------------------------------------------------
    errors = [error for error in _get_list(report, "errors")
              if isinstance(error, dict)]
    if errors:
        parts.append('<section class="card" id="sec-errors">')
        parts.append(f'<h2>错误 Errors<span class="muted">({len(errors)})</span></h2>')
        rows = [[_esc(error.get("backend")),
                 _esc(_brief(error.get("error"), 2000))] for error in errors[:200]]
        parts.append(_table(["后端", "错误"], rows, row_raw=True))
        parts.append("</section>")
    # ---- extra backend tables (unpack/carve/vm/...) ----------------------
    _render_extra_tools(parts, tool_results)

    # ---- tool results (collapsed JSON) -----------------------------------
    tool_parts: List[str] = []
    priority = ("triage", "budget", "risk", "components", "unpack_force",
                "archive", "carve", "crypto", "vm_shell", "vm_devirt", "apk",
                "ilspy", "go", "raw", "funcbounds", "rabin2", "ghidra",
                "pefile", "lief", "strings_categories", "timings", "bundle")
    seen: set = set()
    budget_used = 0
    for key in priority:
        if key not in tool_results:
            continue
        value = tool_results[key]
        if value in (None, "", [], {}):
            continue
        text = _json_safe(value)
        budget_used += len(text)
        if budget_used > MAX_TOOL_JSON:
            tool_parts.append('<p class="section-note">其余 tool_results 已截断。</p>')
            break
        seen.add(key)
        tool_parts.append(f"<details class=\"tooljson\"><summary>{_esc(key)}</summary>"
                          f"<pre>{_esc(text)}</pre></details>")
    remaining = [key for key in tool_results if key not in seen and key not in priority]
    if remaining:
        compact = {key: tool_results[key] for key in remaining[:20]}
        tool_parts.append('<details class="tooljson"><summary>其他 '
                          f'({len(remaining)})</summary><pre>'
                          f'{_esc(_json_safe(compact))}</pre></details>')
    if tool_parts:
        parts.append('<section class="card" id="sec-tools">'
                     '<h2>后端工具结果 Tool results<span class="muted">'
                     '(JSON 摘要)</span></h2>' + "".join(tool_parts) + "</section>")
    return parts


def _entropy_table(sections: Sequence[Dict[str, Any]]) -> str:
    rows: List[str] = []
    for section in sections:
        entropy = _to_float(section.get("entropy"))
        width = max(1, min(90, round(entropy / 8.0 * 90)))
        flags = ", ".join(_text(flag) for flag in _get_list(section, "flags")[:6])
        rows.append(
            "<tr>"
            f"<td>{_esc(section.get('name'))}</td>"
            f"<td>{_esc(_hex(section.get('va')))}</td>"
            f"<td class=\"num\">{_esc(section.get('vsize'))}</td>"
            f"<td>{_esc(_hex(section.get('raw_offset')))}</td>"
            f"<td class=\"num\">{_esc(section.get('raw_size'))}</td>"
            f"<td class=\"num\"><span class=\"entbar\" style=\"width:{width}px\">"
            f"</span>{entropy:.3f}</td>"
            f"<td>{_esc(flags)}</td>"
            f"<td>{_esc(section.get('md5'))}</td>"
            "</tr>")
    return ('<div class="tbl-wrap"><table class="static"><thead><tr>'
            "<th>名称</th><th>VA</th><th>虚拟大小</th><th>文件偏移</th>"
            "<th>文件大小</th><th>熵</th><th>标志</th><th>md5</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>")


def _render_child(index: int, name: str, child: Dict[str, Any]) -> str:
    inner: List[str] = []
    info_rows = [
        ["路径", _brief(child.get("path"), 400)],
        ["格式", _format_name(child)],
        ["架构", _arch_name(child)],
        ["大小", f"{human_size(_to_int(child.get('size')))} "
                 f"({_to_int(child.get('size'))} bytes)"],
        ["sha256", _brief(child.get("sha256"), 80)],
        ["入口点", _hex(child.get("entrypoint")) or "—"],
        ["子对象", len(_get_list(child, "children"))],
    ]
    inner.append(_table(["字段", "值"], info_rows))
    child_findings = [finding for finding in _get_list(child, "findings")
                      if isinstance(finding, dict)]
    if child_findings:
        rows = []
        for finding in child_findings[:50]:
            level = _level_key(_text(finding.get("level")))
            rows.append([
                f'<span class="badge b-{level}">'
                f'{_esc(_LEVEL_CN.get(level, level))}</span>',
                _esc(_brief(finding.get("title"), 200)),
                _esc(_brief(finding.get("detail"), 800)),
            ])
        inner.append("<h3 style=\"font-size:13px;margin:10px 0 6px\">发现项</h3>")
        inner.append(_table(["级别", "标题", "详情"], rows, row_raw=True))
    return (f'<details class="child" id="child-{index}"><summary>'
            f'{index}. {_esc(name)} — {_esc(_format_name(child))} · '
            f'{len(_get_list(child, "functions"))} fn</summary>'
            f'<div class="inner">{"".join(inner)}</div></details>')


def _render_data_sections(report: Dict[str, Any], payload: Dict[str, Any],
                          parts: List[str], *,
                          max_table_rows: int = MAX_TABLE_ROWS,
                          max_code_bytes: int = MAX_CODE_BYTES,
                          max_code_functions: int = MAX_CODE_FUNCTIONS) -> None:
    tool_results = _get_dict(report, "tool_results")

    # ---- functions -------------------------------------------------------
    functions = [func for func in _get_list(report, "functions")
                 if isinstance(func, dict)]
    decompiled_count = sum(1 for func in functions if _text(func.get("decompiled")))
    rows = []
    for func in functions[:max_table_rows]:
        rows.append([
            _brief(func.get("name"), 160),
            _hex(func.get("va")),
            _to_int(func.get("size")),
            _to_int(func.get("n_instr")),
            _text(func.get("decompiler")),
            "✓" if _text(func.get("decompiled")) else "",
        ])
    parts.append(_data_table(
        "functions", _columns(("函数名", "s"), ("地址 VA", "h"), ("大小", "n"),
                              ("指令数", "n"), ("反编译器", "s"), ("代码", "s")),
        rows, len(functions), "函数 Functions",
        f"({len(functions)}, {decompiled_count} decompiled)"))

    # ---- imports ---------------------------------------------------------
    imports = [imp for imp in _get_list(report, "imports") if isinstance(imp, dict)]
    rows = []
    for imp in imports[:max_table_rows]:
        rows.append([
            _text(imp.get("module")),
            _text(imp.get("name")) or (f"#{_to_int(imp.get('ordinal'))}"
                                       if imp.get("ordinal") is not None else ""),
            "" if imp.get("ordinal") is None else _to_int(imp.get("ordinal")),
        ])
    modules = {_text(imp.get("module")).lower() for imp in imports if imp.get("module")}
    parts.append(_data_table(
        "imports", _columns(("模块 Module", "s"), ("函数 Name", "s"), ("序号", "n")),
        rows, len(imports), "导入 Imports",
        f"({len(imports)} across {len(modules)} modules)"))

    # ---- exports ---------------------------------------------------------
    exports = [export for export in _get_list(report, "exports")
               if isinstance(export, dict)]
    rows = []
    for export in exports[:max_table_rows]:
        rows.append([
            _text(export.get("name")) or (f"#{_to_int(export.get('ordinal'))}"
                                          if export.get("ordinal") is not None else ""),
            _hex(export.get("va")),
            "" if export.get("ordinal") is None else _to_int(export.get("ordinal")),
            _text(export.get("kind")),
        ])
    parts.append(_data_table(
        "exports", _columns(("导出名", "s"), ("地址 VA", "h"), ("序号", "n"),
                            ("类型", "s")),
        rows, len(exports), "导出 Exports", f"({len(exports)})"))

    # ---- strings ---------------------------------------------------------
    strings = _get_list(report, "strings")
    rows = []
    for entry in strings[:max_table_rows]:
        if isinstance(entry, dict):
            rows.append([_hex(entry.get("offset")), _text(entry.get("kind")),
                         _brief(entry.get("value"), MAX_STRING_PREVIEW)])
        else:
            rows.append(["", "", _brief(entry, MAX_STRING_PREVIEW)])
    categories = _get_dict(tool_results, "strings_categories")
    category_text = ""
    if categories:
        category_text = " · " + ", ".join(
            f"{key}={value}" for key, value in sorted(categories.items()))
    parts.append(_data_table(
        "strings", _columns(("偏移 Offset", "h"), ("类型", "s"), ("字符串", "s")),
        rows, len(strings), "字符串 Strings",
        f"({len(strings)}{category_text})"))

    # ---- decompiled code -------------------------------------------------
    decompiled = [func for func in functions if _text(func.get("decompiled"))]
    if decompiled:
        code_parts: List[str] = []
        used = 0
        shown = 0
        truncated = False
        for func in decompiled:
            code = _text(func.get("decompiled"))
            if shown >= max_code_functions:
                truncated = True
                break
            if used >= max_code_bytes:
                truncated = True
                break
            remaining = max_code_bytes - used
            if len(code) > remaining:
                code = code[:remaining] + "\n… (truncated)"
                truncated = True
            used += len(code)
            shown += 1
            name = _brief(func.get("name"), 160)
            va = _hex(func.get("va"))
            decompiler = _text(func.get("decompiler")) or "decompiler"
            code_parts.append(
                f'<details class="code"><summary>'
                f'<code>{_esc(name)}</code> @ {_esc(va)} · {_esc(decompiler)}'
                f'</summary><pre>{_esc(code)}</pre></details>')
        note = ""
        if truncated or len(decompiled) > shown:
            note = (f'<p class="section-note">已内嵌 {shown} / 共 {len(decompiled)} '
                    f'个反编译函数、{human_size(used)} 代码；其余请查看原始 '
                    f'artifacts。</p>')
        parts.append('<section class="card" id="sec-code">'
                     f'<h2>反编译代码 Decompiled code<span class="muted">'
                     f'({len(decompiled)} functions, {human_size(used)} embedded)'
                     f'</span></h2>' + "".join(code_parts) + note + "</section>")


def _render_header(report: Dict[str, Any], title: str) -> str:
    path = _text(_get(report, "path"))
    name = _basename(path) or "report"
    sha = _text(_get(report, "sha256"))
    size = _to_int(_get(report, "size"))
    risk = _risk_info(report)
    elapsed = _to_float(_get(report, "elapsed"))
    started = _to_float(_get(report, "started_at"))
    title_text = title or f"revdec report · {name}"
    chips: List[str] = [f'<span class="chip">{_esc(_format_name(report))}</span>',
                        f'<span class="chip">{_esc(_arch_name(report))}</span>']
    profile = _profile_info(report)
    if profile != "—":
        chips.append(f'<span class="chip">profile {_esc(profile)}</span>')
    if risk["present"]:
        band = _band_key(risk["band"], risk["score"])
        chips.append(f'<span class="chip">risk '
                     f'{_to_float(risk["score"]):.0f} · {_esc(_BAND_CN.get(band, band))}'
                     f'</span>')
    findings = _get_list(report, "findings")
    risk_count = sum(1 for finding in findings
                     if isinstance(finding, dict)
                     and _text(finding.get("level")).lower() == "risk")
    if risk_count:
        chips.append(f'<span class="chip">⚠ {risk_count} 风险项</span>')
    chips.append(f'<span class="chip">revdec v{VERSION}</span>')
    header = [
        '<header class="hdr">',
        f"<h1>{_esc(title_text)}</h1>",
        f'<div class="sub">{_esc(path or "—")}</div>',
        f'<div class="hdr-meta">{"".join(chips)}</div>',
        "</header>",
    ]
    cards: List[str] = []
    cards.append(_card("文件", f'<span class="mono">{_esc(name)}</span>'))
    cards.append(_card("SHA-256",
                       f'<span class="mono" title="{_esc(sha)}">'
                       f'{_esc(sha[:24] + ("…" if len(sha) > 24 else ""))}</span>'))
    cards.append(_card("大小", f"{_esc(human_size(size))} "
                              f'<span class="muted">({size:,} B)</span>'))
    cards.append(_card("格式", _esc(_format_name(report))))
    cards.append(_card("架构", _esc(_arch_name(report))))
    signature = _signature_info(report)
    cards.append(_card("签名", _esc(signature)))
    if risk["present"]:
        band = _band_key(risk["band"], risk["score"])
        badge = (f'<span class="risk-badge rb-{band}">'
                 f'{_to_float(risk["score"]):.0f}/100 · '
                 f'{_esc(_BAND_CN.get(band, band))}</span>')
        cards.append(_card("风险分 Risk", badge, f"risk-{band}"))
    else:
        cards.append(_card("风险分 Risk", '<span class="muted">— (未评分)</span>'))
    cards.append(_card("预算 Profile", _esc(profile)))
    cards.append(_card("函数", f"{len(_get_list(report, 'functions')):,}"))
    cards.append(_card("字符串", f"{len(_get_list(report, 'strings')):,}"))
    cards.append(_card("发现项", f"{len(findings):,}"))
    timing = []
    if elapsed:
        timing.append(f"elapsed {elapsed:.2f}s")
    if started > 0:
        try:
            timing.append(time.strftime("%Y-%m-%d %H:%M:%S",
                                        time.localtime(started)))
        except (OverflowError, OSError, ValueError):
            pass
    cards.append(_card("分析", _esc(" · ".join(timing) or "—")))
    body = ['<div class="cards">' + "".join(cards) + "</div>"]
    if risk["present"] and risk["reasons"]:
        reasons = "".join(f"<li>{_esc(_brief(reason, 300))}</li>"
                          for reason in risk["reasons"][:20])
        body.append('<section class="card" id="sec-risk"><h2>风险依据 Risk reasons'
                    '</h2><ul class="list">' + reasons + "</ul></section>")
    return "".join(header) + "".join(body)


def _band_key(band: str, score: Optional[float] = None) -> str:
    key = (band or "").lower()
    if key in ("low", "medium", "high", "critical"):
        return key
    return _band_for_score(score)


def _level_key(level: str) -> str:
    key = (level or "").lower()
    return key if key in _LEVEL_CN else "info"


def _band_for_score(score: Optional[float]) -> str:
    if score is None:
        return "none"
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def render_html(report: Any, out_path: str = "", title: str = "",
                *, max_table_rows: int = MAX_TABLE_ROWS,
                max_code_bytes: int = MAX_CODE_BYTES,
                max_code_functions: int = MAX_CODE_FUNCTIONS) -> str:
    """Render ``report`` as a self-contained single-file HTML document.

    ``report`` may be a report dict (``Report.to_dict()`` shape), a ``Report``
    object or a path to ``report.json``.  When ``out_path`` is given the file is
    written (parent directories created) and the HTML string is still returned.
    """
    rep = _coerce_report(report)
    parts: List[str] = []
    parts.append(_render_header(rep, title))
    parts.extend(_render_static_sections(rep))

    data_parts: List[str] = []
    payload: Dict[str, Any] = {}
    _render_data_sections(rep, payload, data_parts,
                          max_table_rows=max_table_rows,
                          max_code_bytes=max_code_bytes,
                          max_code_functions=max_code_functions)
    _collect_table_payload(data_parts, payload)
    parts.extend(data_parts)

    # tool json payload also contains the table specs (compact JSON)
    data_json = _json_for_script({"tables": payload})
    footer = (
        '<footer class="foot">generated by revdec v' + VERSION
        + " · self-contained single-file report (no external resources)"
        + "</footer>")
    document = "".join([
        "<!DOCTYPE html>",
        '<html lang="zh-CN"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>{_esc(title or ('revdec report · ' + (_basename(_text(_get(rep, 'path'))) or 'report')))}</title>",
        f"<style>{_CSS}</style></head><body>",
        "".join(parts),
        footer,
        "<script>window.__REVDEC__ = " + data_json + ";</script>",
        f"<script>{_JS}</script>",
        "</body></html>",
    ])
    if out_path:
        absolute = os.path.abspath(out_path)
        parent = os.path.dirname(absolute)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(absolute, "w", encoding="utf-8") as fh:
            fh.write(document)
    return document


def write_html(report: Any, path: str, title: str = "") -> str:
    """Render ``report`` to ``path`` and return the absolute written path."""
    out_path = os.path.abspath(path)
    out_dir = os.path.dirname(out_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    render_html(report, out_path=out_path, title=title)
    return out_path


__all__ = ["render_html", "write_html", "VERSION"]


_EXTRA_SECTIONS = (
    ("unpack_force", "强制脱壳 Emulation unpack", "sec-unpack",
     ("reason", "oep", "confidence", "rebuild_mode", "insns", "api_calls",
      "dumped_region_count", "unpacked_path", "error")),
    ("archive", "安装包/归档 Archive", "sec-archive",
     ("type", "entries", "extracted_dir", "files_extracted")),
    ("carve", "嵌入载荷 Carved payloads", "sec-carve", ("count",)),
    ("crypto", "强制解码 Crypto / XOR", "sec-crypto",
     ("streams_found", "keys", "offset", "decoded")),
    ("ilspy", ".NET → C#", "sec-ilspy", ("files", "classes", "outdir")),
    ("loadfix", "可加载性修复 Load fix", "sec-loadfix",
     ("load_score", "reason", "mode")),
    ("dump_import", "动态转储导入 Dump import", "sec-dumpimport",
     ("format", "imports", "sections", "source")),
    ("snapshot_analysis", "脱壳快照分析 Snapshot analysis", "sec-snapshot",
     ("snapshots", "dumped", "candidate", "rebuild")),
    ("vm_shell", "VM 壳检测 VM shell", "sec-vmshell",
     ("product", "confidence", "evidence", "reason")),
    ("vm_devirt", "VM 反虚拟化 Devirtualization", "sec-vmdevirt",
     ("handlers", "bytecode_bytes", "recovered_ops", "static_match",
      "dynamic_match")),
    ("raw", "Raw / shellcode", "sec-raw",
     ("arch", "bits", "instructions", "functions")),
    ("cxx_names", "C++ 符号 demangle", "sec-cxx",
     ("tool", "demangled_functions", "demangled_symbols")),
)


def _render_extra_tools(parts: List[str], tool_results: Dict[str, Any]) -> None:
    """Human-readable tables for the forced-decoding / analysis backends.

    The Markdown renderer already documents these stages; the HTML report used
    to hide them in the collapsed raw-JSON block.  Keep both report formats in
    sync with a small generic key/value renderer plus a few list fields.
    """
    for key, title, anchor, preferred in _EXTRA_SECTIONS:
        data = _get_dict(tool_results, key)
        if not data or data.get("skipped"):
            continue
        ordered = [field for field in preferred if field in data]
        ordered += [field for field in data if field not in ordered
                    and field not in ("candidates", "files_sample", "api_log",
                                      "shellcode_evidence", "validation")]
        rows: List[List[str]] = []
        for field in ordered:
            value = data.get(field)
            if isinstance(value, (bool, str, int, float)) and value not in ("", None):
                rows.append([field, str(value)[:400]])
            elif isinstance(value, list) and value and all(
                    isinstance(item, (bool, str, int, float)) for item in value[:8]):
                rows.append([field, ", ".join(str(item) for item in value[:12])])
        bullets: List[str] = []
        candidates = data.get("candidates")
        if isinstance(candidates, list) and candidates:
            rows.append(["candidates", f"{len(candidates)} 个"])
            for candidate in candidates[:12]:
                if not isinstance(candidate, dict):
                    continue
                bullets.append(
                    f"offset 0x{_to_int(candidate.get('offset')):x} — "
                    f"{_esc(_text(candidate.get('kind')))} "
                    f"({_esc(human_size(_to_int(candidate.get('size'))))})")
        files_sample = data.get("files_sample")
        if isinstance(files_sample, list) and files_sample:
            bullets.append("files: " + ", ".join(
                _esc(_brief(item, 160)) for item in files_sample[:15]))
        api_log = data.get("api_log") or data.get("api_calls_detail")
        if isinstance(api_log, list) and api_log:
            bullets.append("API: " + ", ".join(
                _esc(str(item)) for item in api_log[:20]))
        evidence = data.get("shellcode_evidence")
        if isinstance(evidence, list) and evidence:
            bullets.append("evidence: " + ", ".join(
                _esc(str(item)) for item in evidence[:10]))
        validation = data.get("validation")
        if isinstance(validation, dict) and validation:
            bullets.append("validation: " + _esc(
                _json_safe(validation)[:600]))
        if not rows and not bullets:
            continue
        parts.append(f'<section class="card" id="{anchor}">')
        parts.append(f"<h2>{title}</h2>")
        if rows:
            parts.append(_table(["字段", "值"], rows))
        if bullets:
            parts.append('<ul class="list">' + "".join(
                f"<li>{item}</li>" for item in bullets[:40]) + "</ul>")
        parts.append("</section>")

