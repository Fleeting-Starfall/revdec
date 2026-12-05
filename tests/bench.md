# revdec benchmark — real-world targets

- generated: 2026-11-21T16:29:04+0800
- host: macOS-27.3-arm64-arm-64bit, 17 GB RAM, 10 CPUs
- python: `/Users/m/Documents/fxby/.venv/bin/python`
- revdec: revdec 0.1.0
- workspace: `/Users/m/Documents/fxby`

Targets:
- `wechat_devtools`: `/Applications/wechatwebdevtools.app`
- `chrome`: `/Applications/Google Chrome.app`
- `wechat_mac`: `/tmp/wechat_mnt/WeChat.app`
- `wechat_installer`: `/Users/m/Documents/fxby/tools/downloads/WeChatSetup.exe`


> **v1.1 note (later snapshot)**: after format-parser guards (LIEF/pefile skip >96MB in fast),
> profile child budgets, components/risk backends, the `wechat_installer` fast row improved to
> **20.5s wall / 511MB peak RSS** (archive stage 36.7s -> 15.9s) while still analysing 3 key payloads;
> scan/bundle rows are unchanged. A fresh full bench run is `tests/bench.py` (see tests/README.md).

## `revdec analyze` — wall time / peak RSS / report facts

| target | profile | wall (s) | peak RSS (MB) | artifacts (MB) | format | functions | strings | children | findings | errors | rc |
|---|---|---|---|---|---|---|---|---|---|---|---|
| wechat_devtools | fast | 3.30 | 368.0 | 12.36 | bundle | 1 | 150 | 2 | 27 | 0 | 0 |
| wechat_devtools | balanced | 7.26 | 373.9 | 28.84 | bundle | 334 | 3035 | 16 | 112 | 0 | 0 |
| chrome | fast | 2.35 | 92.0 | 0.17 | bundle | 0 | 179 | 3 | 34 | 0 | 0 |
| chrome | balanced | 37.94 | 242.8 | 4.81 | bundle | 10208 | 3952 | 45 | 269 | 0 | 0 |
| wechat_mac | fast | 2.36 | 92.7 | 0.27 | bundle | 0 | 258 | 3 | 37 | 0 | 0 |
| wechat_mac | balanced | 47.25 | 671.2 | 10.88 | bundle | 32506 | 4043 | 45 | 292 | 0 | 0 |
| wechat_installer | fast | 62.26 | 904.6 | 17.85 | pe | 18510 | 1246 | 10 | 110 | 0 | 0 |
| wechat_installer | balanced | 67.96 | 905.8 | 18.15 | pe | 18510 | 2346 | 10 | 110 | 0 | 0 |

_Peak RSS from `/usr/bin/time -l` (maximum resident set size, bytes) when available; artifacts = report dir size; functions/strings/children/findings/errors are summed over the whole report tree._

## `revdec scan` — throughput

| target | profile | jobs | max-files | discovered | analysed | failed | skipped | backend errs | cached hits | wall (s) | files/s | MB/s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| wechat_devtools | fast | 4 | 80 | 1557 | 70 | 0 | 1487 | 5 | 0 | 80.16 | 0.87 | 8.32 |
| wechat_devtools_cached | fast | 4 | 80 | 1557 | 70 | 0 | 1487 | 5 | 70 | 3.80 | 18.41 | 175.35 |

_files/s = analysed / wall; MB/s = analysed bytes / wall; cold cache unless a `cached` row is shown._

