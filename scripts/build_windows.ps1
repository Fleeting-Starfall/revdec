# 一键构建 revdec 桌面应用（Windows：revdec.exe / .msi / .exe 安装包）
# 依赖：Python 3.12、Node.js、Rust（stable）、Tauri CLI（frontend/node_modules）
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
Set-Location $Root

Write-Host "[1/4] 构建前端（React -> static/）"
Set-Location revdec/gui/frontend
npm install --no-audit --no-fund
npm run build
Set-Location $Root

Write-Host "[2/4] PyInstaller 打包分析引擎（sidecar）"
Remove-Item -Recurse -Force dist, build -ErrorAction SilentlyContinue
py -m PyInstaller --noconfirm --clean --onedir --name revdec-server `
  --paths . --add-data "revdec/gui/static;revdec/gui/static" `
  --hidden-import revdec.gui.jobs packaging/sidecar_entry.py
$Hidden = (py packaging/gen_hiddenimports.py).Trim()
py -m PyInstaller --noconfirm --onedir --name revdec-cli `
  --paths . --collect-submodules revdec --collect-all lief `
  --hidden-import capstone --hidden-import pefile $Hidden.Split(" ") packaging/cli_entry.py

Write-Host "[3/4] 复制完整工具链并布置 Tauri 资源"
$Tools = Join-Path $Root "tools"
$DestTools = "revdec/gui/frontend/src-tauri/tools"
Remove-Item -Recurse -Force $DestTools -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $DestTools | Out-Null
foreach ($item in @("bin","radare2","ghidra","jdk25","jadx","7z","dotnet","dotnet-tools")) {
  if (Test-Path (Join-Path $Tools $item)) { Copy-Item -Recurse (Join-Path $Tools $item) (Join-Path $DestTools $item) }
}
if (Test-Path (Join-Path $Tools "apktool.jar")) { Copy-Item (Join-Path $Tools "apktool.jar") $DestTools }
Remove-Item -Recurse -Force revdec/gui/frontend/src-tauri/sidecar -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force revdec/gui/frontend/src-tauri/sidecar | Out-Null
Copy-Item -Recurse dist/revdec-server revdec/gui/frontend/src-tauri/sidecar/revdec-server
Copy-Item -Recurse dist/revdec-cli revdec/gui/frontend/src-tauri/sidecar/revdec-cli

Write-Host "[4/4] Tauri 打包（NSIS 安装包 + MSI）"
Set-Location revdec/gui/frontend
npx tauri build --bundles nsis,msi
Write-Host "完成：revdec/gui/frontend/src-tauri/target/release/bundle/"
