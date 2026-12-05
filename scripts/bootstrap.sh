#!/usr/bin/env bash
# revdec bootstrap - macOS arm64, no sudo, everything vendored under tools/.
#
# The DSH sandbox only allows writes inside this workspace, so instead of
# `brew install` we download portable builds (.pkg payloads, tarballs) and
# build the two source-only tools (UPX, pycdc) with the vendored CMake.
#
# Usage:  ./scripts/bootstrap.sh [--skip-tools] [--skip-python]
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
TOOLS="$ROOT/tools"
DL="$TOOLS/downloads"
mkdir -p "$TOOLS/bin" "$DL"
BREW_PY=/opt/homebrew/opt/python@3.12/bin/python3.12

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

# ------------------------------------------------------------------ python --
if [[ "${1:-}" != "--skip-python" ]]; then
  say "Python 3.12 virtualenv (brew, NOT system python)"
  if [[ ! -x "$BREW_PY" ]]; then
    echo "error: brew python@3.12 not found at $BREW_PY" >&2
    echo "       brew install python@3.12" >&2
    exit 1
  fi
  rm -rf .venv
  "$BREW_PY" -m venv .venv
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/pip install lief capstone pefile pyelftools macholib dnfile \
      androguard pyinstaller unicorn
fi

# ------------------------------------------------------------------- cmake --
ensure_cmake() {
  if [[ -x "$TOOLS"/cmake-*/CMake.app/Contents/bin/cmake ]]; then return; fi
  say "CMake (portable tarball)"
  local ver=4.3.1
  curl -fsSL -o "$DL/cmake.tar.gz" \
    "https://github.com/Kitware/CMake/releases/download/v$ver/cmake-$ver-macos-universal.tar.gz"
  tar xzf "$DL/cmake.tar.gz" -C "$TOOLS"
}
cmake_bin() { ls "$TOOLS"/cmake-*/CMake.app/Contents/bin/cmake | head -1; }

# -------------------------------------------------------------- radare2 ----
ensure_radare2() {
  if [[ -x "$TOOLS/radare2/bin/r2" ]]; then return; fi
  say "radare2 6.2.6 (extracted from the official .pkg, no sudo)"
  [[ -f "$DL/r2.pkg" ]] || curl -fsSL -o "$DL/r2.pkg" \
    "https://github.com/radareorg/radare2/releases/download/6.2.6/radare2-arm64-6.2.6.pkg"
  rm -rf "$DL/r2x"; mkdir -p "$DL/r2x/root"
  xar -xf "$DL/r2.pkg" -C "$DL/r2x"
  ( cd "$DL/r2x/root" && gzip -dc ../Payload | cpio -id >/dev/null 2>&1 )
  mkdir -p "$TOOLS/radare2"
  cp -R "$DL/r2x/root/usr/local/." "$TOOLS/radare2/"
}

# ------------------------------------------------------------------- JDK ----
ensure_jdk() {
  # Ghidra 12.2 requires JDK 25+ (verified: JDK 21 is rejected by LaunchSupport).
  if ls "$TOOLS"/jdk25/*/Contents/Home/bin/java >/dev/null 2>&1; then return; fi
  say "Temurin JDK 25 (Ghidra 12.2, jadx, apktool)"
  mkdir -p "$TOOLS/jdk25"
  curl -fsSL -o "$DL/jdk25.tar.gz" \
    "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5.1_2.tar.gz"
  tar xzf "$DL/jdk25.tar.gz" -C "$TOOLS/jdk25"
}

# ----------------------------------------------------------------- Ghidra ---
ensure_ghidra() {
  if ls "$TOOLS"/ghidra/ghidra_*/support/analyzeHeadless >/dev/null 2>&1; then return; fi
  say "Ghidra 12.2 (headless decompiler)"
  mkdir -p "$TOOLS/ghidra"
  [[ -f "$DL/ghidra.zip" ]] || curl -fsSL -o "$DL/ghidra.zip" \
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip"
  unzip -q "$DL/ghidra.zip" -d "$TOOLS/ghidra"
  # Ghidra's launcher cannot prompt for a JDK in headless mode: pin it.
  local jh lp
  jh=$(ls -d "$TOOLS"/jdk25/*/Contents/Home | head -1)
  lp=$(ls -d "$TOOLS"/ghidra/ghidra_*/support/launch.properties | head -1)
  sed -i '' "s|^JAVA_HOME_OVERRIDE=.*|JAVA_HOME_OVERRIDE=$jh|" "$lp"
}

# ---------------------------------------------------------------- 7-Zip ------
ensure_7z() {
  if [[ -x "$TOOLS/7z/7zz" ]]; then return; fi
  say "7-Zip 25.01 (installers: NSIS/Inno/MSI/CAB, archives, DMG)"
  mkdir -p "$TOOLS/7z"
  curl -fsSL -o "$DL/7z.tar.xz" \
    "https://github.com/ip7z/7zip/releases/download/25.01/7z2501-mac.tar.xz"
  tar xJf "$DL/7z.tar.xz" -C "$TOOLS/7z"
  chmod +x "$TOOLS/7z/7zz"
}

# --------------------------------------------------------- .NET / ILSpy ------
ensure_dotnet() {
  if [[ -x "$TOOLS/dotnet/dotnet" ]]; then return; fi
  say ".NET SDK 8 (for ILSpy C# decompiler)"
  mkdir -p "$TOOLS/dotnet"
  curl -fsSL -o "$DL/dotnet-install.sh" https://dot.net/v1/dotnet-install.sh
  chmod +x "$DL/dotnet-install.sh"
  "$DL/dotnet-install.sh" --channel 8.0 --install-dir "$TOOLS/dotnet" --no-path
}

ensure_ilspycmd() {
  if [[ -x "$TOOLS/dotnet-tools/ilspycmd" ]]; then return; fi
  say "ILSpy CLI (ilspycmd)"
  mkdir -p "$TOOLS/.dotnet-home"
  HOME="$TOOLS/.dotnet-home" DOTNET_CLI_HOME="$TOOLS/.dotnet-home" \
    "$TOOLS/dotnet/dotnet" tool install --tool-path "$TOOLS/dotnet-tools" ilspycmd
}

# -------------------------------------------------------------- mingw (PE) ----
ensure_mingw() {
  # Cross-compiler used by tests/fixtures/make_fixtures.py to build PE samples
  # (self-decrypting stub, UPX-packed PE).  Official llvm-mingw prebuilt.
  if [[ -x "$TOOLS/llvm-mingw/bin/x86_64-w64-mingw32-gcc" ]]; then return; fi
  say "llvm-mingw (Windows PE cross compiler, for test fixtures)"
  mkdir -p "$TOOLS/llvm-mingw"
  curl -fsSL -o "$DL/llvm-mingw.tar.xz" \
    "https://github.com/mstorsjo/llvm-mingw/releases/download/20261117/llvm-mingw-20261117-ucrt-macos-universal.tar.xz"
  tar xJf "$DL/llvm-mingw.tar.xz" -C "$TOOLS/llvm-mingw" --strip-components=1
}

# -------------------------------------------------------------- zig (ELF) -----
ensure_zig() {
  # Cross-compiler used to build Linux/Android ELF test fixtures with .eh_frame
  # (function-boundary recovery tests).  Official prebuilt.
  if [[ -x "$TOOLS/zig/zig" ]]; then return; fi
  say "Zig (Linux ELF cross compiler, for test fixtures)"
  mkdir -p "$TOOLS/zig"
  curl -fsSL -o "$DL/zig.tar.xz" \
    "https://ziglang.org/download/0.17.1/zig-aarch64-macos-0.17.1.tar.xz"
  tar xJf "$DL/zig.tar.xz" -C "$TOOLS/zig" --strip-components=1
}

# --------------------------------------------------- Ghidra native components --
ensure_ghidra_natives() {
  # The official Ghidra 12.2 zip ships decompiler natives for Windows/Linux
  # only.  macOS (arm64 included) must build them; without them every
  # DecompInterface call fails with "os/mac_arm_64/decompile does not exist".
  local dist jh
  dist=$(ls -d "$TOOLS"/ghidra/ghidra_* 2>/dev/null | head -1)
  [[ -n "$dist" ]] || return
  if [[ -x "$dist/Ghidra/Features/Decompiler/build/os/mac_arm_64/decompile" ]]; then
    return
  fi
  say "Ghidra native decompiler components (macOS arm64, gradlew buildNatives)"
  jh=$(ls -d "$TOOLS"/jdk25/*/Contents/Home | head -1)
  ( cd "$dist/support/gradle" \
      && GRADLE_USER_HOME="$TOOLS/.gradle" JAVA_HOME="$jh" ./gradlew buildNatives )
}

# ------------------------------------------------------------------- jadx ---
ensure_jadx() {
  if [[ -x "$TOOLS/jadx/bin/jadx" ]]; then return; fi
  say "jadx 1.5.7 (dex -> java)"
  mkdir -p "$TOOLS/jadx"
  [[ -f "$DL/jadx.zip" ]] || curl -fsSL -o "$DL/jadx.zip" \
    "https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip"
  unzip -q -o "$DL/jadx.zip" -d "$TOOLS/jadx"
}

# ---------------------------------------------------------------- apktool ---
ensure_apktool() {
  if [[ -f "$TOOLS/apktool.jar" ]]; then return; fi
  say "apktool 3.0.3 (resources + smali)"
  curl -fsSL -o "$TOOLS/apktool.jar" \
    "https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar"
}

# -------------------------------------------------------------------- UPX ---
ensure_upx() {
  if [[ -x "$TOOLS/bin/upx" ]]; then return; fi
  say "UPX 5.3.0 (built from source - no macOS binary is published)"
  ensure_cmake
  [[ -f "$DL/upx-src.tar.xz" ]] || curl -fsSL -o "$DL/upx-src.tar.xz" \
    "https://github.com/upx/upx/releases/download/v5.3.0/upx-5.3.0-src.tar.xz"
  tar xJf "$DL/upx-src.tar.xz" -C "$TOOLS"
  "$(cmake_bin)" -S "$TOOLS/upx-5.3.0-src" -B "$TOOLS/upx-5.3.0-src/build" \
      -DCMAKE_BUILD_TYPE=Release >/dev/null
  "$(cmake_bin)" --build "$TOOLS/upx-5.3.0-src/build" -j"$(sysctl -n hw.ncpu)" >/dev/null
  cp "$TOOLS/upx-5.3.0-src/build/upx" "$TOOLS/bin/upx"
}

# ------------------------------------------------------------------ pycdc ---
ensure_pycdc() {
  if [[ -x "$TOOLS/bin/pycdc" ]]; then return; fi
  say "pycdc (C++ python bytecode decompiler, built from source)"
  ensure_cmake
  [[ -d "$TOOLS/pycdc-src/.git" ]] || \
    git clone --depth 1 https://github.com/zrax/pycdc.git "$TOOLS/pycdc-src"
  "$(cmake_bin)" -S "$TOOLS/pycdc-src" -B "$TOOLS/pycdc-src/build" \
      -DCMAKE_BUILD_TYPE=Release >/dev/null
  "$(cmake_bin)" --build "$TOOLS/pycdc-src/build" -j"$(sysctl -n hw.ncpu)" >/dev/null
  cp "$TOOLS/pycdc-src/build/pycdc" "$TOOLS/pycdc-src/build/pycdas" "$TOOLS/bin/"
}

# --------------------------------------------------------------- GoReSym ----
ensure_gore() {
  if [[ -x "$TOOLS/bin/gore" ]]; then return; fi
  say "GoReSym (Go symbol recovery, built with local Go)"
  export GOCACHE="$TOOLS/.gocache" GOPATH="$TOOLS/.gopath" GOMODCACHE="$TOOLS/.gopath/pkg/mod"
  [[ -d "$TOOLS/GoReSym/.git" ]] || \
    git clone --depth 1 https://github.com/mandiant/GoReSym.git "$TOOLS/GoReSym"
  ( cd "$TOOLS/GoReSym" && go build -trimpath -o "$TOOLS/bin/gore" . )
}

# --------------------------------------------------------------- rustfilt ---
ensure_rustfilt() {
  local dest="$TOOLS/cargo-tools/bin/rustfilt"
  if [[ -x "$dest" ]]; then return; fi
  if ! command -v cargo >/dev/null 2>&1; then
    say "rustfilt (Rust symbol demangler) skipped: cargo not found (optional)"
    return
  fi
  say "rustfilt (Rust v0/legacy symbol demangler, cargo install)"
  cargo install rustfilt --root "$TOOLS/cargo-tools" >/dev/null 2>&1 \
    && say "  installed $dest" \
    || say "  rustfilt install failed (optional; Rust names stay mangled)"
}

if [[ "${1:-}" != "--skip-tools" ]]; then
  ensure_cmake
  ensure_radare2
  ensure_jdk
  ensure_ghidra
  ensure_ghidra_natives
  ensure_jadx
  ensure_apktool
  ensure_upx
  ensure_pycdc
  ensure_gore
  ensure_rustfilt
  ensure_7z
  ensure_dotnet
  ensure_ilspycmd
  ensure_mingw
  ensure_zig
fi

say "Verifying"
export PYTHONPATH="$ROOT"
.venv/bin/python -m revdec tools

say "Done. Try:  ./revdec.sh triage <file>   |   ./revdec.sh analyze <file> -o out/x"
