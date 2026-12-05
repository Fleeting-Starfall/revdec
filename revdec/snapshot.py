"""Offline analysis of unpacker memory dumps / staged snapshots.

When emulation-based unpacking fails (insn-cap, timeout, anti-VM traps) the
forced unpacker still leaves valuable evidence on disk:

* ``memory_dump.bin``   - the guest image dumped at ``image_base`` (mapped layout)
* ``memory_map.json``   - region table (perms/origin/written/entropy) + extra memory
* ``stage_dumps.json``  - metadata for the staged snapshots retained during emulation
* ``stage_XX_<insn>_<tag>.bin`` - one 19 MB snapshot per retained stage
* ``unpack_stats.json`` - write ranges, fake API table, stop reason, insns
* ``api_calls.json``    - emulated API log (may be empty)

This module turns such a directory into readable intelligence, candidate
images and import information *without* re-running the emulator:

1. load & fingerprint the dump set (memory map, stage list, single-dump fallback)
2. per-snapshot / per-region metrics: entropy, written & executable pages,
   ASCII/UTF-16 strings, MZ/PE headers, function-prologue density, byte-level
   difference against the original on-disk PE
3. rank snapshots by "how decrypted does this look", with human-readable
   reasons per factor (entropy drop, plaintext gain, new PE headers, written
   code-page ratio, in-window write activity)
4. rebuild a candidate PE from the best snapshot by reusing
   :mod:`revdec.unpack.pe_rebuild` (in-place or appended ``.unp`` section),
   validate it with pefile/LIEF and carve embedded PEs
5. recover import candidates: emulator fake-API table slots, import descriptors,
   hint/name strings against a built-in common-API list, and pointer arrays

Honesty rule: a Themida-class protector is *never* claimed to be fully
unpacked.  ``partial`` stays True unless the emulator itself recovered an OEP;
findings state which sections are still encrypted (high entropy) and that only
the outer layer / decrypted VM payload was dumped.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import struct
import tempfile
import time
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .unpack.pe_rebuild import rebuild as _pe_rebuild
from .unpack.pe_rebuild import validate_pe as _validate_pe
from .unpack.peinfo import (MACHINE_X64, MACHINE_X86, PE32P_MAGIC, PE32_MAGIC,
                            PEImage, SCN_MEM_EXECUTE, SCN_MEM_WRITE,
                            align_up)
from .util import entropy, human_size, load_json, write_json

PAGE = 0x1000
BLOCK = 0x10000                      # 64 KiB analysis block
MAX_IMAGE = 512 << 20                # refuse absurd dumps
ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
MZ_RE = re.compile(rb"MZ")

# x86/x64 function-prologue byte patterns (start of a function body).  Only
# 3+ byte patterns are used so random/encrypted blocks are not misclassified.
PROLOGUES: Tuple[bytes, ...] = (
    b"\x48\x89\x5c\x24",             # mov [rsp+x], rbx
    b"\x55\x48\x89\xe5",             # push rbp; mov rbp, rsp
    b"\x48\x83\xec",                 # sub rsp, imm8
    b"\x48\x81\xec",                 # sub rsp, imm32
    b"\x48\x89\x6c\x24",             # mov [rsp+x], rbp
    b"\x48\x8b\xc4",                 # mov rax, rsp
    b"\x4c\x8b\xdc",                 # mov r11, rsp
    b"\x48\x8d\x05",                 # lea rax, [rip+x]
    b"\x48\x89\x54\x24",             # mov [rsp+x], rdx
    b"\x48\x89\x4c\x24",             # mov [rsp+x], rcx
    b"\x53\x8b\xdc",                 # push rbx; mov ebx, esp (x86)
    b"\x55\x8b\xec",                 # push ebp; mov ebp, esp (x86)
)
# classes that count as human-readable evidence inside a block
PLAINTEXT_CLASSES = frozenset((
    "url", "path", "pdb", "registry", "module", "email", "message", "product"))

# --------------------------------------------------------------------------
# Built-in common Windows API names (hint/name string matching, ~340 entries).
# Used to recognise import-by-name blocks inside dumped images; intentionally
# limited to very common APIs so false positives stay rare.
# --------------------------------------------------------------------------
COMMON_APIS: Tuple[str, ...] = (
    # kernel32 / kernelbase
    "GetModuleHandleA", "GetModuleHandleW", "GetModuleFileNameA",
    "GetModuleFileNameW", "GetProcAddress", "LoadLibraryA", "LoadLibraryW",
    "LoadLibraryExA", "LoadLibraryExW", "FreeLibrary", "VirtualAlloc",
    "VirtualAllocEx", "VirtualFree", "VirtualProtect", "VirtualProtectEx",
    "VirtualQuery", "VirtualQueryEx", "ReadProcessMemory", "WriteProcessMemory",
    "CreateProcessA", "CreateProcessW", "CreateThread", "CreateRemoteThread",
    "OpenProcess", "TerminateProcess", "ExitProcess", "GetCurrentProcess",
    "GetCurrentProcessId", "GetCurrentThread", "GetCurrentThreadId",
    "DuplicateHandle", "CloseHandle", "WaitForSingleObject",
    "WaitForMultipleObjects", "Sleep", "SleepEx", "GetTickCount",
    "GetTickCount64", "QueryPerformanceCounter", "QueryPerformanceFrequency",
    "GetSystemTime", "GetLocalTime", "GetSystemTimeAsFileTime",
    "CreateFileA", "CreateFileW", "ReadFile", "WriteFile", "CloseHandle",
    "SetFilePointer", "SetFilePointerEx", "GetFileSize", "GetFileSizeEx",
    "DeleteFileA", "DeleteFileW", "CopyFileA", "CopyFileW", "MoveFileA",
    "MoveFileW", "CreateDirectoryA", "CreateDirectoryW", "RemoveDirectoryA",
    "GetTempPathA", "GetTempPathW", "GetTempFileNameA", "GetTempFileNameW",
    "GetModuleHandleExA", "FindFirstFileA", "FindFirstFileW", "FindNextFileA",
    "FindNextFileW", "FindClose", "GetFileAttributesA", "GetFileAttributesW",
    "SetFileAttributesA", "GetFullPathNameA", "GetFullPathNameW",
    "GetShortPathNameA", "GetWindowsDirectoryA", "GetWindowsDirectoryW",
    "GetSystemDirectoryA", "GetSystemDirectoryW", "ExpandEnvironmentStringsA",
    "ExpandEnvironmentStringsW", "GetEnvironmentVariableA",
    "GetEnvironmentVariableW", "SetEnvironmentVariableA", "GetCommandLineA",
    "GetCommandLineW", "GetStartupInfoA", "GetStartupInfoW",
    "GetVersion", "GetVersionExA", "GetVersionExW", "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent", "OutputDebugStringA", "OutputDebugStringW",
    "SetUnhandledExceptionFilter", "UnhandledExceptionFilter",
    "AddVectoredExceptionHandler", "RemoveVectoredExceptionHandler",
    "RaiseException", "RtlUnwind", "GetLastError", "SetLastError",
    "FormatMessageA", "FormatMessageW", "LocalAlloc", "LocalFree",
    "GlobalAlloc", "GlobalFree", "HeapAlloc", "HeapFree", "GetProcessHeap",
    "HeapCreate", "HeapDestroy", "InitializeCriticalSection",
    "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection",
    "CreateMutexA", "CreateMutexW", "OpenMutexA", "ReleaseMutex",
    "CreateEventA", "CreateEventW", "OpenEventA", "SetEvent", "ResetEvent",
    "CreateSemaphoreA", "ReleaseSemaphore", "CreatePipe", "PeekNamedPipe",
    "GetExitCodeProcess", "GetExitCodeThread", "ResumeThread", "SuspendThread",
    "SetThreadContext", "GetThreadContext", "FlushInstructionCache",
    "GetSystemInfo", "GetNativeSystemInfo", "IsWow64Process",
    "GetComputerNameA", "GetComputerNameW", "GetUserNameA", "GetUserNameW",
    "Process32First", "Process32Next", "Thread32First", "Thread32Next",
    "Module32First", "Module32Next", "CreateToolhelp32Snapshot",
    "SetConsoleCtrlHandler", "AllocConsole", "FreeConsole", "GetStdHandle",
    "SetHandleInformation", "CreateNamedPipeA", "ConnectNamedPipe",
    "WideCharToMultiByte", "MultiByteToWideChar", "lstrlenA", "lstrlenW",
    "lstrcpyA", "lstrcpyW", "lstrcmpA", "lstrcmpiA", "GetACP", "GetOEMCP",
    "GetCPInfo", "IsValidCodePage", "GetLocaleInfoA", "GetLocaleInfoW",
    "CompareStringA", "CompareStringW", "LCMapStringA", "LCMapStringW",
    "GetStringTypeA", "GetStringTypeW",
    # user32
    "MessageBoxA", "MessageBoxW", "MessageBoxExA", "MessageBoxExW",
    "CreateWindowExA", "CreateWindowExW", "RegisterClassA", "RegisterClassW",
    "RegisterClassExA", "RegisterClassExW", "DefWindowProcA", "DefWindowProcW",
    "DestroyWindow", "ShowWindow", "UpdateWindow", "SetWindowPos",
    "GetWindowRect", "GetClientRect", "MoveWindow", "SetWindowTextA",
    "SetWindowTextW", "GetWindowTextA", "GetWindowTextW", "GetWindowTextLengthA",
    "GetClassNameA", "GetClassNameW", "FindWindowA", "FindWindowW",
    "FindWindowExA", "FindWindowExW", "EnumWindows", "EnumChildWindows",
    "GetForegroundWindow", "SetForegroundWindow", "GetDesktopWindow",
    "GetParent", "SetParent", "GetWindowLongA", "GetWindowLongW",
    "SetWindowLongA", "SetWindowLongW", "GetWindowLongPtrA", "GetWindowLongPtrW",
    "SetWindowLongPtrA", "SetWindowLongPtrW", "SendMessageA", "SendMessageW",
    "PostMessageA", "PostMessageW", "PostQuitMessage", "GetMessageA",
    "GetMessageW", "PeekMessageA", "PeekMessageW", "TranslateMessage",
    "DispatchMessageA", "DispatchMessageW", "CallWindowProcA", "CallWindowProcW",
    "SetWindowsHookExA", "SetWindowsHookExW", "UnhookWindowsHookEx",
    "CallNextHookEx", "GetAsyncKeyState", "GetKeyState", "GetKeyboardState",
    "MapVirtualKeyA", "MapVirtualKeyW", "GetCursorPos", "SetCursorPos",
    "ShowCursor", "LoadCursorA", "LoadCursorW", "SetCursor", "LoadIconA",
    "LoadIconW", "LoadImageA", "LoadImageW", "LoadStringA", "LoadStringW",
    "LoadMenuA", "LoadMenuW", "LoadAcceleratorsA", "LoadAcceleratorsW",
    "CreateMenu", "CreatePopupMenu", "AppendMenuA", "AppendMenuW",
    "TrackPopupMenu", "DestroyMenu", "GetSystemMetrics", "SystemParametersInfoA",
    "SystemParametersInfoW", "SetTimer", "KillTimer", "SetWindowsHookExA",
    "RegisterHotKey", "UnregisterHotKey", "OpenClipboard", "CloseClipboard",
    "EmptyClipboard", "SetClipboardData", "GetClipboardData", "IsWindow",
    "IsWindowVisible", "IsWindowEnabled", "EnableWindow", "InvalidateRect",
    "BeginPaint", "EndPaint", "GetDC", "ReleaseDC", "FillRect", "FrameRect",
    "DrawTextA", "DrawTextW", "SetBkMode", "SetTextColor", "SetBkColor",
    "GetSysColor", "GetSysColorBrush", "GetStockObject", "SelectObject",
    "DeleteObject", "GetObjectA", "GetObjectW", "CreateSolidBrush",
    "CreatePen", "CreateFontA", "CreateFontW", "CreateFontIndirectA",
    "CreateFontIndirectW", "CreateCompatibleDC", "CreateCompatibleBitmap",
    "BitBlt", "StretchBlt", "GetDIBits", "SetDIBits", "TextOutA", "TextOutW",
    "SetWindowPlacement", "GetWindowPlacement", "SetWindowRgn",
    "SetLayeredWindowAttributes", "UpdateLayeredWindow", "AnimateWindow",
    "FlashWindow", "MessageBeep", "GetDlgItem", "SetDlgItemTextA",
    "SetDlgItemTextW", "GetDlgItemTextA", "GetDlgItemTextW", "SendDlgItemMessageA",
    "SendDlgItemMessageW", "DialogBoxParamA", "DialogBoxParamW",
    "CreateDialogParamA", "CreateDialogParamW", "EndDialog", "SetFocus",
    "GetFocus", "SetCapture", "ReleaseCapture", "ClientToScreen", "ScreenToClient",
    "GetWindowThreadProcessId", "AttachThreadInput", "AllowSetForegroundWindow",
    "ChangeWindowMessageFilter", "SetProcessDPIAware", "SetThreadDpiAwarenessContext",
    # gdi32 / gdiplus
    "CreateHatchBrush", "CreatePatternBrush", "CreateDIBitmap",
    "GdipDrawLineI", "GdipCreateBitmapFromFile", "GdipSaveImageToFile",
    # advapi32
    "RegOpenKeyA", "RegOpenKeyW", "RegOpenKeyExA", "RegOpenKeyExW",
    "RegCreateKeyA", "RegCreateKeyW", "RegCreateKeyExA", "RegCreateKeyExW",
    "RegCloseKey", "RegSetValueA", "RegSetValueW", "RegSetValueExA",
    "RegSetValueExW", "RegQueryValueA", "RegQueryValueW", "RegQueryValueExA",
    "RegQueryValueExW", "RegDeleteKeyA", "RegDeleteKeyW", "RegDeleteValueA",
    "RegEnumKeyA", "RegEnumKeyW", "RegEnumKeyExA", "RegEnumKeyExW",
    "RegEnumValueA", "RegEnumValueW", "OpenProcessToken", "OpenThreadToken",
    "GetTokenInformation", "SetTokenInformation", "AdjustTokenPrivileges",
    "LookupPrivilegeValueA", "LookupPrivilegeValueW", "ImpersonateLoggedOnUser",
    "RevertToSelf", "LogonUserA", "LogonUserW", "CryptAcquireContextA",
    "CryptAcquireContextW", "CryptReleaseContext", "CryptGenRandom",
    "CryptCreateHash", "CryptHashData", "CryptDeriveKey", "CryptEncrypt",
    "CryptDecrypt", "CryptImportKey", "CryptExportKey", "CryptDestroyKey",
    "CryptDestroyHash", "CryptStringToBinaryA", "CryptStringToBinaryW",
    "CertFindCertificateInStore", "SetSecurityDescriptorDacl",
    "GetSecurityDescriptorDacl", "InitializeSecurityDescriptor",
    "SetFileSecurityA", "GetFileSecurityA", "AllocateAndInitializeSid",
    "FreeSid", "EqualSid", "CheckTokenMembership", "CreateWellKnownSid",
    # shell / shlwapi / com
    "SHGetDesktopFolder", "SHGetFolderPathA", "SHGetFolderPathW",
    "SHGetSpecialFolderPathA", "SHGetSpecialFolderPathW", "ShellExecuteA",
    "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "PathIsDirectoryW",
    "PathFileExistsA", "PathFileExistsW", "PathCombineA", "PathCombineW",
    "PathRemoveFileSpecA", "PathAppendA", "PathGetFileNameA", "PathFindFileNameA",
    "PathIsRelativeA", "PathIsAbsoluteA", "StrCmpIA", "StrCmpNA", "StrCpyA",
    "StrCpyW", "StrStrA", "StrStrW", "StrLenA", "StrLenW",
    "CoInitialize", "CoInitializeEx", "CoUninitialize", "CoCreateInstance",
    "CoCreateInstanceEx", "CoGetClassObject", "CoTaskMemAlloc", "CoTaskMemFree",
    "RevokeDragDrop", "RegisterDragDrop", "OleInitialize", "OleUninitialize",
    "OleUIBusyW", "OleUIBusyA", "CoInternetCombineUrl", "CoInternetQueryInfo",
    "SysAllocString", "SysFreeString", "SysStringLen", "VariantClear",
    "VariantInit", "VariantChangeType", "PropVariantToString",
    # oleaut32 / comctl / misc runtimes
    "timeKillEvent", "timeSetEvent", "timeGetTime", "PlaySoundA", "PlaySoundW",
    "ICInfo", "ImmReleaseContext", "IsThemeBackgroundPartiallyTransparent",
    "GetOpenFileNameW", "GetOpenFileNameA", "GetSaveFileNameW",
    "DocumentPropertiesW", "DocumentPropertiesA", "HttpCreateHttpHandle",
    "InternetCanonicalizeUrlW", "InternetOpenA", "InternetOpenW",
    "InternetOpenUrlA", "InternetOpenUrlW", "InternetReadFile",
    "InternetCloseHandle", "InternetQueryDataAvailable", "HttpOpenRequestA",
    "HttpOpenRequestW", "HttpSendRequestA", "HttpSendRequestW",
    "HttpQueryInfoA", "HttpQueryInfoW", "HttpAddRequestHeadersA",
    "WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest", "WinHttpSendRequest",
    "WinHttpReceiveResponse", "WinHttpReadData", "WinHttpCloseHandle",
    "DwmExtendFrameIntoClientArea", "DwmSetWindowAttribute",
    "DwmIsCompositionEnabled", "PdhAddCounterW", "PdhOpenQuery",
    "PdhCollectQueryData", "GetFileVersionInfoA", "GetFileVersionInfoW",
    "GetFileVersionInfoSizeA", "GetFileVersionInfoSizeW",
    "VerQueryValueA", "VerQueryValueW", "CreateStdAccessibleObject",
    "SetWinEventHook", "UnhookWinEvent", "GetDeviceCaps", "EnumDisplayDevicesW",
    "EnumDisplaySettingsW", "ChangeDisplaySettingsExW",
    # CRT (api-ms-win-crt-*) - extremely common in MinGW/MSVC stubs
    "__acrt_iob_func", "__p__commode", "_crt_atexit",
    "_set_invalid_parameter_handler", "_initterm", "_initterm_e",
    "malloc", "free", "calloc", "realloc", "memcpy", "memset", "memmove",
    "memcmp", "strlen", "strcpy", "strncpy", "strcat", "strcmp", "strncmp",
    "strstr", "strchr", "strrchr", "sprintf", "snprintf", "vsnprintf",
    "printf", "fprintf", "fopen", "fclose", "fread", "fwrite", "fseek",
    "ftell", "fflush", "setvbuf", "abort", "exit", "_exit", "getenv",
    "atoi", "atol", "strtol", "strtoul", "qsort", "bsearch", "time", "localtime",
    "rand", "srand", "new", "delete",
)
COMMON_API_SET = frozenset(COMMON_APIS)

# String classifiers ---------------------------------------------------------
_URL_RE = re.compile(r"^(?:https?|ftp|ws|wss)://", re.I)
_URL_ANY_RE = re.compile(r"(?:https?|ftp)://", re.I)
_DLL_RE = re.compile(r"^[\w.\-]+\.(?:dll|exe|sys|drv|ocx|cpl|scr)$", re.I)
_PDB_RE = re.compile(r"\.pdb$", re.I)
_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\|/[A-Za-z0-9_.\-]+/)")
_PATH_ANY_RE = re.compile(r"(?:[A-Za-z]:\\|\\\\[A-Za-z])")
_REG_RE = re.compile(r"^(?:HKEY_|HKLM|HKCU|HKCR|HKU|Software\\|SOFTWARE\\|SYSTEM\\|SYSTEM\\|Wow6432Node)")
_EMAIL_RE = re.compile(r"^[\w.+\-]+@[\w\-]+\.[\w.\-]+$")
_VERSIONLIKE_RE = re.compile(r"^(?:v?\d+\.\d+[\d.]*)$")
_ERROR_WORDS = ("error", "fail", "cannot", "can't", "unable", "denied",
                "invalid", "corrupt", "expired", "trial", "license",
                "protect", "detect", "debug", "violation", "expire",
                "Themida", "WinLicense", "VMProtect", "Enigma", "warning",
                "Please", "sorry", "not allowed")
_PRODUCT_WORDS = ("version", "product", "company", "copyright", "demo",
                  "bandicam", "bandi", "winlicense", "themida", "vlproject",
                  "wlsoftware", "name")
_NOISE_RE = re.compile(r"^[0-9a-fA-F]{8,}$")


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------
def _hex(v: Optional[int]) -> Optional[str]:
    return None if v is None else hex(int(v))


def hashlib_sha256(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()[:32]


def _i(v: Any, default: int = 0) -> int:
    """Best-effort int conversion for ints or '0x..' strings."""
    if v is None:
        return default
    if isinstance(v, int):
        return v
    try:
        return int(str(v), 0)
    except (TypeError, ValueError):
        return default


def _count_nonzero(blob: bytes) -> int:
    """Count bytes that are not 0x00 (bytes.translate deletes zeros in C)."""
    if not blob:
        return 0
    return len(blob.translate(None, b"\x00"))


def _diff_count(a: bytes, b: bytes) -> int:
    """Number of differing bytes between two equal-length buffers (fast path)."""
    n = min(len(a), len(b))
    if n <= 0:
        return abs(len(a) - len(b))
    x = (int.from_bytes(a[:n], "big") ^ int.from_bytes(b[:n], "big")).to_bytes(n, "big")
    return len(x.translate(None, b"\x00"))


def _diff_runs(a: bytes, b: bytes, limit: int = 200) -> List[Tuple[int, int]]:
    """(offset, length) runs of differing bytes, first ``limit`` runs."""
    n = min(len(a), len(b))
    if n <= 0:
        return []
    x = (int.from_bytes(a[:n], "big") ^ int.from_bytes(b[:n], "big")).to_bytes(n, "big")
    runs: List[Tuple[int, int]] = []
    for m in re.finditer(rb"[^\x00]+", x):
        runs.append((m.start(), m.end() - m.start()))
        if len(runs) >= limit:
            break
    return runs


def _page_entropies(blob: bytes, max_pages: int = 0) -> List[float]:
    """Page entropies; ``max_pages`` samples every k-th page for huge buffers."""
    count = (len(blob) + PAGE - 1) // PAGE
    step = 1
    if max_pages and count > max_pages:
        step = max(1, count // max_pages)
    out: List[float] = []
    for index, off in enumerate(range(0, len(blob), PAGE)):
        if step > 1 and index % step:
            continue
        out.append(entropy(blob[off:off + PAGE]))
    return out


def _entropy_stats(values: Sequence[float]) -> Dict[str, float]:
    if not values:
        return {"min": 0.0, "median": 0.0, "max": 0.0, "mean": 0.0}
    s = sorted(values)
    return {"min": round(s[0], 3), "median": round(s[len(s) // 2], 3),
            "max": round(s[-1], 3),
            "mean": round(sum(s) / len(s), 3)}


def _prologue_hits(blob: bytes) -> int:
    total = 0
    for pat in PROLOGUES:
        total += blob.count(pat)
    return total


def _is_code_like(blob: bytes) -> bool:
    return _prologue_hits(blob) > 0


def _disasm_code_ratio(blob: bytes) -> Optional[float]:
    """Fraction of bytes decoded by capstone from the best of a few offsets.

    Optional evidence only: returns None when capstone is unavailable or the
    blob is too small.  Used on a bounded number of decrypted regions.
    """
    if len(blob) < 64:
        return None
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
    except Exception:  # pragma: no cover - optional dependency
        return None
    best = 0.0
    for mode, bits_hint in ((CS_MODE_64, 64), (CS_MODE_32, 32)):
        if bits_hint == 64 and blob[:1] == b"\x55":
            pass
        try:
            md = Cs(CS_ARCH_X86, mode)
            md.detail = False
        except Exception:  # pragma: no cover
            return None
        for skip in (0, 4, 8):
            chunk = blob[skip:]
            covered = 0
            for insn in md.disasm(chunk, 0x1000):
                covered += insn.size
                if covered > len(chunk):
                    break
            ratio = covered / max(1, len(chunk))
            best = max(best, ratio)
            if best > 0.85:
                return round(best, 3)
    return round(best, 3)


def _strings(blob: bytes, min_len: int = 5,
             limit: int = 200000) -> Tuple[List[Tuple[int, str]], List[Tuple[int, str]]]:
    """Extract (offset, text) ASCII and UTF-16LE printable strings."""
    ascii_out: List[Tuple[int, str]] = []
    for m in ASCII_RE.finditer(blob):
        if len(m.group()) < min_len:
            continue
        try:
            text = m.group().decode("latin-1")
        except Exception:
            continue
        ascii_out.append((m.start(), text))
        if len(ascii_out) >= limit:
            break
    utf16_out: List[Tuple[int, str]] = []
    for m in UTF16_RE.finditer(blob):
        raw = m.group()
        if len(raw) < min_len * 2:
            continue
        try:
            text = raw.decode("utf-16le")
        except Exception:
            continue
        utf16_out.append((m.start(), text))
        if len(utf16_out) >= limit:
            break
    return ascii_out, utf16_out


def _string_is_noise(text: str) -> bool:
    if len(text) < 5:
        return True
    if _NOISE_RE.match(text):
        return True
    letters = sum(1 for c in text if c.isalpha())
    if letters / len(text) < 0.45:
        return True
    # long runs without a separator are usually code bytes / base64
    if len(text) >= 24 and " " not in text and "\\" not in text and "/" not in text \
            and "." not in text and "_" not in text:
        return True
    return False


def _classify_string(text: str) -> str:
    """Bucket a printable string into a small, explainable category."""
    if _URL_ANY_RE.search(text):
        return "url"
    if _PDB_RE.search(text):
        return "pdb"
    if _DLL_RE.match(text):
        return "module"
    if _REG_RE.match(text) or "\\Registry\\" in text or "\\Software\\" in text:
        return "registry"
    if _EMAIL_RE.match(text):
        return "email"
    if _PATH_ANY_RE.search(text) or _PATH_RE.match(text):
        return "path"
    if text in COMMON_API_SET:
        return "api"
    lowered = text.lower()
    if any(w in lowered for w in (w.lower() for w in _ERROR_WORDS)):
        return "message"
    if any(w in lowered for w in (w.lower() for w in _PRODUCT_WORDS)):
        return "product"
    if _VERSIONLIKE_RE.match(text):
        return "version"
    if re.match(r"^[A-Z][A-Za-z0-9]{5,}(?:W|A)$", text):
        return "api-like"
    return "other"


INTERESTING_CLASSES = frozenset((
    "url", "path", "pdb", "registry", "module", "email", "api", "api-like",
    "message", "product", "version"))


def _interesting_strings(entries: Iterable[Tuple[int, str]],
                         cap_per_class: int = 12) -> Dict[str, List[Dict[str, Any]]]:
    buckets: Dict[str, List[Dict[str, Any]]] = {}
    counts: Dict[str, int] = {}
    for va, text in entries:
        if _string_is_noise(text):
            continue
        cat = _classify_string(text)
        if cat not in INTERESTING_CLASSES:
            continue
        counts[cat] = counts.get(cat, 0) + 1
        bucket = buckets.setdefault(cat, [])
        if len(bucket) < cap_per_class:
            bucket.append({"va": _hex(va), "text": text[:200]})
    buckets["_counts"] = counts  # type: ignore[assignment]
    return buckets


def _read_json(path: str) -> Any:
    try:
        return load_json(path)
    except Exception:
        return None


# --------------------------------------------------------------------------
# dump set loading
# --------------------------------------------------------------------------
class DumpSet:
    """Everything found in one memory-dump / staged-snapshot directory."""

    def __init__(self, root: str) -> None:
        self.root = os.path.abspath(root)
        self.kind = "unknown"           # staged | memory-dump | single-dump
        self.memory_dump_path = ""
        self.memory_map: Dict[str, Any] = {}
        self.extra_memory_path = ""
        self.extra_map: List[Dict[str, Any]] = []
        self.extra_data = b""
        self.stage_dumps: Dict[str, Any] = {}
        self.stage_entries: List[Dict[str, Any]] = []
        # memory_dump.bin (or the lone dump file) counts as a candidate too
        self.memory_entry: Optional[Dict[str, Any]] = None
        self.stats: Dict[str, Any] = {}
        self.api_calls: List[Any] = []
        self.image_base = 0
        self.image_size = 0
        self.original_path = ""
        self.original_pe: Optional[PEImage] = None
        self._memory_pe: Optional[PEImage] = None
        self._memory_pe_done = False
        self.warnings: List[str] = []
        self.elapsed = 0.0

    # -- raw sources ------------------------------------------------------
    def image_path_for(self, entry: Dict[str, Any]) -> str:
        return entry.get("path") or self.memory_dump_path

    def load_image(self, entry: Dict[str, Any]) -> bytes:
        path = self.image_path_for(entry)
        with open(path, "rb") as fh:
            blob = fh.read(MAX_IMAGE + 1)
        if len(blob) > MAX_IMAGE:
            self.warnings.append(f"{os.path.basename(path)} exceeds {human_size(MAX_IMAGE)}")
            blob = blob[:MAX_IMAGE]
        return blob

    def image_span(self) -> int:
        """Span of the image as mapped (usually SizeOfImage)."""
        if self.image_size:
            return self.image_size
        return 0

    # -- memory PE --------------------------------------------------------
    def memory_pe(self) -> Optional[PEImage]:
        """Parse headers from the memory image with mapped-layout RVA->offset.

        The dump is a *mapped* image: every section's data sits at its RVA, so
        we patch the parsed section table (raw_offset = va, raw_size = vsize)
        and re-parse the import directory against the in-memory layout.
        """
        if self._memory_pe_done:
            return self._memory_pe
        self._memory_pe_done = True
        image_path = self.memory_dump_path
        if not image_path and self.stage_entries:
            # no dedicated memory_dump.bin: a stage snapshot is a full image too
            image_path = self.stage_entries[0].get("path") or ""
        if not image_path or not os.path.isfile(image_path):
            return None
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(suffix=".revdec-dump.bin")
            with os.fdopen(fd, "wb") as fh:
                with open(image_path, "rb") as src:
                    while True:
                        chunk = src.read(8 << 20)
                        if not chunk:
                            break
                        fh.write(chunk)
            pe = PEImage(tmp)
            if pe.error:
                self.warnings.append(f"memory image is not a parsable PE: {pe.error}")
                return None
            data = pe.data
            for sec in pe.sections:
                sec.raw_offset = sec.va
                sec.raw_size = max(sec.vsize, sec.raw_size)
            pe.data = data
            pe.size_of_headers = max(
                pe.size_of_headers,
                min(pe.section_table_offset + pe.nsections * 40 + 40, PAGE))
            pe.imports = []
            pe._parse_imports()
            pe._parse_tls()
            self._memory_pe = pe
        except Exception as exc:  # pragma: no cover - defensive
            self.warnings.append(f"memory PE parse failed: {type(exc).__name__}: {exc}")
            self._memory_pe = None
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
        return self._memory_pe

    # -- regions ----------------------------------------------------------
    def sections(self) -> List[Dict[str, Any]]:
        pe = self.memory_pe()
        if pe is None:
            return []
        out: List[Dict[str, Any]] = []
        for sec in pe.sections:
            span = max(sec.vsize, sec.raw_size)
            out.append({
                "name": sec.name.strip("\x00 ") or "(unnamed)",
                "va": sec.va,
                "vsize": sec.vsize,
                "raw_size": sec.raw_size,
                "characteristics": sec.characteristics,
                "is_exec": bool(sec.characteristics & SCN_MEM_EXECUTE),
                "is_write": bool(sec.characteristics & SCN_MEM_WRITE),
                "span": span,
                "disk_entropy": round(float(sec.raw_entropy or 0.0), 3),
                "disk_raw_offset": sec.raw_offset,
            })
        return out

    def extra_regions(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for item in self.extra_map:
            addr = _i(item.get("addr"))
            size = _i(item.get("size"))
            offset = _i(item.get("offset"))
            data = self.extra_data[offset:offset + size]
            if len(data) < size:
                data = data + b"\x00" * (size - len(data))
            out.append({"addr": addr, "size": size, "perms": item.get("perms", ""),
                        "origin": item.get("origin", ""), "data": data})
        return out

    def extra_written_ranges(self) -> List[Tuple[int, int]]:
        out: List[Tuple[int, int]] = []
        for item in self.extra_regions():
            if item["data"] and _count_nonzero(item["data"]):
                out.append((item["addr"], item["addr"] + item["size"]))
        return out

    def written_ranges(self) -> List[Tuple[int, int]]:
        out: List[Tuple[int, int]] = []
        for pair in self.stats.get("writes") or []:
            try:
                out.append((_i(pair[0]), _i(pair[1])))
            except (IndexError, TypeError):
                continue
        return out

    def allocations(self) -> List[Dict[str, Any]]:
        out = []
        for alloc in self.stats.get("allocations") or []:
            addr = _i(alloc.get("addr"))
            size = _i(alloc.get("size"))
            if addr and size > 0:
                out.append({"addr": addr, "size": size,
                            "protect": _i(alloc.get("protect"))})
        return out

    # -- rebuild adapter support -----------------------------------------
    def read_va(self, va: int, size: int, image: Optional[bytes] = None) -> bytes:
        if size <= 0:
            return b""
        base = self.image_base
        span = len(image) if image is not None else self.image_span()
        blob = image if image is not None else b""
        out = bytearray()
        pos, end = va, va + size
        extras = self.extra_regions()
        while pos < end:
            if blob and base <= pos < base + span:
                off = pos - base
                n = min(span - off, end - pos)
                out.extend(blob[off:off + n])
                pos += n
                continue
            hit = None
            for item in extras:
                if item["addr"] <= pos < item["addr"] + item["size"]:
                    hit = item
                    break
            if hit is not None:
                off = pos - hit["addr"]
                n = min(hit["size"] - off, end - pos)
                out.extend(hit["data"][off:off + n])
                pos += n
                continue
            n = min(end - pos, PAGE)
            out.extend(b"\x00" * n)
            pos += n
        return bytes(out)

    # -- summary ----------------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        return {
            "root": self.root,
            "kind": self.kind,
            "image_base": _hex(self.image_base),
            "image_size": self.image_span(),
            "memory_dump": self.memory_dump_path or None,
            "stage_count": len(self.stage_entries),
            "stage_dumps_meta": bool(self.stage_dumps),
            "extra_regions": len(self.extra_map),
            "original": self.original_path or None,
            "original_found": bool(self.original_pe is not None),
            "warnings": self.warnings[:20],
        }


def _infer_image_base(blob: bytes) -> Tuple[int, int, str, int]:
    """Return (image_base, size_of_image, machine, bits) from a mapped image."""
    if len(blob) < 0x40 or blob[:2] != b"MZ":
        return 0, 0, "", 0
    try:
        lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
        if lfanew + 24 > len(blob) or blob[lfanew:lfanew + 4] != b"PE\x00\x00":
            return 0, 0, "", 0
        machine = struct.unpack_from("<H", blob, lfanew + 4)[0]
        opt = lfanew + 24
        magic = struct.unpack_from("<H", blob, opt)[0]
        if magic == PE32P_MAGIC:
            bits = 64
            image_base = struct.unpack_from("<Q", blob, opt + 24)[0]
        elif magic == PE32_MAGIC:
            bits = 32
            image_base = struct.unpack_from("<I", blob, opt + 28)[0]
        else:
            return 0, 0, "", 0
        size_of_image = struct.unpack_from("<I", blob, opt + 56)[0]
        return image_base, size_of_image, hex(machine), bits
    except struct.error:
        return 0, 0, "", 0


def _locate_original(root: str) -> str:
    """Find the original on-disk PE this dump came from.

    The pipeline stores the input path in ``report.json``; walk the ancestors
    of the dump directory, read the first report we find and prefer its
    top-level ``path``.  This is how a dump directory is tied back to the
    packed sample so byte-level differences can be computed.
    """
    cur = os.path.abspath(root)
    for _ in range(6):
        candidate = os.path.join(cur, "report.json")
        if os.path.isfile(candidate):
            data = _read_json(candidate)
            if isinstance(data, dict):
                path = data.get("path") or ""
                if path and os.path.isfile(path) and not os.path.isdir(path):
                    with open(path, "rb") as fh:
                        if fh.read(2) == b"MZ":
                            return os.path.abspath(path)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return ""


def _glob_stage_files(root: str) -> List[str]:
    try:
        names = os.listdir(root)
    except OSError:
        return []
    found = [n for n in names if n.startswith("stage_") and n.lower().endswith(".bin")]
    found.sort()
    return [os.path.join(root, n) for n in found]


def load_dump_dir(path: str) -> DumpSet:
    """Load a dump/snapshot directory (or a single dumped image file)."""
    started = time.time()
    ds = DumpSet(path)
    if not os.path.exists(ds.root):
        raise ValueError(f"path does not exist: {path}")
    try:
        if os.path.isfile(ds.root):
            # a single dumped image: infer base/size from the PE header
            ds.kind = "single-dump"
            ds.memory_dump_path = ds.root
        else:
            names = set(os.listdir(ds.root))
            has_map = "memory_map.json" in names
            has_stage = "stage_dumps.json" in names
            candidates = [n for n in ("memory_dump.bin", "dump.bin", "image.bin")
                          if n in names]
            if not candidates:
                candidates = [n for n in sorted(names)
                              if n.lower().endswith(".bin")
                              and not n.startswith("stage_")
                              and n not in ("extra_memory.bin",)]
            if candidates:
                ds.memory_dump_path = os.path.join(ds.root, candidates[0])
            if has_map:
                ds.memory_map = _read_json(os.path.join(ds.root, "memory_map.json")) or {}
            if has_stage:
                ds.stage_dumps = _read_json(os.path.join(ds.root, "stage_dumps.json")) or {}
            stats_path = os.path.join(ds.root, "unpack_stats.json")
            if os.path.isfile(stats_path):
                ds.stats = _read_json(stats_path) or {}
            api_path = os.path.join(ds.root, "api_calls.json")
            if os.path.isfile(api_path):
                calls = _read_json(api_path)
                ds.api_calls = calls if isinstance(calls, list) else []
            extra_path = os.path.join(ds.root, "extra_memory.bin")
            if os.path.isfile(extra_path):
                ds.extra_memory_path = extra_path
                with open(extra_path, "rb") as fh:
                    ds.extra_data = fh.read(MAX_IMAGE)
                ds.extra_map = list(ds.memory_map.get("extra_memory") or [])
            # stage entries: prefer the metadata in stage_dumps.json
            meta_dumps = list(ds.stage_dumps.get("dumps") or [])
            globbed = _glob_stage_files(ds.root)
            by_name = {os.path.basename(p): p for p in globbed}
            for index, item in enumerate(meta_dumps):
                item = dict(item or {})
                spath = item.get("path") or ""
                if not (spath and os.path.isfile(spath)):
                    for name, full in by_name.items():
                        if name.startswith(f"stage_{index:02d}_"):
                            spath = full
                            break
                if not spath or not os.path.isfile(spath):
                    continue
                item["path"] = spath
                item["index"] = index
                ds.stage_entries.append(item)
            if not ds.stage_entries:
                for path_ in globbed:
                    name = os.path.basename(path_)
                    m = re.match(r"stage_(\d+)_([0-9a-fA-F]+)_(.*)\.bin$", name)
                    tag = m.group(3) if m else "snapshot"
                    insn = int(m.group(2), 16) if m else 0
                    ds.stage_entries.append({
                        "path": path_, "tag": tag, "insn": insn,
                        "index": len(ds.stage_entries),
                    })
            if ds.stage_entries:
                ds.kind = "staged"
            elif ds.memory_dump_path:
                ds.kind = "memory-dump"
            else:
                raise ValueError(f"no memory dump or stage snapshot found in {path}")
            # image base / span
            base = _i(ds.memory_map.get("image_base")) if ds.memory_map else 0
            image = b""
            if ds.memory_dump_path:
                with open(ds.memory_dump_path, "rb") as fh:
                    image = fh.read(MAX_IMAGE)
            if not image:
                # fall back to the first stage snapshot
                try:
                    with open(ds.stage_entries[0]["path"], "rb") as fh:
                        image = fh.read(MAX_IMAGE)
                except (OSError, IndexError):
                    image = b""
            inferred_base, inferred_span, machine, bits = _infer_image_base(image)
            ds.image_base = base or inferred_base
            if not ds.image_base:
                raise ValueError("cannot determine image base (no memory_map.json "
                                 "and no valid PE header in the dump)")
            ds.image_size = _i((ds.memory_map or {}).get("regions", [{}])[0].get("size")) \
                if ds.memory_map else 0
            if not ds.image_size:
                ds.image_size = inferred_span or len(image)
            ds._machine = machine
            ds._bits = bits
            for stage in ds.stage_entries:
                if not stage.get("sha256"):
                    stage["sha256"] = ""
            # the final memory dump is itself a candidate snapshot
            mem_entry = {
                "path": ds.memory_dump_path, "tag": "final-memory",
                "insn": _i(ds.stats.get("insns")), "index": len(ds.stage_entries),
                "source": "memory_dump",
            }
            if ds.memory_dump_path:
                ds.memory_entry = mem_entry
        # single-dump case: infer from the file itself
        if ds.kind == "single-dump":
            with open(ds.root, "rb") as fh:
                head = fh.read(1 << 20)
            base, span, machine, bits = _infer_image_base(head)
            if not base:
                raise ValueError("single dump is not a mapped PE image")
            ds.image_base = base
            ds.image_size = span or os.path.getsize(ds.root)
            ds._machine = machine
            ds._bits = bits
            ds.stage_entries = []
            ds.memory_entry = {"path": ds.root, "tag": "single-dump", "insn": 0,
                               "index": 0, "source": "single"}
        # original on-disk sample (for byte-level diff)
        ds.original_path = _locate_original(ds.root)
        if ds.original_path:
            try:
                pe = PEImage(ds.original_path)
                if not pe.error:
                    ds.original_pe = pe
                else:
                    ds.warnings.append(f"original is not a parsable PE: {pe.error}")
            except Exception as exc:
                ds.warnings.append(f"original parse failed: {type(exc).__name__}: {exc}")
        else:
            ds.warnings.append("original on-disk sample not found (no report.json "
                               "ancestor path); disk-diff metrics skipped")
    except ValueError:
        raise
    except Exception as exc:  # pragma: no cover - defensive
        raise ValueError(f"failed to load dump directory: {type(exc).__name__}: {exc}") from exc
    ds.elapsed = round(time.time() - started, 3)
    return ds


# --------------------------------------------------------------------------
# disk baseline (mapped layout) for byte-level diff
# --------------------------------------------------------------------------
def _disk_baseline(ds: DumpSet) -> Optional[Dict[str, Any]]:
    pe = ds.original_pe
    if pe is None:
        return None
    span = max(pe.size_of_image, pe.max_section_end, pe.size_of_headers,
               ds.image_span())
    span = min(span, MAX_IMAGE)
    image = bytearray(span)
    known = bytearray(span)
    header_n = min(pe.size_of_headers, span, len(pe.data))
    if header_n > 0:
        image[:header_n] = pe.data[:header_n]
        known[:header_n] = b"\x01" * header_n
    sections = []
    for sec in pe.sections:
        span_s = max(sec.vsize, sec.raw_size)
        if sec.va < span:
            n = min(sec.raw_size, span - sec.va, max(0, len(pe.data) - sec.raw_offset))
            if n > 0:
                image[sec.va:sec.va + n] = pe.data[sec.raw_offset:sec.raw_offset + n]
                known[sec.va:sec.va + n] = b"\x01" * n
            sections.append({"name": sec.name, "va": sec.va,
                             "vsize": sec.vsize, "raw_size": sec.raw_size,
                             "span": span_s,
                             "known": _count_nonzero(known[sec.va:sec.va + max(0, n)])
                             if n > 0 else 0})
    return {"image": bytes(image), "known": bytes(known), "span": span,
            "pe": pe, "sections": sections}


def _section_disk_metrics(baseline: Optional[Dict[str, Any]],
                          image: bytes,
                          light: bool = False) -> Dict[str, Dict[str, Any]]:
    """per-section: disk entropy, memory entropy, changed/new/overwritten bytes."""
    out: Dict[str, Dict[str, Any]] = {}
    if baseline is None:
        return out
    disk = baseline["image"]
    pe = baseline["pe"]
    span = min(len(image), len(disk))
    for sec in pe.sections:
        start = sec.va
        end = min(span, sec.va + max(sec.vsize, sec.raw_size))
        if start >= span or end <= start:
            continue
        mem = image[start:end]
        dis = disk[start:end]
        # the disk image holds this section's raw data contiguously at its VA
        raw = max(0, min(sec.raw_size, len(mem)))
        if 0 < len(pe.data) >= sec.raw_offset:
            raw = min(raw, max(0, len(pe.data) - sec.raw_offset))
        changed = _diff_count(mem, dis)
        overwritten = _diff_count(mem[:raw], dis[:raw]) if raw else 0
        new_bytes = _count_nonzero(mem[raw:]) if raw < len(mem) else 0
        out[f"{sec.name}@{hex(start)}"] = {
            "name": sec.name,
            "va": start,
            "span": len(mem),
            "raw": raw,
            "disk_entropy": round(float(sec.raw_entropy or 0.0), 3),
            "mem_entropy": 0.0 if light else round(entropy(mem), 3),
            "changed": changed,
            "new_bytes": new_bytes,
            "overwritten": overwritten,
            "nonzero": _count_nonzero(mem),
        }
    return out


# --------------------------------------------------------------------------
# per-snapshot metrics
# --------------------------------------------------------------------------
def _pages_in_ranges(ranges: Sequence[Tuple[int, int]], base: int,
                     span: int) -> int:
    pages = set()
    for start, end in ranges:
        lo = max(start, base)
        hi = min(end, base + span)
        if hi <= lo:
            continue
        for page in range(lo & ~(PAGE - 1), hi, PAGE):
            pages.add(page)
    return len(pages)


def _range_blobs(image: bytes, base: int, ranges: Sequence[Tuple[int, int]]
                 ) -> List[Tuple[int, bytes]]:
    out: List[Tuple[int, bytes]] = []
    for start, end in ranges:
        lo = max(start, base) - base
        hi = min(end, base + len(image)) - base
        if hi > lo:
            out.append((base + lo, image[lo:hi]))
    return out


def _snapshot_metrics(image: bytes, ds: DumpSet,
                      baseline: Optional[Dict[str, Any]],
                      prev_image: Optional[bytes],
                      entry: Dict[str, Any],
                      light: bool = False,
                      section_entropy: bool = True) -> Dict[str, Any]:
    """Per-snapshot metrics.

    ``light=True`` skips the expensive whole-image string scan (used by the
    rebuild path, which only needs the ranking signals).  ``section_entropy``
    can be turned off for the cheap first analysis pass over many snapshots;
    only the selected best snapshot is re-measured with section entropies.
    """
    started = time.time()
    base = ds.image_base
    span = len(image)
    ranges = ds.written_ranges()
    written_pages = _pages_in_ranges(ranges, base, span)
    written_blobs = _range_blobs(image, base, ranges)
    written_bytes = sum(len(b) for _a, b in written_blobs)
    written_entropy = (round(sum(len(b) * entropy(b) for _a, b in written_blobs)
                             / max(1, written_bytes), 3)
                       if written_blobs else 0.0)
    written_nonzero = sum(_count_nonzero(b) for _a, b in written_blobs)
    written_prologues = sum(_prologue_hits(b) for _a, b in written_blobs)
    written_strings = 0
    for _a, blob in written_blobs:
        written_strings += len(ASCII_RE.findall(blob))

    # strings of the whole image (counts + interesting samples)
    if light:
        ascii_strings, utf16_strings = [], []
        interesting: Dict[str, Any] = {}
        interesting_counts: Dict[str, int] = {}
    else:
        ascii_strings, utf16_strings = _strings(image)
        interesting = _interesting_strings(
            [(base + off, text) for off, text in ascii_strings])
        interesting_counts = interesting.pop("_counts", {})

    # MZ / PE headers
    pe_headers = _scan_pe_headers(image, base)

    # section table numbers
    sections = ds.sections()
    exec_pages = sum(
        (max(s["vsize"], s["raw_size"]) + PAGE - 1) // PAGE
        for s in sections if s["is_exec"] and s["vsize"] > 0)
    written_exec_pages = 0
    written_code_pages = 0
    for page_addr, blob in written_blobs:
        for off in range(0, len(blob), PAGE):
            page = blob[off:off + PAGE]
            va = page_addr + off
            if not _count_nonzero(page):
                continue
            sec = _section_at(sections, va, base)
            if sec and sec["is_exec"]:
                written_exec_pages += 1
                if _prologue_hits(page):
                    written_code_pages += 1

    # byte-level diff against the on-disk sample
    changed_vs_disk = 0
    new_vs_disk = 0
    overwritten_vs_disk = 0
    section_metrics: Dict[str, Dict[str, Any]] = {}
    if baseline is not None:
        section_metrics = _section_disk_metrics(
            baseline, image, light=light or not section_entropy)
        # bytes present in memory where the on-disk image had no raw data
        new_vs_disk = sum(item["new_bytes"] for item in section_metrics.values())
        overwritten_vs_disk = sum(item["overwritten"]
                                  for item in section_metrics.values())
        if light:
            changed_vs_disk = sum(item["changed"]
                                  for item in section_metrics.values())
        else:
            disk = baseline["image"]
            n = min(len(image), len(disk))
            changed_vs_disk = _diff_count(image[:n], disk[:n])

    # in-window writing: bytes changed vs the previous retained snapshot
    changed_vs_prev = 0
    prev_runs: List[Tuple[int, int]] = []
    if prev_image is not None:
        n = min(len(image), len(prev_image))
        changed_vs_prev = _diff_count(image[:n], prev_image[:n])
        if not light:
            prev_runs = _diff_runs(image[:n], prev_image[:n], limit=50)

    # per-page entropy over the written window (decryption signal, sampled)
    page_ents: List[float] = []
    for _addr, blob in written_blobs:
        page_ents.extend(_page_entropies(blob, max_pages=256))

    # non-image memory captured at stop time (heap/allocated): report separately
    extra_entries: List[Dict[str, Any]] = []
    extra_written_pages = 0
    for item in ds.extra_regions():
        data = item["data"]
        if not data:
            continue
        nz_pages = sum(1 for off in range(0, len(data), PAGE)
                       if _count_nonzero(data[off:off + PAGE]))
        extra_written_pages += nz_pages
        extra_entries.append({
            "addr": _hex(item["addr"]), "size": item["size"],
            "perms": item["perms"], "origin": item["origin"],
            "entropy": round(entropy(data), 3),
            "nonzero_pages": nz_pages,
            "strings": len(ASCII_RE.findall(data)),
            "interesting": len(_interesting_strings(
                [(item["addr"] + m.start(), m.group().decode("latin-1", "replace"))
                 for m in ASCII_RE.finditer(data)]).get("_counts", {})),
            "prologues": _prologue_hits(data),
        })

    reported = entry.get("reported") or {}
    if not reported:
        # stage_dumps.json keeps the reported fields at the entry top level
        reported = {k: entry[k] for k in
                    ("insn", "written_pages", "image_entropy", "score",
                     "oep_candidate", "sha256", "decrypted_sections",
                     "api_calls") if k in entry}
    meta = {
        "name": os.path.basename(entry.get("path") or "snapshot"),
        "tag": entry.get("tag") or "",
        "source": entry.get("source") or "stage",
        "path": entry.get("path") or "",
        "index": entry.get("index", 0),
        "insn": _i(entry.get("insn")),
        "size": len(image),
        "sha256": hashlib_sha256(image),
        # computed metrics (light mode reuses the written-window entropy)
        "entropy": round(written_entropy if light else entropy(image), 3),
        "entropy_sampled": bool(light),
        "nonzero_bytes": _count_nonzero(image),
        "written_pages_observed": written_pages,
        "written_extra_pages": extra_written_pages,
        "written_bytes": written_bytes,
        "written_entropy": written_entropy,
        "written_nonzero_bytes": written_nonzero,
        "written_exec_pages": written_exec_pages,
        "written_code_pages": written_code_pages,
        "written_exec_page_ratio": round(
            written_exec_pages / max(1, written_pages), 3),
        "written_code_page_ratio": round(
            written_code_pages / max(1, written_pages), 3),
        "exec_pages": exec_pages,
        "written_prologues": written_prologues,
        "written_prologue_density": round(
            written_prologues / max(1, written_bytes / 1024.0), 4),
        "written_strings": written_strings,
        "strings_ascii": len(ascii_strings),
        "strings_utf16": len(utf16_strings),
        "interesting_strings": sum(interesting_counts.values()),
        "interesting_by_class": interesting_counts,
        "pe_headers": len(pe_headers),
        "new_pe_headers": sum(1 for h in pe_headers
                              if h["valid"] and h["va"] != base),
        "changed_vs_disk": changed_vs_disk,
        "new_bytes_vs_disk": new_vs_disk,
        "overwritten_vs_disk": overwritten_vs_disk,
        "changed_vs_prev": changed_vs_prev,
        "changed_vs_prev_runs": [
            {"va": _hex(base + off), "len": length} for off, length in prev_runs[:20]],
        "written_page_entropy": _entropy_stats(page_ents),
        "sections": list(section_metrics.values())[:32],
        "extra_regions": extra_entries,
        # reported by the emulator's own snapshot metadata (16 KiB sample!)
        "reported": {
            "insn": reported.get("insn"),
            "written_pages": reported.get("written_pages"),
            "image_entropy": reported.get("image_entropy"),
            "score": reported.get("score"),
            "oep_candidate": reported.get("oep_candidate"),
            "sha256": reported.get("sha256"),
            "decrypted_sections": reported.get("decrypted_sections") or [],
            "api_calls": reported.get("api_calls"),
        },
        "interesting_sample": interesting,
        "elapsed": round(time.time() - started, 3),
    }
    if reported.get("sha256"):
        meta["reported_sha256"] = reported["sha256"]
    return meta


def _section_at(sections: Sequence[Dict[str, Any]], va: int,
                base: int) -> Optional[Dict[str, Any]]:
    rva = va - base
    for sec in sections:
        if sec["va"] <= rva < sec["va"] + max(sec["vsize"], sec["raw_size"], 1):
            return sec
    return None


def _region_section(sections: Sequence[Dict[str, Any]], va: int, size: int,
                    base: int) -> str:
    """Most common section name across the region (blocks may straddle)."""
    votes: Dict[str, int] = {}
    for frac in (0.05, 0.25, 0.5, 0.75, 0.95):
        sec = _section_at(sections, va + int(size * frac), base)
        if sec is not None:
            votes[sec["name"]] = votes.get(sec["name"], 0) + 1
    if not votes:
        return ""
    return max(votes.items(), key=lambda kv: kv[1])[0]


def _scan_pe_headers(image: bytes, base: int) -> List[Dict[str, Any]]:
    """Find MZ/PE headers inside the image; validate e_lfanew + headers."""
    out: List[Dict[str, Any]] = []
    count = 0
    for m in MZ_RE.finditer(image):
        off = m.start()
        if off + 0x40 > len(image):
            break
        count += 1
        if count > 512:
            break
        try:
            lfanew = struct.unpack_from("<I", image, off + 0x3C)[0]
        except struct.error:
            continue
        if not (0x40 <= lfanew < 0x1000) or off + lfanew + 24 > len(image):
            continue
        if image[off + lfanew:off + lfanew + 4] != b"PE\x00\x00":
            continue
        item: Dict[str, Any] = {"va": base + off, "offset": off, "valid": False}
        try:
            machine, nsec = struct.unpack_from("<HH", image, off + lfanew + 4)
            opt = off + lfanew + 24
            magic = struct.unpack_from("<H", image, opt)[0]
            if magic not in (PE32P_MAGIC, PE32_MAGIC):
                continue
            bits = 64 if magic == PE32P_MAGIC else 32
            image_base = (struct.unpack_from("<Q", image, opt + 24)[0] if bits == 64
                          else struct.unpack_from("<I", image, opt + 28)[0])
            entry = struct.unpack_from("<I", image, opt + 16)[0]
            size_of_image = struct.unpack_from("<I", image, opt + 56)[0]
            size_of_headers = struct.unpack_from("<I", image, opt + 60)[0]
            sane = (machine in (MACHINE_X86, MACHINE_X64, 0xAA64, 0x01C4)
                    and 0 < nsec <= 96
                    and 0 < size_of_headers <= 0x10000
                    and 0x1000 <= size_of_image <= MAX_IMAGE)
            item.update({
                "valid": bool(sane), "machine": hex(machine), "bits": bits,
                "image_base": image_base, "entry_rva": entry,
                "size_of_image": size_of_image,
                "size_of_headers": size_of_headers, "nsections": nsec,
                "at_primary_image": (base + off) == base,
            })
        except struct.error:
            continue
        out.append(item)
    return out


# --------------------------------------------------------------------------
# snapshot ranking ("which one looks most decrypted")
# --------------------------------------------------------------------------
def _rank_snapshots(metrics: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not metrics:
        return []
    first = metrics[0]
    ranked: List[Dict[str, Any]] = []
    for m in metrics:
        score = 0.0
        reasons: List[str] = []
        # 1. decrypted content accumulated vs the on-disk image
        newb = m.get("new_bytes_vs_disk") or 0
        first_new = first.get("new_bytes_vs_disk") or 0
        if newb > 0:
            reasons.append(f"相对磁盘镜像新增 {newb} 字节 / 覆盖 "
                           f"{m.get('changed_vs_disk', 0)} 字节")
            if newb > first_new:
                score += min((newb - first_new) / 1_000_000.0, 4.0) * 3.0
        else:
            reasons.append("未发现相对磁盘镜像的新增字节（无磁盘基线或未解密）")
        # 2. more pages seen written than the earliest snapshot
        wd = m.get("written_pages_observed", 0) - first.get("written_pages_observed", 0)
        if wd > 0:
            score += min(wd, 400) * 0.01
            reasons.append(f"已写入页 {m.get('written_pages_observed')} "
                           f"(+{wd} vs 首份 {first.get('written_pages_observed')})")
        else:
            reasons.append(f"已写入页 {m.get('written_pages_observed')}")
        # 3. in-window write activity: this snapshot caught the stub writing
        dp = m.get("changed_vs_prev") or 0
        if dp > 0:
            score += min(dp / 65536.0, 4.0) * 0.5
            reasons.append(f"相对上一份快照新增写入 {dp} 字节 (in-window write activity)")
        else:
            reasons.append("与上一份快照内容一致（窗口内无新增写入）")
        # 4. plaintext gain
        si = m.get("written_strings", 0)
        fsi = first.get("written_strings", 0)
        if si > fsi:
            score += min((si - fsi) / 200.0, 2.0) * 1.5
            reasons.append(f"写入区 ASCII 串 {si} (+{si - fsi})")
        else:
            reasons.append(f"写入区 ASCII 串 {si}")
        # 5. code signal inside the written window
        dens = m.get("written_prologue_density", 0.0) or 0.0
        score += min(dens, 1.0) * 1.5
        wcode = m.get("written_code_pages", 0)
        score += min(wcode, 300) * 0.002
        reasons.append(f"写入区函数序言 {m.get('written_prologues', 0)} 个 "
                       f"(密度 {dens}/KB，代码页 "
                       f"{wcode}/{m.get('written_pages_observed', 0)})")
        # 6. entropy of the written window (lower = more decrypted-looking)
        we = m.get("written_entropy")
        fwe = first.get("written_entropy")
        if we is not None and fwe is not None and we < fwe:
            score += min(fwe - we, 1.0) * 1.0
            reasons.append(f"写入区熵下降 {fwe} -> {we}")
        # 7. new PE headers (strong signal)
        np_ = m.get("new_pe_headers", 0)
        if np_:
            score += min(np_, 3) * 20
            reasons.append(f"发现 {np_} 个新 MZ/PE 头")
        else:
            reasons.append("未发现新 MZ/PE 头")
        # 8. later capture wins ties: cumulative state includes earlier writes
        order = _i(m.get("index"))
        score += order * 0.5
        reasons.append(f"捕获顺序 #{order + 1}（越晚状态越接近最终内存）；"
                       f"总熵 {m.get('entropy')}，insn={m.get('insn')}")
        ranked.append({"score": round(score, 3), "reasons": reasons,
                       "metrics": m})
    ranked.sort(key=lambda r: (r["score"], _i(r["metrics"].get("index"))),
                reverse=True)
    for i, item in enumerate(ranked):
        item["rank"] = i + 1
        item["name"] = item["metrics"]["name"]
    return ranked


# --------------------------------------------------------------------------
# decrypted-region detection
# --------------------------------------------------------------------------
def _block_class(blob: bytes, changed_vs_disk: Optional[int]) -> str:
    nz = _count_nonzero(blob)
    ratio = nz / max(1, len(blob))
    if ratio < 0.02:
        return "sparse"
    ent = entropy(blob)
    strings = len(ASCII_RE.findall(blob))
    prols = _prologue_hits(blob)
    if ent >= 7.2 and ratio > 0.3:
        return "still-encrypted"
    if prols >= 3:
        return "code"
    if strings >= 2 and ent < 6.0:
        interesting = 0
        for m in ASCII_RE.finditer(blob):
            text = m.group().decode("latin-1", "replace")
            if _string_is_noise(text):
                continue
            if _classify_string(text) in PLAINTEXT_CLASSES:
                interesting += 1
            if interesting >= 2:
                break
        if interesting >= 2:
            return "plaintext"
    if changed_vs_disk and ent < 6.5:
        return "decrypted-data"
    return "mixed"


def _decrypted_regions(image: bytes, ds: DumpSet,
                       baseline: Optional[Dict[str, Any]],
                       sections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Find/decrypt regions using block-level evidence (64 KiB blocks)."""
    base = ds.image_base

    def analyse_blocks(blob_full: bytes, region_base: int,
                       disk_blob: Optional[bytes]) -> List[Dict[str, Any]]:
        blocks: List[Dict[str, Any]] = []
        for rel in range(0, len(blob_full), BLOCK):
            blob = blob_full[rel:rel + BLOCK]
            if not blob:
                break
            changed = None
            if disk_blob is not None:
                n = min(len(blob), max(0, len(disk_blob) - rel))
                if n > 0:
                    changed = _diff_count(blob[:n], disk_blob[rel:rel + n])
            klass = _block_class(blob, changed)
            strings = [(region_base + rel + m.start(),
                        m.group().decode("latin-1", "replace"))
                       for m in ASCII_RE.finditer(blob)][:400]
            interesting = [(va, t) for va, t in strings
                           if not _string_is_noise(t)
                           and _classify_string(t) in PLAINTEXT_CLASSES]
            ents = _page_entropies(blob)
            blocks.append({
                "addr": region_base + rel, "size": len(blob), "class": klass,
                "entropy": round(entropy(blob), 3),
                "nonzero_ratio": round(_count_nonzero(blob) / max(1, len(blob)), 3),
                "strings": len(strings), "interesting": len(interesting),
                "sample_strings": [t[:120] for _va, t in interesting[:4]],
                "prologues": _prologue_hits(blob),
                "page_entropy": _entropy_stats(ents),
                "changed_vs_disk": changed,
            })
        return blocks

    blocks: List[Dict[str, Any]] = []
    for start, end in ds.written_ranges():
        lo = max(start, base)
        hi = min(end, base + len(image))
        if hi <= lo:
            continue
        pos = max(base, lo)
        while pos < hi:
            off = pos - base
            disk_blob = None
            if baseline is not None:
                disk_blob = baseline["image"][max(0, off):]
            part = image[off:off + BLOCK]
            if not part:
                break
            for block in analyse_blocks(part, pos, disk_blob):
                blocks.append(block)
            pos += BLOCK
    # extra (non-image) memory regions: allocated/heap shellcode & data
    for item in ds.extra_regions():
        if not item["data"]:
            continue
        blocks.extend(analyse_blocks(item["data"], item["addr"], None))
    # merge adjacent blocks of the same class
    merged: List[Dict[str, Any]] = []
    for block in blocks:
        if merged:
            prev = merged[-1]
            prev_end = prev["addr"] + prev["size"]
            if prev["class"] == block["class"] and prev_end == block["addr"]:
                prev["size"] += block["size"]
                prev["entities"] = prev.get("entities", 1) + 1
                prev["strings"] += block["strings"]
                prev["interesting"] += block["interesting"]
                prev["prologues"] += block["prologues"]
                if len(prev["sample_strings"]) < 8:
                    prev["sample_strings"].extend(
                        block["sample_strings"][:8 - len(prev["sample_strings"])])
                continue
        merged.append({k: v for k, v in block.items()})
        merged[-1]["entities"] = 1
    # add section-level "decrypted section" evidence
    section_regions: List[Dict[str, Any]] = []
    for sec in sections:
        start = sec["va"]
        end = start + max(sec["vsize"], sec["raw_size"])
        off = start
        chunk = image[off:off + max(sec["vsize"], sec["raw_size"], 1)]
        if not chunk:
            continue
        mem_ent = entropy(chunk)
        disk_ent = sec["disk_entropy"]
        nz = _count_nonzero(chunk)
        if (sec["raw_size"] > 0 and disk_ent > 0
                and mem_ent < disk_ent - 0.7 and nz > 0.05 * len(chunk)):
            section_regions.append({
                "kind": "decrypted-section", "name": sec["name"],
                "va": base + start, "size": len(chunk),
                "disk_entropy": round(disk_ent, 3),
                "mem_entropy": round(mem_ent, 3),
                "entropy": round(mem_ent, 3),
                "entropy_drop": round(disk_ent - mem_ent, 3),
                "nonzero_bytes": nz,
                "confidence": 0.7,
                "evidence": [f"section {sec['name']} entropy {disk_ent} -> {mem_ent} "
                             f"({human_size(len(chunk))} mapped)"],
            })
        elif sec["raw_size"] == 0 and nz > 0 and sec["is_exec"]:
            section_regions.append({
                "kind": "runtime-filled-section", "name": sec["name"],
                "va": base + start, "size": len(chunk),
                "disk_entropy": 0.0, "mem_entropy": round(mem_ent, 3),
                "entropy": round(mem_ent, 3),
                "entropy_drop": 0.0,
                "nonzero_bytes": nz,
                "confidence": 0.6,
                "evidence": [f"section {sec['name']} has no raw data on disk but "
                             f"{nz} nonzero bytes in memory (runtime-written)"],
            })
    out: List[Dict[str, Any]] = []
    for item in section_regions:
        item["class"] = item["kind"]
        out.append(item)
    class_rank = {"plaintext": 0, "code": 1, "decrypted-data": 2,
                  "mixed": 3, "still-encrypted": 4, "sparse": 5}
    for block in sorted(merged, key=lambda b: (
            class_rank.get(b["class"], 9),
            -(b.get("interesting", 0)),
            -b["size"])):
        if block["class"] == "sparse":
            continue
        if (block["class"] == "mixed" and not block.get("interesting")
                and not block.get("changed_vs_disk")):
            continue
        block["va"] = block.pop("addr")
        block["kind"] = block["class"]
        confidence = {"plaintext": 0.75, "code": 0.65,
                      "decrypted-data": 0.55, "mixed": 0.4,
                      "still-encrypted": 0.2}.get(block["class"], 0.3)
        # bounded disassembly check for code-like candidate regions
        if block["class"] == "code" and block["size"] <= 4 * BLOCK:
            off = block["va"] - base
            sample = image[off:off + min(block["size"], 2 * PAGE)]
            ratio = _disasm_code_ratio(sample)
            if ratio:
                block["disasm_ratio"] = ratio
                confidence = min(0.9, confidence + ratio * 0.2)
        block["confidence"] = round(confidence, 2)
        block["evidence"] = [
            f"{block['class']} block {human_size(block['size'])} "
            f"@ {hex(block['va'])}",
            f"entropy {block['entropy']}, nonzero {block['nonzero_ratio']:.0%}, "
            f"strings {block['strings']}, prologues {block['prologues']}",
        ]
        out.append(block)
    out.sort(key=lambda r: (-(r.get("confidence") or 0), -r.get("size", 0)))
    for i, item in enumerate(out):
        item["rank"] = i + 1
    return out

# --------------------------------------------------------------------------
# import candidates
# --------------------------------------------------------------------------
def _fake_api_table(ds: DumpSet) -> Dict[int, Dict[str, Any]]:
    table: Dict[int, Dict[str, Any]] = {}
    for entry in ds.stats.get("fake_api_entries") or []:
        addr = _i(entry.get("addr"))
        if addr:
            table[addr] = {
                "module": entry.get("module") or "",
                "name": entry.get("name") or "",
                "ordinal": entry.get("ordinal"),
                "called": entry.get("called") or 0,
            }
    return table


def _pointer_value(image: bytes, off: int, ptr: int) -> int:
    if off < 0 or off + ptr > len(image):
        return 0
    return struct.unpack_from("<Q" if ptr == 8 else "<I", image, off)[0]


def _iter_pointers(image: bytes, ptr: int) -> Iterable[Tuple[int, int]]:
    """Yield (offset, value) for every pointer-aligned slot (C-speed unpack)."""
    fmt = "<Q" if ptr == 8 else "<I"
    limit = (len(image) // ptr) * ptr
    for off, (value,) in enumerate(struct.iter_unpack(fmt, image[:limit])):
        yield off * ptr, value


def _scan_pointer_arrays(image: bytes, base: int, ptr: int) -> List[Dict[str, Any]]:
    """Find runs of consecutive pointers that share a target region.

    Two shapes are reported: runs into the same non-image module-like range
    (a candidate IAT) and runs pointing into executable image sections
    (candidate thunk/INT tables).  Confidence is deliberately conservative.
    """
    out: List[Dict[str, Any]] = []
    runs: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None

    def flush() -> None:
        nonlocal cur
        if cur is not None and cur["count"] >= 4:
            runs.append(cur)
        cur = None

    image_end = base + len(image)
    for off, value in _iter_pointers(image, ptr):
        if value == 0:
            flush()
            continue
        va = base + off
        if base <= value < image_end:
            kind = "image"
            group = (value >> 12)          # page granularity
        elif 0x10000 <= value < base:
            kind = "module"
            group = (value >> 20)          # 1 MiB granularity
        elif value >= 0x7F0000000000:
            kind = "module-high"
            group = (value >> 32)
        else:
            flush()
            continue
        if cur is not None and cur["kind"] == kind and cur["group"] == group \
                and va == cur["end"]:
            cur["count"] += 1
            cur["end"] = va + ptr
            if len(cur["samples"]) < 6:
                cur["samples"].append(hex(value))
            continue
        flush()
        cur = {"kind": kind, "group": group,
               "start_va": va, "end": va + ptr,
               "count": 1, "samples": [hex(value)],
               "first_value": value}
    flush()
    for run in runs:
        confidence = 0.45 if run["kind"] == "module" else 0.4
        if run["kind"] == "module" and run["count"] >= 8:
            confidence = 0.5
        run["confidence"] = confidence
        run["target_region"] = hex(run["group"] << (20 if run["kind"] == "module"
                                                    else 12))
        out.append(run)
    # module-like runs first (candidate IATs), then image-internal runs capped
    out.sort(key=lambda r: (0 if r["kind"] == "module" else 1, -r["count"]))
    return out[:16]


_API_NAME_RE_CACHE: Dict[str, Any] = {}


def _api_name_regex() -> Any:
    """One combined regex over the built-in common-API name list (cached)."""
    cached = _API_NAME_RE_CACHE.get("re")
    if cached is not None:
        return cached
    names = sorted((n.encode("latin-1") for n in COMMON_APIS),
                   key=len, reverse=True)
    pattern = re.compile(
        b"(?:"
        + b"|".join(re.escape(n) for n in names)
        + b")\x00")
    _API_NAME_RE_CACHE["re"] = pattern
    return pattern


def _scan_hint_names(image: bytes, base: int,
                     ptr: int) -> Dict[str, Any]:
    """Match built-in common API names against hint/name blocks in the image.

    One regex pass over the image; references are counted with one pointer pass
    so this stays cheap on 20 MB dumps.
    """
    hits: List[Dict[str, Any]] = []
    targets: Dict[int, int] = {}          # hint/name VA -> hit index
    regex = _api_name_regex()
    seen: Dict[str, int] = {}
    for m in regex.finditer(image):
        raw = m.group()
        name = raw[:-1].decode("latin-1", "replace")
        if name in seen:
            continue
        seen[name] = m.start()
        pos = m.start()
        hint = struct.unpack_from("<H", image, pos - 2)[0] if pos >= 2 else None
        hits.append({"name": name, "va": base + pos, "refs": 0, "hint": hint})
        if pos >= 2:
            targets[base + pos - 2] = len(hits) - 1
    if targets:
        for _off, value in _iter_pointers(image, ptr):
            idx = targets.get(value)
            if idx is not None:
                hits[idx]["refs"] += 1
    return {"count": len(hits), "hits": hits}


def _scan_import_descriptors(image: bytes, base: int,
                             pe: Optional[PEImage]) -> Dict[str, Any]:
    """Walk the memory import directory descriptors (module names survive)."""
    out: Dict[str, Any] = {"modules": [], "descriptor_rva": 0, "size": 0,
                           "thunks": 0}
    if pe is None:
        return out
    rva, size = pe.dir(1)
    if not rva:
        return out
    out["descriptor_rva"] = rva
    out["size"] = size
    off = rva
    ptr = 8 if pe.bits == 64 else 4
    fmt = "<Q" if ptr == 8 else "<I"
    for _ in range(256):
        if off + 20 > len(image):
            break
        try:
            oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", image, off)
        except struct.error:
            break
        if not (oft or name_rva or ft):
            break
        module = ""
        if 0 < name_rva < len(image):
            module = image[name_rva:name_rva + 260].split(b"\x00", 1)[0] \
                .decode("latin-1", "replace")
        thunk_off = oft or ft
        names: List[Dict[str, Any]] = []
        if 0 < thunk_off < len(image):
            for i in range(4096):
                pos = thunk_off + i * ptr
                if pos + ptr > len(image):
                    break
                value = struct.unpack_from(fmt, image, pos)[0]
                if value == 0:
                    break
                out["thunks"] += 1
                names.append({"iat_rva": ft + i * ptr if ft else 0,
                              "value": value})
        out["modules"].append({"module": module,
                               "descriptor_off": off, "thunks": len(names),
                               "entries": names[:64]})
        off += 20
    return out


def recover_imports(image: bytes, ds: DumpSet) -> Dict[str, Any]:
    """Recover import candidates from a dumped image (best snapshot)."""
    base = ds.image_base
    pe = ds.memory_pe()
    ptr = 8 if (pe is not None and pe.bits == 64) else 4
    fake = _fake_api_table(ds)
    out: Dict[str, Any] = {
        "recovered": [], "modules": [], "candidates": [],
        "fake_api_table": len(fake),
        "fake_slots_found": 0, "pointer_arrays": [],
        "hintname": {}, "descriptor_modules": [],
        "confidence": 0.0, "notes": [],
    }
    # 1. slots patched with the emulator's fake API pages -> names are known
    slots: List[Dict[str, Any]] = []
    for off, value in _iter_pointers(image, ptr):
        info = fake.get(value)
        if info is None:
            continue
        slots.append({
            "va": base + off, "fake_addr": hex(value),
            "module": info["module"], "name": info["name"],
            "ordinal": info["ordinal"], "called": info["called"],
            "confidence": 0.9, "source": "emulator-fake-API-table"})
    out["fake_slots_found"] = len(slots)
    # group consecutive slots into candidate IAT arrays
    arrays: List[List[Dict[str, Any]]] = []
    for slot in slots:
        if arrays and slot["va"] == arrays[-1][-1]["va"] + ptr:
            arrays[-1].append(slot)
        else:
            arrays.append([slot])
    out["modules"] = arrays
    for arr in arrays:
        for item in arr:
            out["recovered"].append({
                "module": item["module"], "name": item["name"],
                "ordinal": item["ordinal"], "iat_va": _hex(item["va"]),
                "confidence": item["confidence"], "source": item["source"],
            })
    # 2. import descriptors in memory (module list; most thunks are patched)
    desc = _scan_import_descriptors(image, base, pe)
    out["descriptor_modules"] = [{"module": m["module"], "thunks": m["thunks"]}
                                 for m in desc["modules"]]
    desc_modules = [m["module"] for m in desc["modules"] if m["module"]]
    # 3. hint/name string matches (API-name table)
    hint = _scan_hint_names(image, base, ptr)
    refs = [h for h in hint["hits"] if h["refs"]]
    out["hintname"] = {
        "matched_names": hint["count"],
        "with_pointer_refs": len(refs),
        "samples": [{"name": h["name"], "va": _hex(h["va"]), "refs": h["refs"]}
                    for h in hint["hits"][:30]],
    }
    # 4. pointer arrays (consecutive pointers into one module-like/exec range)
    out["pointer_arrays"] = _scan_pointer_arrays(image, base, ptr)
    # 5. API names recovered only as hint/name strings
    known = {item["name"] for item in out["recovered"]}
    for h in hint["hits"]:
        if h["name"] in known:
            continue
        out["candidates"].append({
            "module": "", "name": h["name"], "ordinal": None,
            "hint_va": _hex(h["va"]), "refs": h["refs"],
            "confidence": 0.55 if h["refs"] else 0.3,
            "source": "hint-name-string",
        })
        if len(out["candidates"]) >= 80:
            break
    modules = sorted({item["module"] for item in out["recovered"] if item["module"]}
                     | set(desc_modules))
    out["modules_found"] = modules
    if out["recovered"]:
        out["confidence"] = 0.85
    elif desc_modules or out["candidates"]:
        out["confidence"] = 0.5
    if not out["recovered"] and not desc_modules:
        out["notes"].append("no import descriptors / fake-API slots recovered")
    if out["fake_slots_found"]:
        out["notes"].append(
            f"{out['fake_slots_found']} IAT slot(s) point at emulator fake API "
            f"pages; names recovered from unpack_stats.json fake API table")
    if out["candidates"]:
        out["notes"].append(
            f"{len(out['candidates'])} additional API name candidate(s) from "
            f"hint/name strings (no reliable IAT slot)")
    out["recovered_count"] = len(out["recovered"])
    out["recovered"].sort(key=lambda r: (r["module"].lower(), r["name"]))
    return out


# --------------------------------------------------------------------------
# rebuild from a dump directory
# --------------------------------------------------------------------------
class _MemoryRegion:
    __slots__ = ("addr", "size", "perms", "origin", "data", "written")

    def __init__(self, addr: int, size: int, perms: str, origin: str,
                 data: bytes, written: bool = True) -> None:
        self.addr = addr
        self.size = size
        self.perms = perms
        self.origin = origin
        self.data = data
        self.written = written

    @property
    def end(self) -> int:
        return self.addr + self.size


class _FakeEntry:
    __slots__ = ("module", "name", "ordinal", "called")

    def __init__(self, module: str, name: str, ordinal: Optional[int],
                 called: int = 0) -> None:
        self.module = module
        self.name = name
        self.ordinal = ordinal
        self.called = called


class _DumpResult:
    """Present a dump dir through the ``UnpackResult`` interface for rebuild()."""

    def __init__(self, pe: Optional[PEImage], image: bytes, image_base: int,
                 oep_va: int, regions: List[_MemoryRegion],
                 fake_entries: Dict[int, _FakeEntry],
                 allocations: List[Dict[str, Any]]) -> None:
        self.pe = pe
        self.image = image
        self.image_base = image_base
        self.oep_va = oep_va
        self.oep_rva = (oep_va - image_base) if (oep_va and image_base) else 0
        self.regions = regions
        self.fake_entries = fake_entries
        self.allocations = allocations
        self.tls_callbacks: List[Any] = []

    def _image_at(self, va: int, size: int) -> Optional[bytes]:
        base = self.image_base
        if not self.image or not base:
            return None
        if base <= va < base + len(self.image):
            off = va - base
            return self.image[off:off + size]
        return None

    def region_at(self, va: int) -> Optional[_MemoryRegion]:
        for reg in self.regions:
            if reg.addr <= va < reg.end:
                return reg
        return None

    def read_va(self, va: int, size: int) -> bytes:
        if size <= 0:
            return b""
        out = bytearray()
        pos, end = va, va + size
        while pos < end:
            chunk = self._image_at(pos, end - pos)
            if chunk:
                out.extend(chunk)
                pos += len(chunk)
                continue
            reg = self.region_at(pos)
            if reg is not None:
                off = pos - reg.addr
                n = min(reg.size - off, end - pos)
                out.extend(reg.data[off:off + n])
                pos += n
                continue
            n = min(end - pos, PAGE)
            out.extend(b"\x00" * n)
            pos += n
        return bytes(out)


def _build_fake_entries(ds: DumpSet) -> Dict[int, _FakeEntry]:
    out: Dict[int, _FakeEntry] = {}
    for entry in ds.stats.get("fake_api_entries") or []:
        addr = _i(entry.get("addr"))
        if not addr:
            continue
        out[addr] = _FakeEntry(entry.get("module") or "kernel32.dll",
                               entry.get("name") or "",
                               entry.get("ordinal"),
                               int(entry.get("called") or 0))
    return out


def _build_regions(ds: DumpSet) -> List[_MemoryRegion]:
    out: List[_MemoryRegion] = []
    for item in ds.extra_regions():
        out.append(_MemoryRegion(item["addr"], item["size"],
                                 item["perms"], item["origin"], item["data"]))
    return out


def _decrypted_code_candidate(image: bytes, base: int,
                              ds: DumpSet) -> Tuple[int, str]:
    """Pick a heuristic entry point in a decrypted/runtime code region."""
    sections = ds.sections()
    ranges = ds.written_ranges() + ds.extra_written_ranges()
    for start, end in ranges:
        lo = max(start, base)
        hi = min(end, base + len(image))
        # scan page starts for a function prologue (first 64 bytes of page)
        pos = lo & ~(PAGE - 1)
        while pos + PAGE <= hi:
            off = pos - base
            page = image[off:off + PAGE]
            if _count_nonzero(page) and _prologue_hits(page[:64]):
                sec = _section_at(sections, pos, base)
                if sec is None or sec["is_exec"] or not sec["is_exec"]:
                    return pos, "heuristic-prologue-in-written-region"
            pos += PAGE
    # extra exec regions (heap shellcode / relocated code)
    for item in ds.extra_regions():
        if "x" in (item["perms"] or "") and item["data"]:
            if _prologue_hits(item["data"][:64]) or _prologue_hits(item["data"]):
                return item["addr"], "heuristic-prologue-in-extra-exec-region"
    return 0, ""


def _choose_entry(ds: DumpSet, analysis: Dict[str, Any],
                  pe: Optional[PEImage]) -> Dict[str, Any]:
    """Pick the entry-point candidate, with provenance and confidence."""
    oep_va = _i(ds.stats.get("oep_va"))
    if oep_va:
        return {"va": oep_va, "rva": oep_va - ds.image_base,
                "source": "unpack_stats.oep_va", "confidence": 0.95,
                "real": True}
    best = (ds.stage_dumps.get("best") or {}) if ds.stage_dumps else {}
    cand = _i(best.get("oep_candidate"))
    if cand:
        return {"va": cand, "rva": cand - ds.image_base,
                "source": "stage_dumps.best.oep_candidate", "confidence": 0.45,
                "real": False}
    image = analysis.get("_best_image") or b""
    heur_va, heur_src = _decrypted_code_candidate(image, ds.image_base, ds) \
        if image else (0, "")
    if heur_va:
        return {"va": heur_va, "rva": heur_va - ds.image_base,
                "source": heur_src, "confidence": 0.3, "real": False}
    fallback = (ds.image_base + pe.entry_rva) if pe is not None else ds.image_base
    return {"va": fallback,
            "rva": (fallback - ds.image_base) if ds.image_base else 0,
            "source": "original_pe.entry_rva", "confidence": 0.1, "real": False}


def _lief_validate(path: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {"ok": False, "error": ""}
    try:
        import lief  # type: ignore
    except Exception:
        info["error"] = "lief not installed"
        return info
    try:
        binary = lief.PE.parse(path)
        if binary is None:
            info["error"] = "lief returned None"
            return info
        info["ok"] = True
        info["machine"] = str(binary.header.machine)
        info["sections"] = [
            {"name": s.name, "va": hex(s.virtual_address),
             "vsize": s.virtual_size, "raw_size": s.size}
            for s in binary.sections]
        info["import_count"] = sum(len(entry.entries)
                                   for entry in binary.imports)
        info["image_base"] = hex(binary.optional_header.imagebase)
        info["entrypoint"] = hex(binary.optional_header.addressof_entrypoint)
    except Exception as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"
    return info


def _roundtrip_check(path: str, image: bytes, base: int,
                     sections: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compare rebuilt section payloads with the snapshot image."""
    res: Dict[str, Any] = {"sections_checked": 0, "sections_ok": 0,
                           "mismatched_sections": [], "bytes_compared": 0,
                           "bytes_mismatched": 0}
    try:
        pe = PEImage(path)
    except Exception as exc:
        res["error"] = f"{type(exc).__name__}: {exc}"
        return res
    if pe.error:
        res["error"] = pe.error
        return res
    data = pe.data
    for sec in pe.sections:
        span = min(max(sec.vsize, sec.raw_size), sec.raw_size or sec.vsize)
        if span <= 0:
            continue
        start = sec.va
        src = image[start:start + span]
        if not src:
            continue
        dst = data[sec.raw_offset:sec.raw_offset + span]
        n = min(len(src), len(dst))
        mism = _diff_count(src[:n], dst[:n])
        res["sections_checked"] += 1
        res["bytes_compared"] += n
        res["bytes_mismatched"] += mism
        if mism == 0:
            res["sections_ok"] += 1
        else:
            res["mismatched_sections"].append(
                {"name": sec.name, "va": hex(start), "bytes": n,
                 "mismatched": mism})
    return res


def _carve_embedded_pe(image: bytes, base: int, header: Dict[str, Any],
                       outdir: str) -> Dict[str, Any]:
    off = header["offset"]
    size = header.get("size_of_image") or 0
    size = max(size, header.get("size_of_headers") or 0, PAGE)
    avail = len(image) - off
    size = min(size, avail)
    blob = image[off:off + size]
    record: Dict[str, Any] = {"va": header["va"], "size": len(blob),
                              "valid": False, "path": ""}
    if not blob:
        return record
    name = f"embedded_pe_{header['va']:x}.exe"
    path = os.path.join(outdir, name) if outdir else ""
    if path:
        os.makedirs(outdir, exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(blob)
        validation = _validate_pe(path)
        record["validation"] = {"ok": validation.get("ok"),
                                "error": validation.get("error"),
                                "entrypoint": validation.get("entrypoint"),
                                "sections": len(validation.get("sections") or []),
                                "imports": validation.get("import_count", 0)}
        record["valid"] = bool(validation.get("ok"))
        if record["valid"]:
            record["path"] = path
        else:
            try:
                os.unlink(path)
            except OSError:
                pass
    return record


class rebuild_from_dir_impl:  # pragma: no cover - documentation only
    pass


def rebuild_from_dir(path: str, outdir: str) -> Dict[str, Any]:
    """Rebuild a candidate PE from the best snapshot/memory dump in ``path``.

    Reuses :func:`revdec.unpack.pe_rebuild.rebuild` (in-place or appended
    ``.unp`` section, IAT repair) and validates the result with pefile/LIEF.
    Returns a JSON-serialisable dict; never raises for a dump that loads but
    cannot be rebuilt (``ok`` False + ``reason`` instead).
    """
    started = time.time()
    os.makedirs(outdir, exist_ok=True)
    result: Dict[str, Any] = {
        "ok": False, "path": "", "size": 0, "mode": "", "partial": True,
        "reason": "", "confidence": 0.0, "entry": {}, "sections": [],
        "validation": {}, "lief": {}, "roundtrip": {}, "carved": [],
        "imports_recovered": 0, "iat_slots_restored": 0, "dynamic_imports": 0,
        "notes": [], "artifacts": [], "elapsed": 0.0,
    }
    ds = load_dump_dir(path)
    members = list(ds.stage_entries)
    if ds.memory_entry is not None:
        members.append(ds.memory_entry)
    if not members:
        result["reason"] = "no snapshot/memory dump candidates found"
        result["elapsed"] = round(time.time() - started, 3)
        return result

    # score candidates exactly like analyze_dump_dir (metrics are cheap enough;
    # analyse only what is needed for the rebuild decision)
    baseline = _disk_baseline(ds)
    metrics: List[Dict[str, Any]] = []
    prev_image: Optional[bytes] = None
    for entry in members:
        try:
            image = ds.load_image(entry)
        except OSError as exc:
            ds.warnings.append(f"cannot read {entry.get('path')}: {exc}")
            continue
        # a memory_dump entry has no per-snapshot metadata
        if entry.get("source") == "memory_dump" and ds.stage_dumps.get("best"):
            entry["reported"] = dict(ds.stage_dumps.get("best") or {})
        metrics.append(_snapshot_metrics(image, ds, baseline, prev_image, entry,
                                         light=True))
        prev_image = image
    ranked = _rank_snapshots(metrics)
    if not ranked:
        result["reason"] = "no readable snapshot images"
        result["elapsed"] = round(time.time() - started, 3)
        return result
    best = ranked[0]["metrics"]
    best_path = best["path"]
    image = ds.load_image({"path": best_path})
    result["best_snapshot"] = {
        "name": best["name"], "tag": best["tag"],
        "insn": best.get("insn"), "score": ranked[0]["score"],
        "reasons": ranked[0]["reasons"],
        "entropy": best.get("entropy"),
        "path": best_path,
    }
    result["notes"].extend(ranked[0]["reasons"][:6])

    pe = ds.memory_pe()
    if pe is None:
        result["reason"] = "dump image is not a parsable PE (no usable headers)"
        result["elapsed"] = round(time.time() - started, 3)
        return result
    entry = _choose_entry(ds, {"_best_image": image}, pe)
    result["entry"] = {
        "va": _hex(entry["va"]), "rva": _hex(entry["rva"]),
        "source": entry["source"], "confidence": entry["confidence"],
        "real_oep": entry["real"],
    }
    fake_entries = _build_fake_entries(ds)
    regions = _build_regions(ds)
    allocations = ds.allocations()
    adapter = _DumpResult(pe, image, ds.image_base, entry["va"], regions,
                          fake_entries, allocations)
    rr = _pe_rebuild(adapter)
    result["notes"].extend(rr.notes[:12])
    if not rr.data:
        result["reason"] = "PE rebuild produced no data (" + \
                           "; ".join(rr.notes[:3]) + ")"
        result["elapsed"] = round(time.time() - started, 3)
        return result
    stem = os.path.basename(best["path"]) or "snapshot"
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem)[:60]
    out_path = os.path.join(outdir, f"rebuilt_{stem}.exe")
    with open(out_path, "wb") as fh:
        fh.write(rr.data)
    result.update({
        "path": out_path, "size": len(rr.data), "mode": rr.mode,
        "entry_rva": _hex(rr.entry_rva),
        "entry_va": _hex(ds.image_base + rr.entry_rva),
        "imports_recovered": rr.imports_recovered,
        "iat_slots_restored": rr.iat_slots_restored,
        "dynamic_imports": rr.dynamic_imports,
        "sections": rr.sections,
    })
    validation = _validate_pe(out_path)
    result["validation"] = {
        "pefile_ok": bool(validation.get("ok")),
        "pefile_error": validation.get("error", ""),
        "machine": validation.get("machine"),
        "bits": validation.get("bits"),
        "entrypoint": validation.get("entrypoint"),
        "image_base": validation.get("image_base"),
        "sections": len(validation.get("sections") or []),
        "import_count": validation.get("import_count", 0),
    }
    result["lief"] = _lief_validate(out_path)
    result["roundtrip"] = _roundtrip_check(out_path, image, ds.image_base,
                                           ds.sections())
    result["artifacts"].append({
        "kind": "snapshot_rebuilt_pe", "path": out_path,
        "detail": f"rebuilt from '{best['name']}' ({rr.mode}, "
                  f"entry {_hex(ds.image_base + rr.entry_rva)})"})
    result["ok"] = bool(validation.get("ok"))
    if result["ok"] and not result["lief"].get("ok") and \
            "not installed" not in (result["lief"].get("error") or ""):
        result["notes"].append(f"lief second opinion failed: "
                               f"{result['lief'].get('error')}")

    # embedded PEs (new MZ/PE headers) carved from the best snapshot
    headers = _scan_pe_headers(image, ds.image_base)
    carved_dir = os.path.join(outdir, "embedded")
    for header in headers:
        if not header["valid"] or header["va"] == ds.image_base:
            continue
        carved = _carve_embedded_pe(image, ds.image_base, header, carved_dir)
        if carved.get("path"):
            result["carved"].append(carved)
            result["artifacts"].append({
                "kind": "embedded_pe", "path": carved["path"],
                "detail": f"carved PE @ {hex(carved['va'])} "
                          f"({human_size(carved['size'])})"})

    # honest partial assessment
    if entry["real"]:
        result["partial"] = False
        result["confidence"] = 0.9
        result["reason"] = "emulator-reported OEP rebuilt into a valid PE"
    else:
        result["partial"] = True
        reasons = [f"no real OEP in unpack_stats (stop="
                   f"{ds.stats.get('stop_reason') or 'unknown'})"]
        if entry["source"].startswith("stage_dumps"):
            reasons.append("entry candidate taken from the emulator's snapshot "
                           "metadata (decrypted VM payload, not the original OEP)")
        elif entry["source"].startswith("heuristic"):
            reasons.append("entry candidate is a heuristic prologue inside a "
                           "written/decrypted region")
        else:
            reasons.append("kept the original packed entry point; the image is "
                           "likely still packed")
        encrypted = [s for s in analysis_encrypted_sections(image, ds)]
        if encrypted:
            reasons.append("still high-entropy/encrypted sections: " +
                           ", ".join(encrypted[:5]))
        result["reason"] = "; ".join(reasons)
        result["confidence"] = round(entry["confidence"], 2)
    result["elapsed"] = round(time.time() - started, 3)
    return result


def analysis_encrypted_sections(image: bytes, ds: DumpSet) -> List[str]:
    """Sections that still look encrypted/compressed in the best snapshot."""
    out: List[str] = []
    for sec in ds.sections():
        start = sec["va"]
        span = max(sec["vsize"], sec["raw_size"])
        if span < 0x1000 or start + span > len(image):
            continue
        blob = image[start:start + span]
        ent = entropy(blob)
        nz = _count_nonzero(blob) / max(1, len(blob))
        if ent >= 7.2 and nz > 0.005:
            out.append(f"{sec['name']}({ent:.2f})")
    return out


# --------------------------------------------------------------------------
# main analysis entry point
# --------------------------------------------------------------------------
def analyze_dump_dir(path: str, outdir: str = "") -> Dict[str, Any]:
    """Analyse a dump/snapshot directory and return a JSON-serialisable dict.

    ``path`` may be:

    * a directory with ``memory_map.json`` + ``memory_dump.bin`` (forced unpack)
    * a staged-snapshot directory adding ``stage_dumps.json`` + ``stage_*.bin``
    * a lone dumped ``.bin`` image (image base inferred from its PE header)

    When ``outdir`` is given, artifact files are written there:
    ``snapshot_analysis.json``, ``snapshot_metrics.json``,
    ``snapshot_strings.json``, ``import_candidates.json`` and carved
    ``embedded/*.exe`` files.  The returned dict is also suitable as
    ``report.tool_results["snapshot_analysis"]``.
    """
    started = time.time()
    ds = load_dump_dir(path)
    result: Dict[str, Any] = {
        "path": os.path.abspath(path),
        "kind": ds.kind,
        "image_base": _hex(ds.image_base),
        "image_size": ds.image_span(),
        "source": ds.to_dict(),
        "partial": True,
        "confidence": 0.0,
        "snapshots": [],
        "ranking": [],
        "best": {},
        "sections": [],
        "extra_regions": [],
        "decrypted_regions": [],
        "encrypted_sections": [],
        "strings": {},
        "pe_headers": [],
        "embedded": [],
        "imports": {},
        "oep_candidate": None,
        "artifacts": [],
        "limitations": [],
        "elapsed": 0.0,
    }
    members = list(ds.stage_entries)
    # the memory dump is a candidate too (it holds the last writes, if any)
    if ds.memory_entry is not None:
        members.append(ds.memory_entry)
    if not members:
        result["limitations"].append("no snapshots found")
        result["elapsed"] = round(time.time() - started, 3)
        return result

    pe = ds.memory_pe()
    if pe is not None:
        result["arch"] = {MACHINE_X64: "x86_64", MACHINE_X86: "x86"}.get(
            pe.machine, "")
        result["bits"] = pe.bits
        result["machine"] = hex(pe.machine)
        result["entrypoint"] = _hex(ds.image_base + pe.entry_rva)
        result["sections_total"] = len(pe.sections)
        if pe.error:
            result["limitations"].append(f"PE header parse: {pe.error}")
    sections = ds.sections()
    result["sections"] = [{
        "name": s["name"], "va": _hex(ds.image_base + s["va"]),
        "vsize": s["vsize"], "raw_size": s["raw_size"],
        "exec": s["is_exec"], "write": s["is_write"],
        "disk_entropy": s["disk_entropy"],
    } for s in sections]
    section_names = {s["va"]: s["name"] for s in sections}

    baseline = _disk_baseline(ds)
    if baseline is None:
        result["limitations"].append(
            "original on-disk PE not found: byte-level diff vs disk skipped "
            "(entropy/strings/headers still computed)")

    metrics: List[Dict[str, Any]] = []
    prev_image: Optional[bytes] = None
    for entry in members:
        try:
            image = ds.load_image(entry)
        except OSError as exc:
            ds.warnings.append(f"cannot read {entry.get('path')}: {exc}")
            continue
        if entry.get("source") == "memory_dump" and ds.stage_dumps.get("best"):
            entry = dict(entry)
            entry["reported"] = dict(ds.stage_dumps.get("best") or {})
        elif entry.get("source") == "single" and ds.stats:
            entry = dict(entry)
            entry["reported"] = {
                "written_pages": len(_pages_in_ranges(ds.written_ranges(),
                                                      ds.image_base, len(image))),
                "oep_candidate": ds.stats.get("oep_va"),
                "insn": ds.stats.get("insns"),
                "sha256": ds.stats.get("sha256"),
            }
        m = _snapshot_metrics(image, ds, baseline, prev_image, entry,
                              section_entropy=False)
        # attach human-readable location info for the written window
        m["written_ranges"] = [_hex(a) + "-" + _hex(b)
                               for a, b in ds.written_ranges()[:12]]
        metrics.append(m)
        prev_image = image
    if not metrics:
        result["limitations"].append("no readable snapshot images")
        result["elapsed"] = round(time.time() - started, 3)
        return result

    ranked = _rank_snapshots(metrics)
    result["ranking"] = [{
        "rank": r["rank"], "name": r["name"], "score": r["score"],
        "insn": r["metrics"].get("insn"),
        "reasons": r["reasons"],
        "entropy": r["metrics"].get("entropy"),
        "written_pages": r["metrics"].get("written_pages_observed"),
        "strings_ascii": r["metrics"].get("strings_ascii"),
        "new_pe_headers": r["metrics"].get("new_pe_headers"),
        "changed_vs_prev": r["metrics"].get("changed_vs_prev"),
    } for r in ranked]
    best = ranked[0]["metrics"]
    best_image = ds.load_image({"path": best["path"]})
    # re-measure only the best snapshot with per-section entropy/diff detail
    old_best = best
    best_entry = {"path": best.get("path"), "tag": best.get("tag"),
                  "insn": best.get("insn"), "index": best.get("index"),
                  "source": best.get("source"),
                  "reported": best.get("reported") or {}}
    full = _snapshot_metrics(best_image, ds, baseline, None, best_entry,
                             section_entropy=True)
    full["changed_vs_prev"] = best.get("changed_vs_prev")
    full["changed_vs_prev_runs"] = best.get("changed_vs_prev_runs")
    best_index = next((i for i, m in enumerate(metrics) if m is old_best), 0)
    metrics[best_index] = full
    for item in ranked:
        if item["metrics"] is old_best:
            item["metrics"] = full
    best = full
    result["extra_regions"] = best.get("extra_regions", [])
    result["best"] = {
        "name": best["name"], "tag": best["tag"], "insn": best.get("insn"),
        "source": best.get("source"), "score": ranked[0]["score"],
        "reasons": ranked[0]["reasons"],
        "entropy": best.get("entropy"),
        "written_pages": best.get("written_pages_observed"),
        "written_entropy": best.get("written_entropy"),
        "new_bytes_vs_disk": best.get("new_bytes_vs_disk"),
        "overwritten_vs_disk": best.get("overwritten_vs_disk"),
        "strings_ascii": best.get("strings_ascii"),
        "interesting_strings": best.get("interesting_strings"),
        "new_pe_headers": best.get("new_pe_headers"),
        "oep_candidate": (best.get("reported") or {}).get("oep_candidate"),
        "path": best.get("path"),
        "reported": best.get("reported"),
    }
    result["snapshots"] = [{
        "name": m["name"], "tag": m["tag"], "source": m["source"],
        "insn": m.get("insn"), "size": m.get("size"),
        "entropy": m.get("entropy"),
        "written_pages": m.get("written_pages_observed"),
        "reported_written_pages": (m.get("reported") or {}).get("written_pages"),
        "reported_image_entropy": (m.get("reported") or {}).get("image_entropy"),
        "exec_pages": m.get("exec_pages"),
        "written_exec_pages": m.get("written_exec_pages"),
        "written_code_pages": m.get("written_code_pages"),
        "written_entropy": m.get("written_entropy"),
        "strings_ascii": m.get("strings_ascii"),
        "strings_utf16": m.get("strings_utf16"),
        "interesting_strings": m.get("interesting_strings"),
        "pe_headers": m.get("pe_headers"),
        "new_pe_headers": m.get("new_pe_headers"),
        "changed_vs_disk": m.get("changed_vs_disk"),
        "new_bytes_vs_disk": m.get("new_bytes_vs_disk"),
        "overwritten_vs_disk": m.get("overwritten_vs_disk"),
        "changed_vs_prev": m.get("changed_vs_prev"),
        "written_page_entropy": m.get("written_page_entropy"),
        "score": next((r["score"] for r in ranked
                       if r["metrics"] is m), None),
        "reasons": next((r["reasons"] for r in ranked
                         if r["metrics"] is m), []),
        "path": m.get("path"),
    } for m in metrics]

    # best image: deep-dive analysis (regions, strings, headers, imports)
    base = ds.image_base
    result["best"]["section_metrics"] = best.get("sections", [])
    result["decrypted_regions"] = _decrypted_regions(best_image, ds, baseline,
                                                     sections)
    for region in result["decrypted_regions"]:
        region["section"] = _region_section(sections, region.get("va", 0),
                                            region.get("size", 0), base)
        region["va"] = _hex(region.get("va"))
    result["encrypted_sections"] = analysis_encrypted_sections(best_image, ds)

    # strings (best snapshot) + new strings vs disk
    ascii_strings, utf16_strings = _strings(best_image)
    interesting = _interesting_strings(
        [(base + off, text) for off, text in ascii_strings])
    counts = interesting.pop("_counts", {})
    disk_strings: set = set()
    new_strings: List[Dict[str, Any]] = []
    if baseline is not None:
        disk_ascii, _u = _strings(baseline["image"])
        disk_strings = {text for _off, text in disk_ascii}
        for off, text in ascii_strings:
            if text in disk_strings or _string_is_noise(text):
                continue
            cat = _classify_string(text)
            if cat in ("other", "version", "api-like") or len(new_strings) >= 60:
                continue
            new_strings.append({"va": _hex(base + off), "text": text[:200],
                                "class": cat})
    result["strings"] = {
        "ascii_count": len(ascii_strings),
        "utf16_count": len(utf16_strings),
        "interesting_count": sum(counts.values()),
        "by_class": counts,
        "samples": interesting,
        "new_vs_disk_count": len(new_strings),
        "new_vs_disk": new_strings[:60],
    }

    # PE headers + embedded carving
    headers = _scan_pe_headers(best_image, base)
    result["pe_headers"] = [{
        "va": _hex(h["va"]), "valid": h["valid"],
        "machine": h.get("machine"), "bits": h.get("bits"),
        "size_of_image": h.get("size_of_image"),
        "primary": bool(h.get("at_primary_image")),
    } for h in headers]
    embedded_dir = os.path.join(outdir, "embedded") if outdir else ""
    for header in headers:
        if not header["valid"] or header["va"] == base:
            continue
        carved = _carve_embedded_pe(best_image, base, header, embedded_dir)
        result["embedded"].append(carved)
        if carved.get("path"):
            result["artifacts"].append({
                "kind": "embedded_pe", "path": carved["path"],
                "detail": f"embedded PE @ {hex(carved['va'])} "
                          f"({human_size(carved['size'])})"})
    if not embedded_dir:
        for carved in result["embedded"]:
            carved.pop("path", None)

    # import candidates
    result["imports"] = recover_imports(best_image, ds)
    result["oep_candidate"] = _choose_entry(ds, {"_best_image": best_image}, pe)

    # artifacts: metrics + strings + imports + summary
    result["artifacts"] = list(result["artifacts"])
    if outdir:
        os.makedirs(outdir, exist_ok=True)
        metrics_path = os.path.join(outdir, "snapshot_metrics.json")
        write_json(metrics_path, {
            "snapshots": metrics,
            "ranking": [{"rank": r["rank"], "name": r["name"],
                         "score": r["score"], "reasons": r["reasons"]}
                        for r in ranked],
        })
        result["artifacts"].append({"kind": "snapshot_metrics",
                                    "path": metrics_path,
                                    "detail": "per-snapshot metrics/ranking JSON"})
        strings_path = os.path.join(outdir, "snapshot_strings.json")
        write_json(strings_path, {
            "ascii_count": len(ascii_strings),
            "utf16_count": len(utf16_strings),
            "by_class": counts,
            "samples": interesting,
            "new_vs_disk": new_strings,
            "all_strings": [{"va": _hex(base + off), "text": text[:300]}
                            for off, text in ascii_strings[:5000]],
        })
        result["artifacts"].append({"kind": "snapshot_strings",
                                    "path": strings_path,
                                    "detail": "readable strings from the best snapshot"})
        imports_path = os.path.join(outdir, "import_candidates.json")
        write_json(imports_path, result["imports"])
        result["artifacts"].append({"kind": "import_candidates",
                                    "path": imports_path,
                                    "detail": "recovered import candidates"})

    # confidence / limitations (honest)
    confidence = 0.25
    if result["strings"]["interesting_count"] > 0:
        confidence += 0.15
    if result["decrypted_regions"]:
        confidence += 0.1
    if result["imports"].get("recovered_count"):
        confidence += 0.1
    if result["imports"].get("recovered_count", 0) >= 10:
        confidence += 0.05
    if result["encrypted_sections"]:
        result["limitations"].append(
            "still encrypted/high-entropy sections: " +
            ", ".join(result["encrypted_sections"][:8]))
    if not result["embedded"]:
        result["limitations"].append("no new embedded PE headers found")
    if not any(r["metrics"].get("new_pe_headers") for r in ranked):
        result["limitations"].append(
            "no new MZ/PE header appeared in any retained snapshot")
    active = [m for m in metrics if (m.get("changed_vs_prev") or 0) > 0]
    if active:
        result["limitations"].append(
            f"{len(active)} snapshot(s) show in-window writes; the bulk of "
            f"decryption happened before the first retained snapshot")
    result["confidence"] = round(min(confidence, 0.85), 2)
    result["partial"] = True
    result["summary"] = _summary_line(result)
    result["elapsed"] = round(time.time() - started, 3)
    if outdir:
        summary_path = os.path.join(outdir, "snapshot_analysis.json")
        write_json(summary_path, result)
        result["artifacts"].append({"kind": "snapshot_analysis",
                                    "path": summary_path,
                                    "detail": "snapshot analysis summary JSON"})
    return result


def _summary_line(result: Dict[str, Any]) -> str:
    snaps = len(result.get("snapshots") or [])
    best = result.get("best") or {}
    return (
        f"{snaps} snapshot(s); best={best.get('name')} "
        f"entropy={best.get('entropy')} written_pages={best.get('written_pages')}; "
        f"new bytes vs disk={best.get('new_bytes_vs_disk')}; "
        f"decrypted regions={len(result.get('decrypted_regions') or [])}; "
        f"strings ascii={result.get('strings', {}).get('ascii_count')}; "
        f"imports recovered={result.get('imports', {}).get('recovered_count')}; "
        f"partial=True")
