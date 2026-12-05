"""WinAPI stubs for the Unicorn-based forced unpacker.

Packer stubs are tiny programs whose whole job is: allocate memory, decrypt
or decompress the original image into it, fix protections, then jump to the
original entry point.  They do that through a handful of kernel32 /
ntdll / msvcrt imports.  We therefore rewrite every import thunk in the guest
to point at a dedicated "API page" (one page per imported function) and
implement the real semantics of those imports in Python.

Both x86 (stdcall) and x86_64 (Microsoft fastcall) are supported.  Unimplemented
imports fall back to a benign ``return 0`` and are logged, so an exotic packer
degrades to a stopped emulation instead of a Python traceback.
"""
from __future__ import annotations

import struct
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

try:  # pragma: no cover - import guard keeps the package importable without unicorn
    from unicorn import Uc, UcError
    from unicorn import x86_const as x86
    _HAVE_UNICORN = True
except Exception:  # pragma: no cover
    Uc = object  # type: ignore
    UcError = Exception  # type: ignore
    x86 = None  # type: ignore
    _HAVE_UNICORN = False

API_BASE = 0x70000000
API_SLOTS = 0x800          # max distinct imported functions we can fake

PAGE_SIZE = 0x1000

# MEM_* allocation flags
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_DECOMMIT = 0x4000
MEM_RELEASE = 0x8000
MEM_RESET = 0x80000
MEM_TOP_DOWN = 0x100000

# PAGE_* protection flags
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100

EXEC_PROTECTIONS = {PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
                    PAGE_EXECUTE_WRITECOPY}

# ===========================================================================
# v1.3: x64 table-driven exception dispatch (.pdata / RtlAddFunctionTable).
# The constants follow the PE/COFF "x64 exception handling" specification.
# ===========================================================================
UNW_FLAG_EHANDLER = 0x1
UNW_FLAG_UHANDLER = 0x2
UNW_FLAG_CHAININFO = 0x4

UWOP_PUSH_NONVOL = 0
UWOP_ALLOC_LARGE = 1
UWOP_ALLOC_SMALL = 2
UWOP_SET_FPREG = 3
UWOP_SAVE_NONVOL = 4
UWOP_SAVE_NONVOL_FAR = 5
UWOP_SAVE_XMM128 = 8
UWOP_SAVE_XMM128_FAR = 9
UWOP_PUSH_MACHFRAME = 10

UNWIND_OP_NAMES = {
    UWOP_PUSH_NONVOL: "UWOP_PUSH_NONVOL",
    UWOP_ALLOC_LARGE: "UWOP_ALLOC_LARGE",
    UWOP_ALLOC_SMALL: "UWOP_ALLOC_SMALL",
    UWOP_SET_FPREG: "UWOP_SET_FPREG",
    UWOP_SAVE_NONVOL: "UWOP_SAVE_NONVOL",
    UWOP_SAVE_NONVOL_FAR: "UWOP_SAVE_NONVOL_FAR",
    UWOP_SAVE_XMM128: "UWOP_SAVE_XMM128",
    UWOP_SAVE_XMM128_FAR: "UWOP_SAVE_XMM128_FAR",
    UWOP_PUSH_MACHFRAME: "UWOP_PUSH_MACHFRAME",
}

# register numbers used by unwind codes -> our canonical register names
UNWIND_REG_NAMES = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")

# x86_64 CONTEXT field offsets (winnt.h)
CONTEXT64_OFFSETS = {
    "rax": 0x78, "rcx": 0x80, "rdx": 0x88, "rbx": 0x90,
    "rsp": 0x98, "rbp": 0xA0, "rsi": 0xA8, "rdi": 0xB0,
    "r8": 0xB8, "r9": 0xC0, "r10": 0xC8, "r11": 0xD0,
    "r12": 0xD8, "r13": 0xE0, "r14": 0xE8, "r15": 0xF0,
    "rip": 0xF8,
}
CONTEXT64_SIZE = 0x4D0
DISPATCHER_CONTEXT_SIZE = 0x48


class StopEmulation(Exception):
    """Raised by an API stub that terminates the guest process."""

    def __init__(self, reason: str, detail: str = "", exit_code: int = 0) -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail
        self.exit_code = exit_code


@dataclass
class FakeEntry:
    """One fake API-page address and the import it stands for."""
    addr: int
    module: str
    name: str
    ordinal: Optional[int] = None
    cdecl: bool = False
    argc: int = 0
    called: int = 0

    def to_dict(self) -> Dict:
        return {"addr": hex(self.addr), "module": self.module,
                "name": self.name, "ordinal": self.ordinal,
                "called": self.called}


@dataclass
class ApiCallRecord:
    name: str
    module: str
    args: List[int]
    ret: int
    pc: int
    va: int = 0

    def to_dict(self) -> Dict:
        return {"api": self.name, "module": self.module,
                "args": [hex(a) for a in self.args], "ret": hex(self.ret),
                "pc": hex(self.pc)}


_CDECL_MODULES = {"msvcrt.dll", "msvcrt", "ucrtbase.dll", "ucrtbase",
                  "msvcrt40.dll", "crtdll.dll", "msvcr120.dll",
                  "api-ms-win-crt-runtime-l1-1-0.dll",
                  "api-ms-win-crt-stdio-l1-1-0.dll",
                  "api-ms-win-crt-string-l1-1-0.dll",
                  "api-ms-win-crt-heap-l1-1-0.dll"}


def _argc_table() -> Dict[str, int]:
    """Number of stack arguments for x86 stdcall imports we implement."""
    t = {
        # memory
        "VirtualAlloc": 4, "VirtualAllocEx": 5, "VirtualFree": 3,
        "VirtualFreeEx": 4, "VirtualProtect": 4, "VirtualProtectEx": 5,
        "VirtualQuery": 3, "VirtualQueryEx": 4, "VirtualLock": 2,
        "VirtualUnlock": 2, "FlushInstructionCache": 3,
        # heap
        "GetProcessHeap": 0, "HeapCreate": 3, "HeapDestroy": 1,
        "HeapAlloc": 3, "HeapFree": 3, "HeapReAlloc": 4, "HeapSize": 3,
        "LocalAlloc": 2, "LocalFree": 1, "LocalReAlloc": 3,
        "GlobalAlloc": 2, "GlobalFree": 1, "GlobalLock": 1,
        "RtlMoveMemory": 3, "RtlZeroMemory": 2, "RtlFillMemory": 3,
        "RtlCopyMemory": 3, "RtlCompareMemory": 3,
        # loader
        "LoadLibraryA": 1, "LoadLibraryW": 1, "LoadLibraryExA": 3,
        "LoadLibraryExW": 3, "GetProcAddress": 2, "FreeLibrary": 1,
        "GetModuleHandleA": 1, "GetModuleHandleW": 1,
        "GetModuleHandleExA": 3, "GetModuleHandleExW": 3,
        "GetModuleFileNameA": 3, "GetModuleFileNameW": 3,
        "GetModuleFileNameExA": 4, "GetModuleFileNameExW": 4,
        # process/thread
        "ExitProcess": 1, "TerminateProcess": 2, "ExitThread": 1,
        "TerminateThread": 2, "GetExitCodeProcess": 2, "CloseHandle": 1,
        "GetCurrentProcess": 0, "GetCurrentProcessId": 0,
        "GetCurrentThread": 0, "GetCurrentThreadId": 0,
        "CreateThread": 6, "CreateRemoteThread": 7,
        "WaitForSingleObject": 2, "WaitForMultipleObjects": 4,
        "SetUnhandledExceptionFilter": 1, "UnhandledExceptionFilter": 1,
        "AddVectoredExceptionHandler": 2, "RemoveVectoredExceptionHandler": 1,
        # x64 exception environment / unwind APIs (v1.3)
        "RtlAddFunctionTable": 3, "RtlDeleteFunctionTable": 1,
        "RtlLookupFunctionEntry": 3, "RtlVirtualUnwind": 8,
        "RtlUnwindEx": 6, "RtlUnwind": 4, "RtlRestoreContext": 2,
        "RaiseException": 4, "NtRaiseException": 3,
        "RtlPcToFileHeader": 2, "KiUserExceptionDispatcher": 2,
        # debugger / anti-analysis
        "IsDebuggerPresent": 0, "CheckRemoteDebuggerPresent": 2,
        "OutputDebugStringA": 1, "OutputDebugStringW": 1,
        "NtQueryInformationProcess": 5, "NtSetInformationThread": 4,
        "NtQuerySystemInformation": 4, "NtQueryVirtualMemory": 6,
        "NtQueryInformationThread": 5, "NtClose": 1, "NtQueryObject": 5,
        "ZwQueryInformationProcess": 5, "ZwSetInformationThread": 4,
        "ZwQuerySystemInformation": 4, "GetThreadContext": 2,
        "SetThreadContext": 2, "GetThreadId": 1, "Wow64GetThreadContext": 2,
        "DbgBreakPoint": 0, "DbgUiRemoteBreakin": 0,
        "RtlAddVectoredExceptionHandler": 2, "RtlRemoveVectoredExceptionHandler": 1,
        "NtYieldExecution": 0, "LdrFindEntryForAddress": 2,
        "GetProcessMitigationPolicy": 3, "GetProcessInformation": 4,
        # benign environment
        "Sleep": 1, "SleepEx": 2, "GetTickCount": 0, "GetTickCount64": 0,
        "QueryPerformanceCounter": 1, "QueryPerformanceFrequency": 1,
        "GetLastError": 0, "SetLastError": 1, "GetVersion": 0,
        "GetVersionExA": 1, "GetVersionExW": 1, "GetSystemInfo": 1,
        "GetNativeSystemInfo": 1, "GetSystemTimeAsFileTime": 1,
        "GetSystemTime": 1, "GetLocalTime": 1, "GetSystemTimePreciseAsFileTime": 1,
        "IsProcessorFeaturePresent": 1, "GetACP": 0, "GetOEMCP": 0,
        "GetCPInfo": 2, "GetStringTypeW": 4, "GetStringTypeA": 5,
        "MultiByteToWideChar": 6, "WideCharToMultiByte": 8,
        "SetErrorMode": 1, "GetSystemDirectoryA": 2, "GetSystemDirectoryW": 2,
        "GetWindowsDirectoryA": 2, "GetWindowsDirectoryW": 2,
        "GetTempPathA": 2, "GetComputerNameA": 2, "GetUserNameA": 2,
        "GetFullPathNameA": 4, "GetFullPathNameW": 4,
        "GlobalMemoryStatus": 1, "GlobalMemoryStatusEx": 1,
        "GetProcessAffinityMask": 3, "SetProcessAffinityMask": 2,
        "GetPriorityClass": 1, "SetPriorityClass": 2,
        "GetSystemMetrics": 1, "GetCommandLineA": 0, "GetCommandLineW": 0,
        "GetEnvironmentStringsW": 0, "GetEnvironmentStringsA": 0,
        "FreeEnvironmentStringsW": 1, "FreeEnvironmentStringsA": 1,
        "GetStartupInfoA": 1, "GetStartupInfoW": 1,
        "GetStdHandle": 1, "SetStdHandle": 2, "GetFileType": 1,
        "GetConsoleMode": 2, "SetConsoleMode": 2, "AllocConsole": 0,
        "GetConsoleCP": 0, "GetConsoleOutputCP": 0,
        "WriteFile": 5, "ReadFile": 5, "WriteFileEx": 6, "ReadFileEx": 6,
        "CreateFileA": 7, "CreateFileW": 7, "CreateFile2": 9,
        "SetFilePointer": 4, "SetFilePointerEx": 4, "GetFileSize": 2,
        "GetFileAttributesA": 1, "GetFileAttributesW": 1,
        "DeleteFileA": 1, "DeleteFileW": 1,
        "AreFileApisANSI": 0, "GetCurrentDirectoryA": 2,
        "SetCurrentDirectoryA": 1, "GetTempFileNameA": 4,
        "IsBadReadPtr": 2, "IsBadWritePtr": 2, "IsBadCodePtr": 1,
        "InitializeCriticalSection": 1, "EnterCriticalSection": 1,
        "LeaveCriticalSection": 1, "DeleteCriticalSection": 1,
        "InitializeCriticalSectionAndSpinCount": 2,
        "CreateMutexA": 3, "ReleaseMutex": 1, "OpenProcess": 3,
        "CryptAcquireContextA": 5, "CryptReleaseContext": 2,
        "GetModuleHandle": 1, "RtlAddFunctionTable": 3,
        "RtlCaptureContext": 1, "GetModuleInformation": 4,
        "SymInitialize": 3, "SymFromAddr": 4,
        "SetThreadExecutionState": 1,
        "GetSystemTimes": 3, "GetProcessTimes": 5,
        "GetThreadTimes": 5, "GetConsoleWindow": 0,
    }
    return t


ARGC = _argc_table()
ARGC.update({
    # UCRT / msvcrt startup + stdio (mostly cdecl, argc only shapes arg reads)
    "__acrt_iob_func": 1, "__stdio_common_vfprintf": 6,
    "__stdio_common_vsprintf": 7, "__stdio_common_vsnprintf": 8,
    "puts": 1, "putchar": 1, "printf": 1, "fprintf": 2, "fputs": 2,
    "fputc": 2, "fwrite": 4, "fread": 4, "fflush": 1, "setvbuf": 4,
    "setbuf": 2, "fclose": 1, "fopen": 2, "fopen_s": 3, "freopen": 3,
    "abort": 0, "exit": 1, "_exit": 1, "quick_exit": 1,
    "_cexit": 0, "_c_exit": 0, "_crt_atexit": 1, "_crt_at_quick_exit": 1,
    "atexit": 1, "_initterm": 2, "_initterm_e": 2,
    "_set_app_type": 1, "_set_invalid_parameter_handler": 1,
    "_get_invalid_parameter_handler": 0, "_fpreset": 0,
    "_configure_narrow_argv": 1, "_initialize_narrow_environment": 0,
    "_configthreadlocale": 1, "_seh_filter_exe": 2, "_set_new_mode": 2,
    "__p__fmode": 0, "__p__commode": 0, "__p___argc": 0,
    "__p___argv": 0, "__p___wargv": 0, "__p__environ": 0,
    "__p__wenviron": 0, "__p__acmdln": 0, "_setmode": 2,
    "malloc": 1, "calloc": 2, "realloc": 2, "free": 1,
    "_malloc_base": 1, "_calloc_base": 2, "_realloc_base": 2,
    "_free_base": 1, "_recalloc": 3, "_msize": 1,
    "TlsAlloc": 0, "TlsFree": 1, "TlsGetValue": 1, "TlsSetValue": 2,
    "RtlExitUserProcess": 1, "RtlExitUserThread": 1,
    "GetEnvironmentVariableA": 3, "GetEnvironmentVariableW": 3,
    "ExpandEnvironmentStringsA": 3, "lstrlenA": 1, "lstrlenW": 1,
    "lstrcpyA": 2, "lstrcmpA": 2, "lstrcmpiA": 2,
    "InitializeSListHead": 1, "FlsAlloc": 1, "FlsFree": 1,
    "FlsSetValue": 2, "FlsGetValue": 1,
    # ---- v1.2 anti-debug / anti-VM hardening surface --------------------
    "DebugActiveProcess": 1, "DebugActiveProcessStop": 1,
    "DebugBreak": 0, "DebugBreakProcess": 1, "WaitForDebugEvent": 4,
    "ContinueDebugEvent": 3, "DebugSetProcessKillOnExit": 1,
    "OutputDebugString": 1, "NtRaiseHardError": 6,
    "NtSetInformationProcess": 4, "NtOpenProcess": 4,
    "NtOpenThread": 4, "NtSuspendThread": 2, "NtResumeThread": 2,
    "NtGetContextThread": 2, "NtSetContextThread": 2,
    "NtQueryInformationJobObject": 5, "NtQueryJobObject": 4,
    "NtWaitForMultipleObjects": 5, "NtCreateThreadEx": 11,
    "NtProtectVirtualMemory": 5, "NtQueryVirtualMemory": 6,
    "NtFreeVirtualMemory": 4, "NtReadVirtualMemory": 5,
    "NtWriteVirtualMemory": 5, "NtQueryInformationToken": 5,
    "NtOpenProcessToken": 3, "NtOpenThreadToken": 4,
    "NtDuplicateToken": 6, "NtAdjustPrivilegesToken": 6,
    "NtPowerInformation": 5, "NtQuerySystemTime": 1,
    "NtQueryTimerResolution": 3, "NtSetTimerResolution": 3,
    "NtQueryTimer": 5, "NtSetTimer": 5, "NtCancelTimer": 2,
    "NtCreateEvent": 5, "NtSetEvent": 2, "NtClearEvent": 1,
    "NtResetEvent": 2, "NtQueryEvent": 5, "NtOpenEvent": 3,
    "NtCreateMutant": 4, "NtReleaseMutant": 2, "NtQueryMutant": 5,
    "NtCreateSemaphore": 5, "NtReleaseSemaphore": 3,
    "NtCreateSection": 7, "NtMapViewOfSection": 10,
    "NtUnmapViewOfSection": 2, "NtQuerySection": 5,
    "NtCreateFile": 11, "NtOpenFile": 6, "NtReadFile": 9,
    "NtWriteFile": 9, "NtClose": 1, "NtFlushBuffersFile": 2,
    "NtQueryAttributesFile": 2, "NtQueryFullAttributesFile": 2,
    "NtQueryVolumeInformationFile": 5,
    "NtQueryInformationFile": 5, "NtSetInformationFile": 5,
    "NtQueryDirectoryFile": 11, "NtNotifyChangeDirectoryFile": 9,
    "NtCreateKey": 7, "NtOpenKey": 3, "NtOpenKeyEx": 4,
    "NtEnumerateKey": 6, "NtEnumerateValueKey": 6,
    "NtQueryKey": 5, "NtQueryValueKey": 6, "NtSetValueKey": 6,
    "NtDeleteKey": 1, "NtDeleteValueKey": 2,
    "NtQueryMultipleValueKey": 6, "NtFlushKey": 1,
    "NtOpenDirectoryObject": 4, "NtQueryDirectoryObject": 7,
    "NtCreateSymbolicLinkObject": 4, "NtOpenSymbolicLinkObject": 2,
    "NtQuerySymbolicLinkObject": 3,
    "NtQueryObject": 5, "NtDuplicateObject": 7, "NtMakeTemporaryObject": 1,
    "NtYieldExecution": 0, "NtDelayExecution": 2, "NtTestAlert": 0,
    "NtAlertThread": 1, "NtQueueApcThread": 5, "NtQueueApcThreadEx": 6,
    "NtContinue": 2, "NtRaiseException": 3,
    "NtAllocateVirtualMemory": 6, "NtCreateUserProcess": 11,
    "NtCreateProcess": 8, "NtCreateProcessEx": 9,
    "NtTerminateProcess": 2, "NtTerminateThread": 2,
    "NtQueryPerformanceCounter": 2, "NtQuerySystemInformation": 4,
    "NtSetSystemInformation": 3, "NtQuerySystemInformationEx": 6,
    "NtQueryInformationProcess": 5, "NtSetInformationThread": 4,
    "NtQueryInformationThread": 5, "NtQueryInformationFile": 5,
    "NtGetTickCount": 0, "NtQueryDefaultLocale": 2,
    "NtQueryDefaultUILanguage": 1, "NtQueryInstallUILanguage": 1,
    "NtQuerySystemEnvironmentValueEx": 5,
    "NtQueryEnvironmentVariableInfoEx": 5,
    "NtAllocateUserPhysicalPages": 3,
    "NtSetDebugFilterState": 3, "NtQueryDebugFilterState": 2,
    "NtSystemDebugControl": 6,
    "NtQueryBootOptions": 3, "NtQueryBootEntryOrder": 2,
    "NtSetBootEntryOrder": 2, "NtQueryDriverEntryOrder": 3,
    "NtLoadDriver": 2, "NtUnloadDriver": 1,
    "NtQueryDriverPath": 4,
    "NtQueryEaFile": 9, "NtSetEaFile": 5,
    "NtCreatePagingFile": 3,
    "NtAccessCheck": 8, "NtAccessCheckByType": 11,
    "NtAccessCheckByTypeResultList": 11,
    "NtOpenThreadTokenEx": 5, "NtOpenProcessTokenEx": 5,
    "NtCreateToken": 13, "NtFilterToken": 6,
    "NtInitiatePowerAction": 4, "NtSetSystemPowerState": 3,
    "NtRequestWakeupLatency": 1, "NtPowerInformation_": 5,
    "NtSetThreadExecutionState": 2, "NtIsSystemResumeAutomatic": 0,
    "AddVectoredExceptionHandler": 2, "RemoveVectoredExceptionHandler": 1,
    "RtlAddVectoredExceptionHandler": 2, "RtlRemoveVectoredExceptionHandler": 1,
    "RtlAddVectoredContinueHandler": 2, "RtlRemoveVectoredContinueHandler": 1,
    "SetUnhandledExceptionFilter": 1, "UnhandledExceptionFilter": 1,
    "GetThreadContext": 2, "SetThreadContext": 2, "Wow64GetThreadContext": 2,
    "Wow64SetThreadContext": 2, "GetThreadSelectorEntry": 3,
    "SuspendThread": 1, "ResumeThread": 1, "GetThreadTimes": 5,
    "GetThreadId": 1, "GetProcessId": 1, "GetProcessIdOfThread": 1,
    "OpenThread": 3, "TerminateThread": 2, "GetExitCodeThread": 2,
    "CreateToolhelp32Snapshot": 2, "Process32FirstW": 2,
    "Process32NextW": 2, "Process32First": 2, "Process32Next": 2,
    "Module32FirstW": 2, "Module32NextW": 2,
    "Module32First": 2, "Module32Next": 2,
    "Thread32First": 2, "Thread32Next": 2,
    "Heap32ListFirst": 2, "Heap32ListNext": 2,
    "GetProcessHeapFlags": 0, "QueryFullProcessImageNameA": 4,
    "QueryFullProcessImageNameW": 4,
    "ReadProcessMemory": 5, "WriteProcessMemory": 5,
    "VirtualAllocExNuma": 5, "GetProcessWorkingSetSize": 3,
    "SetProcessWorkingSetSize": 3, "SetThreadPriority": 2,
    "GetThreadPriority": 2, "SetProcessShutdownParameters": 2,
    "NtQueryDefaultUILanguage_": 1, "LdrGetDllHandle": 4,
    "LdrLoadDll": 4, "LdrGetProcedureAddress": 4, "LdrUnloadDll": 1,
    "RtlInitUnicodeString": 2, "RtlFreeUnicodeString": 1,
    "RtlUnicodeStringToAnsiString": 3, "RtlAnsiStringToUnicodeString": 3,
    "RtlCreateUserThread": 10, "RtlExitUserProcess": 1,
})


# ===========================================================================
# v1.2 hardening tables: direct system calls, synthetic module images and
# API-name hash tables (ror13 / djb2 / crc32).
# ===========================================================================

SYNTH_MODULE_BASE = 0x1C000000       # synthetic PE module images (PEB Ldr walk)
SYNTH_MODULE_STRIDE = 0x10000
SYNTH_MODULE_SIZE = 0x10000
SYNTH_MODULE_MAX = 64
SYSCALL_STUB_BASE = 0x71000000       # ntdll Nt*/Zw* export -> `syscall` stubs
SYSCALL_STUB_SLOT = 16

# Windows 10 x64 (NT 10.0.19041-19045) system call numbers for the calls a
# protector stub realistically makes.  Numbers are the documented/observed
# ntoskrnl table; unknown numbers fall back to a clean STATUS_SUCCESS and are
# still recorded, so a mismatch degrades the *label*, never the execution.
X64_SYSCALLS: Dict[int, str] = {
    0x00: "NtAccessCheck",
    0x01: "NtWorkerFactoryWorkerReady",
    0x02: "NtAcceptConnectPort",
    0x03: "NtMapUserPhysicalPagesScatter",
    0x04: "NtWaitForSingleObject",
    0x05: "NtCallbackReturn",
    0x06: "NtReadFile",
    0x07: "NtDeviceIoControlFile",
    0x08: "NtWriteFile",
    0x09: "NtRemoveIoCompletion",
    0x0A: "NtReleaseSemaphore",
    0x0B: "NtReplyWaitReceivePort",
    0x0C: "NtReplyPort",
    0x0D: "NtSetInformationThread",
    0x0E: "NtSetEvent",
    0x0F: "NtClose",
    0x10: "NtQueryObject",
    0x11: "NtQueryInformationFile",
    0x12: "NtOpenKey",
    0x13: "NtEnumerateValueKey",
    0x14: "NtFindAtom",
    0x15: "NtQueryDefaultLocale",
    0x16: "NtQueryKey",
    0x17: "NtQueryValueKey",
    0x18: "NtAllocateVirtualMemory",
    0x19: "NtQueryInformationProcess",
    0x1A: "NtWaitForMultipleObjects32",
    0x1B: "NtWriteFileGather",
    0x1C: "NtCreateKey",
    0x1D: "NtFreeVirtualMemory",
    0x1E: "NtImpersonateClientOfPort",
    0x1F: "NtReleaseMutant",
    0x20: "NtQueryInformationToken",
    0x21: "NtRequestWaitReplyPort",
    0x22: "NtQueryVirtualMemory",
    0x23: "NtOpenThreadToken",
    0x24: "NtQueryInformationThread",
    0x25: "NtOpenProcess",
    0x26: "NtSetInformationFile",
    0x27: "NtMapViewOfSection",
    0x28: "NtAccessCheckAndAuditAlarm",
    0x29: "NtUnmapViewOfSection",
    0x2A: "NtReplyWaitReceivePortEx",
    0x2B: "NtTerminateProcess",
    0x2C: "NtSetEventBoostPriority",
    0x2D: "NtReadFileScatter",
    0x2E: "NtOpenThreadTokenEx",
    0x2F: "NtOpenProcessTokenEx",
    0x30: "NtQueryPerformanceCounter",
    0x31: "NtEnumerateKey",
    0x32: "NtOpenFile",
    0x33: "NtDelayExecution",
    0x34: "NtQueryDirectoryFile",
    0x35: "NtQuerySystemInformation",
    0x36: "NtOpenSection",
    0x37: "NtQueryTimer",
    0x38: "NtFsControlFile",
    0x39: "NtWriteVirtualMemory",
    0x3A: "NtCloseObjectAuditAlarm",
    0x3B: "NtDuplicateObject",
    0x3C: "NtQueryAttributesFile",
    0x3D: "NtClearEvent",
    0x3E: "NtReadVirtualMemory",
    0x3F: "NtOpenEvent",
    0x40: "NtAdjustPrivilegesToken",
    0x41: "NtDuplicateToken",
    0x42: "NtContinue",
    0x43: "NtQueryDefaultUILanguage",
    0x44: "NtQueueApcThread",
    0x45: "NtYieldExecution",
    0x46: "NtAddAtom",
    0x47: "NtCreateEvent",
    0x48: "NtQueryVolumeInformationFile",
    0x49: "NtCreateSection",
    0x4A: "NtFlushBuffersFile",
    0x4B: "NtApphelpCacheControl",
    0x4C: "NtCreateProcessEx",
    0x4D: "NtCreateThread",
    0x4E: "NtIsProcessInJob",
    0x4F: "NtProtectVirtualMemory",
    0x50: "NtQuerySection",
    0x51: "NtResumeThread",
    0x52: "NtTerminateThread",
    0x53: "NtReadRequestData",
    0x54: "NtCreateFile",
    0x55: "NtQueryEvent",
    0x56: "NtWriteRequestData",
    0x57: "NtOpenDirectoryObject",
    0x58: "NtAccessCheckByTypeAndAuditAlarm",
    0x59: "NtQuerySystemTime",
    0x5A: "NtWaitForMultipleObjects",
    0x5B: "NtSetInformationObject",
    0x5C: "NtCancelIoFile",
    0x5D: "NtTraceEvent",
    0x5E: "NtPowerInformation",
    0x5F: "NtSetValueKey",
    0x60: "NtCancelTimer",
    0x61: "NtSetTimer",
    0x62: "NtSubmitIoCompletion",
    0x63: "NtWaitForSingleObject_",
    0x64: "NtWaitForMultipleObjects_",
    0x65: "NtAcceptConnectPort_",
    0x66: "NtSetSecurityObject",
    0x67: "NtQuerySecurityObject",
    0x68: "NtOpenKeyedEvent",
    0x69: "NtCreateKeyedEvent",
    0x6A: "NtReleaseKeyedEvent",
    0x6B: "NtWaitForKeyedEvent",
    0x6C: "NtQueryPortInformationProcess",
    0x6D: "NtGetCurrentProcessorNumber",
    0x6E: "NtWaitForMultipleObjects32_",
    0x6F: "NtGdiInit",
    0x70: "NtUserGetForegroundWindow",
    0x71: "NtUserQueryWindow",
    0x72: "NtUserFindWindowEx",
    0x73: "NtUserBuildHwndList",
    0x74: "NtUserWindowFromPoint",
    0x75: "NtUserGetClassName",
    0x76: "NtUserGetWindowThreadProcessId",
    0x77: "NtUserMessageCall",
    0x78: "NtUserPostMessage",
    0x79: "NtUserSendInput",
    0x7A: "NtUserGetAsyncKeyState",
    0x7B: "NtUserGetKeyState",
    0x7C: "NtUserGetKeyboardState",
    0x7D: "NtUserSetWindowsHookEx",
    0x7E: "NtUserCallNextHookEx",
    0x7F: "NtUserUnhookWindowsHookEx",
    0x80: "NtUserGetCursorPos",
    0x81: "NtUserSetCursorPos",
    0x82: "NtUserGetDC",
    0x83: "NtUserReleaseDC",
    0x84: "NtUserGetObjectInformation",
    0x85: "NtUserGetWindowLongPtrW",
    0x86: "NtUserSetWindowLongPtrW",
    0x87: "NtUserGetSystemMetrics",
    0x88: "NtUserSetSystemCursor",
    0x89: "NtUserRegisterHotKey",
    0x8A: "NtUserUnregisterHotKey",
    0x8B: "NtUserGetRawInputData",
    0x8C: "NtUserRegisterRawInputDevices",
    0x8D: "NtUserGetRawInputDeviceList",
    0x8E: "NtUserGetRawInputBuffer",
    0x8F: "NtUserGetRegisteredRawInputDevices",
    0x90: "NtUserTrackMouseEvent",
    0x91: "NtUserSetCursor",
    0x92: "NtUserShowCursor",
    0x93: "NtUserGetIconInfo",
    0x94: "NtUserDestroyCursor",
    0x95: "NtUserCreateWindowEx",
    0x96: "NtUserDestroyWindow",
    0x97: "NtUserShowWindow",
    0x98: "NtUserGetWindowPlacement",
    0x99: "NtUserSetWindowPlacement",
    0x9A: "NtUserGetMonitorInfo",
    0x9B: "NtUserEnumDisplayMonitors",
    0x9C: "NtUserEnumDisplayDevices",
    0x9D: "NtUserGetDisplayConfigBufferSizes",
    0x9E: "NtUserQueryDisplayConfig",
    0x9F: "NtUserSetProcessDPIAware",
    0xA0: "NtUserGetDpiForMonitor",
    0xA1: "NtUserGetDpiForWindow",
    0xA2: "NtUserSetThreadDpiAwarenessContext",
    0xA3: "NtUserGetThreadDpiAwarenessContext",
    0xA4: "NtUserGetAwarenessFromDpiAwarenessContext",
    0xA5: "NtUserEnableNonClientDpiScaling",
    0xA6: "NtUserSetDialogControlDpiChangeBehavior",
    0xA7: "NtUserGetDialogControlDpiChangeBehavior",
    0xA8: "NtUserSetDialogDpiChangeBehavior",
    0xA9: "NtUserGetDialogDpiChangeBehavior",
    0xAA: "NtUserSetProcessDpiAwarenessContext",
    0xAB: "NtUserSystemParametersInfo",
    0xAC: "NtUserGetSystemMenu",
    0xAD: "NtUserSetWindowPos",
    0xAE: "NtUserMoveWindow",
    0xAF: "NtUserGetWindowRect",
    0xB0: "NtUserGetClientRect",
    0xB1: "NtUserGetDCEx",
    0xB2: "NtUserBeginPaint",
    0xB3: "NtUserEndPaint",
    0xB4: "NtUserFillRect",
    0xB5: "NtUserGetParent",
    0xB6: "NtUserSetParent",
    0xB7: "NtUserGetWindow",
    0xB8: "NtUserSetWindow",
    0xB9: "NtUserGetAncestor",
    0xBA: "NtUserGetWindowDC",
    0xBB: "NtUserGetWindowLongW",
    0xBC: "NtUserSetWindowLongW",
    0xBD: "NtUserGetClassInfoEx",
    0xBE: "NtUserRegisterClassExWOW",
    0xBF: "NtUserUnregisterClass",
    0xC0: "NtUserGetClassLongPtr",
    0xC1: "NtCreateThreadEx",
    0xC2: "NtCreateSymbolicLinkObject",
    0xC3: "NtCreateSection_",
    0xC4: "NtCreateUserProcess",
    0xC5: "NtGetContextThread",
    0xC6: "NtSetContextThread",
    0xC7: "NtWaitForMultipleObjects_2",
    0xC8: "NtQueryInformationProcess_",
    0xC9: "NtSetInformationProcess",
    0xCA: "NtQueryInformationThread_",
    0xCB: "NtSetInformationThread_",
    0xCC: "NtQueryObject_",
    0xCD: "NtDuplicateObject_",
    0xCE: "NtQueryVirtualMemory_",
    0xCF: "NtProtectVirtualMemory_",
    0xD0: "NtAllocateVirtualMemory_",
    0xD1: "NtFreeVirtualMemory_",
    0xD2: "NtReadVirtualMemory_",
    0xD3: "NtWriteVirtualMemory_",
    0xD4: "NtMapViewOfSection_",
    0xD5: "NtUnmapViewOfSection_",
    0xD6: "NtCreateThread_",
    0xD7: "NtOpenProcess_",
    0xD8: "NtOpenThread_",
    0xD9: "NtTerminateProcess_",
    0xDA: "NtTerminateThread_",
}


def _ror13(name: str) -> int:
    h = 0
    for ch in name.encode("latin-1", "replace"):
        h = ((h >> 13) | ((h << 19) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + ch) & 0xFFFFFFFF
    return h


def _djb2(name: str) -> int:
    h = 5381
    for ch in name.encode("latin-1", "replace"):
        h = ((h * 33) + ch) & 0xFFFFFFFF
    return h


def _crc32(name: str) -> int:
    import zlib
    return zlib.crc32(name.encode("latin-1", "replace")) & 0xFFFFFFFF


_HASH_TABLES: Optional[Dict[str, Dict[int, Tuple[str, ...]]]] = None

# APIs virtually every protector stub resolves from whichever module it walks.
# They are added to *every* synthetic export table (and share one fake stub per
# name) so a hash-based resolver never lands on a NULL import.
_UNIVERSAL_EXPORTS = [
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
    "GetProcAddress", "GetModuleHandleA", "GetModuleHandleW",
    "GetModuleHandleExA", "FreeLibrary", "GetModuleFileNameA",
    "GetModuleFileNameW", "VirtualAlloc", "VirtualAllocEx", "VirtualFree",
    "VirtualFreeEx", "VirtualProtect", "VirtualProtectEx", "VirtualQuery",
    "VirtualQueryEx", "VirtualLock", "VirtualUnlock", "FlushInstructionCache",
    "HeapAlloc", "HeapFree", "HeapReAlloc", "HeapSize", "GetProcessHeap",
    "LocalAlloc", "LocalFree", "GlobalAlloc", "GlobalFree", "RtlMoveMemory",
    "RtlZeroMemory", "RtlFillMemory", "RtlCopyMemory", "RtlCompareMemory",
    "RtlInitUnicodeString", "RtlAddFunctionTable", "RtlCaptureContext",
    "RtlDeleteFunctionTable", "RtlLookupFunctionEntry", "RtlVirtualUnwind",
    "RtlUnwindEx", "RtlUnwind", "RtlRestoreContext", "RtlPcToFileHeader",
    "RaiseException", "NtRaiseException", "KiUserExceptionDispatcher",
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "OutputDebugStringA",
    "OutputDebugStringW", "GetTickCount", "GetTickCount64",
    "QueryPerformanceCounter", "QueryPerformanceFrequency", "Sleep", "SleepEx",
    "GetSystemTimeAsFileTime", "GetSystemTime", "GetLocalTime",
    "GetCurrentProcess", "GetCurrentProcessId", "GetCurrentThread",
    "GetCurrentThreadId", "GetThreadId", "CreateThread", "CreateRemoteThread",
    "OpenProcess", "TerminateProcess", "ExitProcess", "CloseHandle",
    "GetLastError", "SetLastError", "IsProcessorFeaturePresent",
    "GetSystemInfo", "GetNativeSystemInfo", "GetVersion", "GetVersionExA",
    "GetVersionExW", "GetSystemDirectoryA", "GetSystemDirectoryW",
    "GetWindowsDirectoryA", "GetWindowsDirectoryW", "GetTempPathA",
    "GetTempPathW", "GetComputerNameA", "GetUserNameA", "GetCommandLineA",
    "GetCommandLineW", "GetStartupInfoA", "GetStartupInfoW", "CreateFileA",
    "CreateFileW", "ReadFile", "WriteFile", "GetFileSize", "GetFileAttributesA",
    "GetFileAttributesW", "GetModuleFileNameExA", "ReadProcessMemory",
    "WriteProcessMemory", "SetUnhandledExceptionFilter",
    "UnhandledExceptionFilter", "AddVectoredExceptionHandler",
    "RemoveVectoredExceptionHandler", "InitializeCriticalSection",
    "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection",
    "TlsAlloc", "TlsFree", "TlsGetValue", "TlsSetValue",
    "GlobalMemoryStatus", "GlobalMemoryStatusEx", "GetProcessAffinityMask",
    "SetThreadExecutionState", "GetACP", "GetOEMCP", "MultiByteToWideChar",
    "WideCharToMultiByte", "GetProcAddress_", "CreateToolhelp32Snapshot",
    "NtQueryInformationProcess", "NtSetInformationThread",
    "NtQuerySystemInformation", "NtQueryVirtualMemory",
    "NtProtectVirtualMemory", "NtAllocateVirtualMemory", "NtCreateThreadEx",
    "NtDelayExecution", "NtQueryPerformanceCounter", "NtClose",
    "NtDuplicateObject", "NtQueryObject", "NtQueryInformationThread",
    "NtCreateFile", "NtContinue", "NtYieldExecution", "NtQuerySystemTime",
]

_NTDLL_PREFIXES = ("Nt", "Zw", "Rtl", "Ldr", "Csr", "Ki")
_USER32_PREFIXES = ("SetWindow", "GetWindow", "MessageBox", "CreateWindow",
                    "ShowWindow", "GetSystemMetrics", "SystemParametersInfo",
                    "EnumWindows", "FindWindow", "PostMessage", "SendMessage",
                    "GetMessage", "PeekMessage", "DispatchMessage",
                    "TranslateMessage", "RegisterClass", "SetWindowsHookEx",
                    "CallNextHookEx", "UnhookWindowsHookEx", "GetAsyncKeyState",
                    "GetKeyState", "GetKeyboardState", "GetCursorPos",
                    "SetCursorPos", "MonitorFrom", "GetMonitorInfo",
                    "EnumDisplay", "GetForegroundWindow", "SetForegroundWindow",
                    "GetClassName", "GetWindowThreadProcessId",
                    "IsWindow", "GetDesktopWindow", "GetDC", "ReleaseDC",
                    "GetClientRect", "GetWindowRect", "MoveWindow",
                    "SetWindowPos", "BeginPaint", "EndPaint", "FillRect",
                    "InvalidateRect", "UpdateWindow", "SetTimer", "KillTimer",
                    "GetDpiFor", "SetProcessDPIAware")
_GDI32_PREFIXES = ("CreateHatchBrush", "CreateSolidBrush", "CreatePen",
                   "CreateFont", "SelectObject", "DeleteObject", "GetStockObject",
                   "BitBlt", "StretchBlt", "SetBkMode", "SetTextColor",
                   "GetTextMetrics", "TextOut", "Rectangle", "Ellipse",
                   "GetDeviceCaps", "CreateCompatibleDC", "CreateCompatibleBitmap",
                   "Gdip")
_ADVAPI_PREFIXES = ("RegOpen", "RegQuery", "RegSet", "RegClose", "RegCreate",
                    "RegDelete", "RegEnum", "OpenProcessToken",
                    "AdjustTokenPrivileges", "LookupPrivilegeValue",
                    "Crypt", "SetSecurityDescriptor", "GetSecurityDescriptor",
                    "InitializeSecurityDescriptor", "AccessCheck")
_SHELL_PREFIXES = ("SHGet", "SHFile", "ShellExecute", "PathIs", "PathFile",
                   "SHBrowseForFolder", "CoInternet", "UrlCanonicalize",
                   "RevokeDragDrop", "Dwm")
_OTHER_MODULE_HINTS = (
    ("USER32", _USER32_PREFIXES), ("GDI32", _GDI32_PREFIXES),
    ("ADVAPI32", _ADVAPI_PREFIXES), ("SHELL32", _SHELL_PREFIXES),
    ("SHLWAPI", _SHELL_PREFIXES), ("OLE32", _SHELL_PREFIXES),
)


def _module_for_name(name: str) -> str:
    """Best-effort home module for a WinAPI name (drives synthetic exports)."""
    if not name:
        return "kernel32.dll"
    if name.startswith(_NTDLL_PREFIXES):
        return "ntdll.dll"
    for module, prefixes in _OTHER_MODULE_HINTS:
        if name.startswith(prefixes):
            return f"{module.lower()}.dll"
    return "kernel32.dll"


def _hash_index() -> Dict[str, Dict[int, Tuple[str, ...]]]:
    """ror13 / djb2 / crc32 tables over 200+ Windows API names (lazy)."""
    global _HASH_TABLES
    if _HASH_TABLES is not None:
        return _HASH_TABLES
    names = set(ARGC.keys())
    names.update(v for v in X64_SYSCALLS.values() if not v.endswith("_"))
    names.update({
        "GetProcAddress", "GetModuleHandleA", "GetModuleHandleW",
        "GetModuleFileNameA", "GetModuleFileNameW", "LoadLibraryA",
        "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
        "VirtualAlloc", "VirtualAllocEx", "VirtualFree", "VirtualFreeEx",
        "VirtualProtect", "VirtualProtectEx", "VirtualQuery", "VirtualQueryEx",
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "OutputDebugStringA",
        "OutputDebugStringW", "DebugActiveProcess", "DebugBreak",
        "NtQueryInformationProcess", "NtSetInformationThread",
        "NtQuerySystemInformation", "NtQueryVirtualMemory",
        "NtProtectVirtualMemory", "NtAllocateVirtualMemory",
        "NtCreateThreadEx", "NtDelayExecution", "NtQueryPerformanceCounter",
        "NtClose", "NtDuplicateObject", "NtQueryObject",
        "NtQueryInformationThread", "NtCreateFile", "NtContinue",
        "GetTickCount", "GetTickCount64", "QueryPerformanceCounter",
        "QueryPerformanceFrequency", "Sleep", "SleepEx", "GetCurrentProcess",
        "GetCurrentProcessId", "GetCurrentThread", "GetCurrentThreadId",
        "GetThreadContext", "SetThreadContext", "GetThreadId", "OpenProcess",
        "CreateThread", "CreateRemoteThread", "ReadProcessMemory",
        "WriteProcessMemory", "CreateToolhelp32Snapshot", "Process32FirstW",
        "Process32NextW", "Module32FirstW", "Module32NextW", "Thread32First",
        "Thread32Next", "CreateFileA", "CreateFileW", "ReadFile", "WriteFile",
        "CloseHandle", "GetProcessHeap", "HeapAlloc", "HeapFree",
        "GetSystemInfo", "GetNativeSystemInfo", "GetVersionExA",
        "GetSystemTimeAsFileTime", "GetSystemTime", "GetLocalTime",
        "GetSystemTimes", "GetProcessTimes", "GetThreadTimes",
        "AddVectoredExceptionHandler", "RemoveVectoredExceptionHandler",
        "SetUnhandledExceptionFilter", "UnhandledExceptionFilter",
        "RtlAddVectoredExceptionHandler", "RtlAddFunctionTable",
        "RtlCaptureContext", "RtlMoveMemory", "RtlZeroMemory",
        "RtlInitUnicodeString", "LdrGetProcedureAddress", "LdrLoadDll",
        "GetModuleHandleExA", "GetModuleHandleExW", "FreeLibrary",
        "GetCommandLineA", "GetCommandLineW", "GetEnvironmentVariableA",
        "GetEnvironmentVariableW", "IsProcessorFeaturePresent",
        "GlobalMemoryStatusEx", "GetProcessAffinityMask",
        "SetThreadExecutionState", "GetSystemMetrics", "GetSystemDirectoryA",
        "GetWindowsDirectoryA", "GetTempPathA", "GetComputerNameA",
        "GetUserNameA", "GetACP", "GetOEMCP", "MultiByteToWideChar",
        "WideCharToMultiByte", "GetLastError", "SetLastError",
        "TlsAlloc", "TlsFree", "TlsGetValue", "TlsSetValue",
        "EnterCriticalSection", "LeaveCriticalSection",
        "InitializeCriticalSection", "DeleteCriticalSection",
        "InitializeCriticalSectionAndSpinCount", "GetStartupInfoA",
    })
    tables: Dict[str, Dict[int, Tuple[str, ...]]] = {
        "ror13": {}, "djb2": {}, "crc32": {}}
    for name in sorted(names):
        for variant in (name, name.lower()):
            for algo, fn in (("ror13", _ror13), ("djb2", _djb2),
                             ("crc32", _crc32)):
                key = fn(variant)
                bucket = tables[algo].get(key)
                if bucket is None:
                    tables[algo][key] = (name,)
                elif name not in bucket:
                    tables[algo][key] = bucket + (name,)
    _HASH_TABLES = tables
    return tables


def resolve_api_hash(value: int) -> List[Tuple[str, str]]:
    """Return ``[(algo, api_name), ...]`` for a 32-bit API hash constant."""
    value &= 0xFFFFFFFF
    out: List[Tuple[str, str]] = []
    for algo, table in _hash_index().items():
        names = table.get(value)
        if names:
            for name in names:
                out.append((algo, name))
    return out


def _is_cdecl_module(module: str) -> bool:
    m = (module or "").lower()
    if m in _CDECL_MODULES:
        return True
    return m.startswith("api-ms-win-crt-")


class WinAPIs:
    """Implements the Windows API surface packer stubs touch."""

    def __init__(self, uc: "Uc", bits: int, image_base: int,
                 heap_base: int = 0x10000000, heap_size: int = 0x08000000,
                 api_base: int = API_BASE, api_slots: int = API_SLOTS,
                 register_region=None, log=None, event_cb=None) -> None:
        self.uc = uc
        self.bits = bits
        self.ptr = 8 if bits == 64 else 4
        self.image_base = image_base
        self.heap_base = heap_base
        self.heap_size = heap_size
        self.heap_end = heap_base + heap_size
        self.heap_ptr = heap_base
        self.api_base = api_base
        self.api_slots = api_slots
        self._api_next = 0
        self._register_region = register_region or (lambda *a, **k: None)
        self._log = log or (lambda msg: None)
        # optional callback used by the emulator to snapshot on interesting
        # events (VirtualProtect to an executable page, new allocations, ...)
        self._event_cb = event_cb or (lambda *a, **k: None)

        self.entries: Dict[int, FakeEntry] = {}          # fake addr -> entry
        self.by_key: Dict[Tuple[str, str, Optional[int]], FakeEntry] = {}
        self.handle_names: Dict[int, str] = {}           # fake HMODULE -> module
        self._handle_next = 0x68000000

        self.calls: List[ApiCallRecord] = []
        self.unimplemented: Dict[str, int] = {}
        self.allocations: List[Dict] = []
        self.protections: List[Tuple[int, int, int]] = []   # addr,size,prot
        self.deallocations: List[int] = []
        self._scratch = 0x60000000
        self._scratch_size = 0x00100000
        self._scratch_off = 0
        self._scratch_mapped = False
        self._command_line = None
        self._modules_loaded: List[str] = []
        self.stop_reason = ""
        self.stop_detail = ""
        self.exit_code = 0
        # PEB/TEB addresses; filled in by the emulator once they are mapped so
        # anti-debug stubs that query process information get consistent data.
        self.peb = 0
        self.teb = 0
        # monotonic virtual clocks: protectors compare two samples and treat a
        # constant (or backwards) value as a sandbox tell
        self._tick = 0x12340000
        self._qpc = 0x1234567890
        # ---- v1.2 hardening state --------------------------------------
        self.syscalls: List[Dict[str, Any]] = []       # capped call log
        self.syscall_counts: Dict[str, int] = {}       # name -> count
        self.syscall_total = 0
        self.syscall_unknown: Dict[int, int] = {}      # ssn -> count
        self.vectored_handlers: List[int] = []         # VEH addresses (newest last)
        self.continue_handlers: List[int] = []
        self.unhandled_filter = 0
        self._veh_handles: Dict[int, int] = {}         # fake handle -> handler
        self._next_veh_handle = 0x1200
        self.last_continue_context = 0
        # synthetic PE modules (export tables) so PEB/Ldr walks and manual
        # export resolution by the protector actually succeed
        self.modules: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self.module_bases: Dict[int, str] = {}
        self._module_next = 0
        self._syscall_stubs: Dict[int, int] = {}
        self._syscall_stub_next = 0
        self._syscall_stub_pages: set = set()
        self._hash_hits: Dict[Tuple[int, str], str] = {}
        self.memory_queries = 0
        self.exception_queries = 0
        # ---- v1.3: x64 table-driven exception dispatch --------------------
        # Every handler/function-table registration the guest performs is
        # recorded (and, for function tables, actually used by the unwinder).
        self.exception_registrations: List[Dict[str, Any]] = []
        self.function_tables: List[Dict[str, Any]] = []
        self.unwind_calls = 0
        self.unwind_failures: List[Dict[str, Any]] = []
        self.pending_raise: Dict[str, Any] = {}
        self.last_restore_context = 0
        self.handler_invocations = 0

    def _event(self, kind: str, **data) -> None:
        try:
            self._event_cb(kind, **data)
        except Exception:  # an event consumer must never break emulation
            pass

    # ------------------------------------------------------------ guest memory
    def _ptr_size(self) -> int:
        return self.ptr

    def read(self, addr: int, size: int) -> bytes:
        if not addr or size <= 0:
            return b""
        try:
            return bytes(self.uc.mem_read(addr, size))
        except Exception:
            return b""

    def write(self, addr: int, data: bytes) -> bool:
        if not addr:
            return False
        try:
            self.uc.mem_write(addr, data)
            return True
        except Exception:
            return False

    def read_u32(self, addr: int) -> int:
        raw = self.read(addr, 4)
        return struct.unpack("<I", raw)[0] if len(raw) == 4 else 0

    def read_ptr(self, addr: int) -> int:
        raw = self.read(addr, self.ptr)
        if len(raw) == self.ptr:
            return struct.unpack("<Q", raw)[0] if self.ptr == 8 else struct.unpack("<I", raw)[0]
        return 0

    def write_u32(self, addr: int, value: int) -> bool:
        return self.write(addr, struct.pack("<I", value & 0xFFFFFFFF))

    def write_ptr(self, addr: int, value: int) -> bool:
        fmt = "<Q" if self.ptr == 8 else "<I"
        return self.write(addr, struct.pack(fmt, value & (0xFFFFFFFFFFFFFFFF if self.ptr == 8 else 0xFFFFFFFF)))

    def read_cstr(self, addr: int, limit: int = 512) -> str:
        raw = self.read(addr, limit)
        return raw.split(b"\x00", 1)[0].decode("latin-1", "replace")

    def read_wstr(self, addr: int, limit: int = 512) -> str:
        raw = self.read(addr, limit * 2)
        try:
            text = raw.decode("utf-16-le", "replace")
        except Exception:
            return ""
        return text.split("\x00", 1)[0]

    # --------------------------------------------------------------- mapping
    def map_region(self, addr: int, size: int, perms: str = "rwx") -> bool:
        addr &= ~(PAGE_SIZE - 1)
        size = (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
        try:
            self.uc.mem_map(addr, size)
            self._register_region(addr, size, perms)
            return True
        except Exception:
            return False

    # --------------------------------------------------------- fake API pages
    def _ensure_api_mapped(self, addr: int) -> None:
        try:
            self.uc.mem_read(addr, 1)
        except Exception:
            self.map_region(addr, PAGE_SIZE, "r-x")

    def fake_addr(self, module: str, name: str,
                  ordinal: Optional[int] = None) -> int:
        """Return (creating if needed) the fake API-page address for an import."""
        key = ((module or "").lower(), name or "", ordinal)
        entry = self.by_key.get(key)
        if entry is not None:
            return entry.addr
        if self._api_next >= self.api_slots:
            return 0
        addr = self.api_base + self._api_next * PAGE_SIZE
        self._api_next += 1
        cdecl = _is_cdecl_module(module)
        argc = ARGC.get(name, 0)
        entry = FakeEntry(addr=addr, module=module or "", name=name or "",
                          ordinal=ordinal, cdecl=cdecl, argc=argc)
        self.entries[addr] = entry
        self.by_key[key] = entry
        self._ensure_api_mapped(addr)
        # Deliberately leave the page zero-filled: IAT entries for *data*
        # imports (e.g. UCRT __p___argc) are dereferenced rather than called,
        # and zeros are far safer than garbage for those readers.
        return addr

    def handle_for(self, module: str) -> int:
        """Return the guest "HMODULE" for a module name.

        v1.2: if we have a synthetic PE module image for the name, return its
        image base instead of an opaque fake handle.  Protectors routinely take
        the HMODULE from GetModuleHandleA and then parse the module's PE headers
        / export directory directly, which only works against a real image.
        """
        mod = (module or "").strip()
        if not mod:
            return 0
        key = mod.lower()
        synth = self.modules.get(key)
        if synth is None and key not in ("kernel32.dll", "ntdll.dll"):
            # lazily create an image for arbitrary DLLs so that a later
            # GetProcAddress / export walk can succeed
            synth = self.provision_module(mod, [])
        if synth is not None:
            return int(synth["base"])
        for handle, name in self.handle_names.items():
            if name.lower() == key:
                return handle
        self._handle_next += 0x10
        handle = self._handle_next
        self.handle_names[handle] = mod or "module"
        if mod and mod.lower() not in {m.lower() for m in self._modules_loaded}:
            self._modules_loaded.append(mod)
        return handle

    # ------------------------------------------------------------- dispatch
    def dispatch(self) -> None:
        """Handle one call at the current PC (which must be a fake API addr)."""
        uc = self.uc
        if self.bits == 64:
            pc = uc.reg_read(x86.UC_X86_REG_RIP)
            sp = uc.reg_read(x86.UC_X86_REG_RSP)
        else:
            pc = uc.reg_read(x86.UC_X86_REG_EIP)
            sp = uc.reg_read(x86.UC_X86_REG_ESP)
        entry = self.entries.get(pc)
        if entry is None:
            # unknown fake page: emulate a plain return
            self._do_return(sp, 0, cleanup=0)
            return
        nargs = entry.argc
        try:
            args = self._get_args(sp, nargs)
        except Exception:
            args = []
        entry.called += 1
        ret: int = 0
        stop: Optional[StopEmulation] = None
        handler = getattr(self, f"api_{entry.name}", None)
        if handler is None:
            handler = getattr(self, "api_generic", None)
        try:
            if handler is not None:
                ret = handler(entry, args) or 0
        except StopEmulation as exc:
            stop = exc
            ret = exc.exit_code & 0xFFFFFFFF
        except Exception as exc:  # a broken stub must never kill the unpack
            self._log(f"api handler {entry.name} raised {type(exc).__name__}: {exc}")
            ret = 0
        ret = ret & (0xFFFFFFFFFFFFFFFF if self.bits == 64 else 0xFFFFFFFF)
        self.calls.append(ApiCallRecord(name=entry.name, module=entry.module,
                                        args=list(args), ret=ret, pc=pc))
        if len(self.calls) > 20000:
            del self.calls[:10000]
        self._set_result(ret)
        if stop is not None:
            self.stop_reason = stop.reason
            self.stop_detail = stop.detail
            self.exit_code = stop.exit_code
            uc.emu_stop()
            return
        # emulate `ret` plus x86 stdcall callee cleanup
        cleanup = 0
        if self.bits == 32 and not entry.cdecl:
            cleanup = entry.argc * 4
        self._do_return(sp, ret, cleanup)

    def _get_args(self, sp: int, nargs: int) -> List[int]:
        nargs = max(nargs, 0)
        if self.bits == 64:
            regs = [x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX,
                    x86.UC_X86_REG_R8, x86.UC_X86_REG_R9]
            vals = [self.uc.reg_read(r) for r in regs]
            while len(vals) < nargs:
                idx = len(vals) - 4
                vals.append(self.read_ptr(sp + 0x28 + idx * 8))
            return vals[:nargs]
        return [self.read_u32(sp + 4 + i * 4) for i in range(nargs)]

    def _set_result(self, value: int) -> None:
        if self.bits == 64:
            self.uc.reg_write(x86.UC_X86_REG_RAX, value)
        else:
            self.uc.reg_write(x86.UC_X86_REG_EAX, value & 0xFFFFFFFF)

    def _do_return(self, sp: int, ret: int, cleanup: int) -> None:
        self._set_result(ret)
        new_sp = sp + self.ptr + cleanup
        if self.bits == 64:
            self.uc.reg_write(x86.UC_X86_REG_RSP, new_sp)
            self.uc.reg_write(x86.UC_X86_REG_RIP, self.read_ptr(sp))
        else:
            self.uc.reg_write(x86.UC_X86_REG_ESP, new_sp)
            self.uc.reg_write(x86.UC_X86_REG_EIP, self.read_u32(sp))

    # ------------------------------------------------------------ allocation
    def _alloc(self, size: int, prot: int = PAGE_EXECUTE_READWRITE,
               prefer: int = 0, tag: str = "") -> int:
        size = max(int(size), 1)
        size = (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
        addr = 0
        if prefer:
            addr = prefer & ~(PAGE_SIZE - 1)
            if self.map_region(addr, size, "rwx"):
                pass
            else:
                addr = 0
        if not addr:
            addr = self.heap_ptr
            if addr + size > self.heap_end:
                addr = self.heap_base + 0x4000000
            if addr + size > self.heap_end:
                return 0
            if not self.map_region(addr, size, "rwx"):
                return 0
            self.heap_ptr = addr + size
        # zero-fill (Windows guarantees fresh pages are zero)
        self.write(addr, b"\x00" * min(size, 0x10000))
        chunk = 0x10000
        pos = addr + min(size, chunk)
        end = addr + size
        while pos < end:
            n = min(chunk, end - pos)
            self.write(pos, b"\x00" * n)
            pos += n
        self.allocations.append({"addr": addr, "size": size, "protect": prot,
                                 "tag": tag})
        return addr

    def scratch(self, size: int = 0x1000) -> int:
        if not self._scratch_mapped:
            self.map_region(self._scratch, self._scratch_size, "rw-")
            self._scratch_mapped = True
        size = (size + 0xF) & ~0xF
        if self._scratch_off + size > self._scratch_size:
            self._scratch_off = 0
        addr = self._scratch + self._scratch_off
        self._scratch_off += size + 0x10
        return addr

    # =========================================================================
    # v1.3: x64 table-driven exception dispatch (.pdata + dynamic tables)
    # =========================================================================
    def record_exception_registration(self, kind: str, address: int,
                                      **extra: Any) -> Dict[str, Any]:
        """Remember one exception-environment registration by the guest."""
        rec: Dict[str, Any] = {"type": kind,
                               "address": int(address or 0),
                               "hits": 0, "hit": False}
        for key, value in extra.items():
            rec[key] = value
        self.exception_registrations.append(rec)
        if len(self.exception_registrations) > 256:
            del self.exception_registrations[:128]
        return rec

    def note_exception_handler_hit(self, handler: int,
                                   disposition: Any = "") -> None:
        """Mark the registration a dispatched handler came from as hit."""
        self.handler_invocations += 1
        for rec in reversed(self.exception_registrations):
            if rec.get("address") == handler:
                rec["hits"] = int(rec.get("hits") or 0) + 1
                rec["hit"] = True
                if disposition != "":
                    rec["disposition"] = disposition
                return

    def install_image_function_table(self, table_va: int, entry_count: int,
                                     base: int,
                                     label: str = ".pdata") -> Dict[str, Any]:
        """Register an exception directory (RUNTIME_FUNCTION array).

        The table is parsed lazily out of *guest* memory: a VM protector may
        decrypt its exception directory in place long after the image was
        mapped, so the bytes read at setup time are usually still zero.
        """
        table = {"table_va": int(table_va), "count": int(entry_count),
                 "base": int(base), "label": label}
        if table["table_va"] and 0 < table["count"] <= 0x400000:
            self.function_tables.append(table)
        return table

    def invalidate_function_tables(self) -> None:
        """Forget parsed tables (called when the guest writes table memory)."""
        for table in self.function_tables:
            table.pop("entries", None)

    def function_table_entries(self, table: Dict[str, Any]
                               ) -> List[Dict[str, Any]]:
        cached = table.get("entries")
        if cached is not None:
            return cached  # type: ignore[return-value]
        count = int(table.get("count") or 0)
        table_va = int(table.get("table_va") or 0)
        base = int(table.get("base") or 0)
        entries: List[Dict[str, Any]] = []
        if count <= 0 or not table_va:
            table["entries"] = entries
            return entries
        # Read in chunks so a bogus count cannot allocate a huge buffer.
        raw = self.read(table_va, min(count, 0x200000) * 12)
        for index in range(len(raw) // 12):
            begin, end, unwind_rva = struct.unpack_from("<III", raw, index * 12)
            if begin == 0 and end == 0 and unwind_rva == 0:
                continue
            if end <= begin or unwind_rva == 0:
                continue
            if begin >= 0x80000000 or end - begin > 0x8000000:
                continue
            entries.append({
                "begin": begin, "end": end, "unwind_rva": unwind_rva,
                "unwind_va": base + unwind_rva,
                "base": base, "entry_va": table_va + index * 12,
                "source": table.get("label") or "function-table",
            })
        table["entries"] = entries
        return entries

    def lookup_function_entry(self, pc: int) -> Optional[Dict[str, Any]]:
        """RtlLookupFunctionEntry: find the RUNTIME_FUNCTION covering ``pc``."""
        best: Optional[Dict[str, Any]] = None
        best_span = 0
        for table in list(self.function_tables):
            base = int(table.get("base") or 0)
            if not base:
                continue
            rva = pc - base
            if rva < 0:
                continue
            for ent in self.function_table_entries(table):
                if not (ent["begin"] <= rva < ent["end"]):
                    continue
                span = ent["end"] - ent["begin"]
                # Prefer the most specific entry; decoy tables can nest a
                # catch-all entry around the real per-function entries.
                if best is None or span < best_span:
                    best, best_span = ent, span
        return best

    def read_unwind_info(self, unwind_va: int) -> Optional[Dict[str, Any]]:
        """Parse an UNWIND_INFO structure (header + codes + handler/chain)."""
        if not unwind_va:
            return None
        header = self.read(unwind_va, 4)
        if len(header) < 4:
            return None
        version = header[0] & 0x7
        flags = header[0] >> 3
        prolog_size = header[1]
        count = header[2]
        frame = header[3]
        if version != 1:
            return None
        raw = self.read(unwind_va + 4, count * 2)
        if len(raw) < count * 2:
            return None
        codes: List[Dict[str, Any]] = []
        pos = 0
        while pos + 1 < len(raw):
            code_offset = raw[pos]
            op_byte = raw[pos + 1]
            op = op_byte & 0xF
            info = op_byte >> 4
            slots = 1
            if op == UWOP_ALLOC_LARGE:
                slots += 1 if info == 0 else 2
            elif op in (UWOP_SAVE_NONVOL, UWOP_SAVE_XMM128):
                slots += 1
            elif op in (UWOP_SAVE_NONVOL_FAR, UWOP_SAVE_XMM128_FAR):
                slots += 2
            payload = raw[pos + 2:pos + 2 * slots]
            if len(payload) < 2 * (slots - 1):
                break
            codes.append({"code_offset": code_offset, "op": op, "info": info,
                          "payload": payload})
            pos += 2 * slots
        aligned = (2 * count + 3) & ~3
        handler_rva = 0
        handler_data = 0
        chained: Optional[Dict[str, int]] = None
        has_handler = bool(flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER))
        if has_handler:
            raw_handler = self.read(unwind_va + 4 + aligned, 4)
            if len(raw_handler) == 4:
                handler_rva = struct.unpack("<I", raw_handler)[0]
                handler_data = unwind_va + 4 + aligned + 4
        if flags & UNW_FLAG_CHAININFO:
            chain_off = unwind_va + 4 + aligned + (8 if has_handler else 0)
            chain_raw = self.read(chain_off, 12)
            if len(chain_raw) == 12:
                begin, end, unwind_rva = struct.unpack("<III", chain_raw)
                if begin or end or unwind_rva:
                    chained = {"begin": begin, "end": end,
                               "unwind_rva": unwind_rva}
        return {"version": version, "flags": flags,
                "prolog_size": prolog_size, "count": count,
                "frame_register": frame & 0xF,
                "frame_offset": (frame >> 4) * 16,
                "codes": codes, "handler_rva": handler_rva,
                "handler_data": handler_data, "chained": chained,
                "va": unwind_va}

    @staticmethod
    def _unwind_code_text(code: Dict[str, Any]) -> str:
        name = UNWIND_OP_NAMES.get(code["op"], f"UWOP_{code['op']}")
        info = code["info"]
        payload = code["payload"]
        detail = ""
        if code["op"] == UWOP_PUSH_NONVOL:
            detail = UNWIND_REG_NAMES[info] if info < 16 else f"r{info}"
        elif code["op"] == UWOP_ALLOC_LARGE:
            if info == 0 and len(payload) >= 2:
                detail = str(struct.unpack_from("<H", payload)[0] * 8)
            elif len(payload) >= 4:
                detail = str(struct.unpack_from("<I", payload)[0])
        elif code["op"] == UWOP_ALLOC_SMALL:
            detail = str(info * 8 + 8)
        elif code["op"] == UWOP_SET_FPREG:
            detail = f"r{info}"
        elif code["op"] in (UWOP_SAVE_NONVOL, UWOP_SAVE_XMM128,
                            UWOP_SAVE_NONVOL_FAR, UWOP_SAVE_XMM128_FAR):
            detail = UNWIND_REG_NAMES[info] if info < 16 else f"r{info}"
        return (f"{name} {detail} @+{code['code_offset']:#x}").strip()

    def unwind_frame_regs(self, entry: Dict[str, Any], regs: Dict[str, int],
                          control_pc: int) -> Dict[str, Any]:
        """Apply the unwind codes of ``entry`` to ``regs`` (x64 RtlVirtualUnwind).

        Returns the caller's register state (RIP = return address, RSP past the
        return address slot), the establisher frame, and the language-specific
        exception handler (if the frame has one).  Never raises: failures are
        reported in ``ok``/``error`` so the dispatcher can diagnose them.
        """
        if not entry:
            return {"ok": False, "error": "no-runtime-function"}
        base = int(entry.get("base") or 0)
        unwind_va = entry.get("unwind_va")
        if not unwind_va:
            unwind_va = base + int(entry.get("unwind_rva") or 0)
        info = self.read_unwind_info(unwind_va)
        if info is None:
            self._record_unwind_failure("bad-unwind-info", entry, control_pc)
            return {"ok": False, "error": "bad-unwind-info",
                    "unwind_va": unwind_va}
        self.unwind_calls += 1
        state = {name: int(regs.get(name) or 0) for name in UNWIND_REG_NAMES}
        state["rip"] = int(regs.get("rip") or control_pc)
        begin_va = base + int(entry.get("begin") or 0)
        offset = control_pc - begin_va
        in_prologue = 0 <= offset < info["prolog_size"]
        codes_text: List[str] = []
        handler = 0
        handler_data = 0
        est_frame = state["rsp"]
        # Walk the (possibly chained) unwind info list: innermost frame first.
        chain_entries: List[Dict[str, Any]] = [(entry, info)]
        seen = {int(unwind_va)}
        cur = info
        while cur.get("chained") and len(chain_entries) < 8:
            chained = cur["chained"]
            next_va = base + chained["unwind_rva"]
            if next_va in seen:
                break
            seen.add(next_va)
            next_info = self.read_unwind_info(next_va)
            if next_info is None:
                break
            chain_entries.append(({"begin": chained["begin"],
                                   "end": chained["end"],
                                   "unwind_rva": chained["unwind_rva"],
                                   "base": base, "unwind_va": next_va},
                                  next_info))
            cur = next_info
        try:
            for level, (_ent, level_info) in enumerate(chain_entries):
                limit = offset if (level == 0 and in_prologue) else None
                self._apply_unwind_codes(level_info, state, limit, codes_text,
                                         level)
                if (level_info["flags"]
                        & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)
                        and level_info["handler_rva"]):
                    handler = base + level_info["handler_rva"]
                    handler_data = level_info["handler_data"]
                est_frame = state["rsp"]
        except Exception as exc:  # unwind must never break the dispatch
            self._record_unwind_failure(
                f"{type(exc).__name__}: {exc}", entry, control_pc)
            return {"ok": False, "error": f"unwind-error: {exc}",
                    "unwind_va": unwind_va}
        return_address = self.read_ptr(state["rsp"])
        state["rsp"] = state["rsp"] + self.ptr
        state["rip"] = return_address
        return {"ok": True, "regs": state,
                "establisher_frame": est_frame,
                "return_address": return_address,
                "handler": handler, "handler_data": handler_data,
                "codes": codes_text, "prologue_in_progress": in_prologue,
                "unwind_info": {
                    "va": unwind_va,
                    "version": info["version"], "flags": info["flags"],
                    "prolog_size": info["prolog_size"],
                    "count": info["count"],
                    "frame_register": info["frame_register"],
                    "frame_offset": info["frame_offset"],
                    "chain_depth": len(chain_entries) - 1,
                }}

    def _apply_unwind_codes(self, info: Dict[str, Any],
                            state: Dict[str, int], limit: Optional[int],
                            codes_text: List[str], level: int) -> None:
        """Apply one UNWIND_INFO's codes (in the reverse prologue order).

        ``limit`` is the prologue offset of the faulting PC when the exception
        happened inside a prologue: ops that have not executed yet are skipped.
        """
        for code in info["codes"]:
            if limit is not None and code["code_offset"] > limit:
                continue
            op = code["op"]
            op_info = code["info"]
            payload = code["payload"]
            if op == UWOP_PUSH_NONVOL:
                name = UNWIND_REG_NAMES[op_info] if op_info < 16 else ""
                if name and name != "rsp":
                    state[name] = self.read_ptr(state["rsp"])
                    state["rsp"] += self.ptr
                    codes_text.append(f"pop {name}")
            elif op == UWOP_ALLOC_LARGE:
                if op_info == 0 and len(payload) >= 2:
                    size = struct.unpack_from("<H", payload)[0] * 8
                elif len(payload) >= 4:
                    size = struct.unpack_from("<I", payload)[0]
                else:
                    raise ValueError("truncated UWOP_ALLOC_LARGE")
                state["rsp"] += size
                codes_text.append(f"rsp += {size:#x}")
            elif op == UWOP_ALLOC_SMALL:
                size = op_info * 8 + 8
                state["rsp"] += size
                codes_text.append(f"rsp += {size:#x}")
            elif op == UWOP_SET_FPREG:
                frame_reg = info["frame_register"]
                name = (UNWIND_REG_NAMES[frame_reg] if frame_reg < 16
                        else "rbp")
                state["rsp"] = state.get(name, 0) - info["frame_offset"]
                codes_text.append(f"rsp = {name} - {info['frame_offset']:#x}")
            elif op == UWOP_SAVE_NONVOL:
                if len(payload) < 2:
                    raise ValueError("truncated UWOP_SAVE_NONVOL")
                saved_off = struct.unpack_from("<H", payload)[0] * 8
                name = UNWIND_REG_NAMES[op_info] if op_info < 16 else ""
                if name:
                    state[name] = self.read_ptr(state["rsp"] + saved_off)
                    codes_text.append(f"{name} = [rsp+{saved_off:#x}]")
            elif op in (UWOP_SAVE_NONVOL_FAR, UWOP_SAVE_XMM128,
                        UWOP_SAVE_XMM128_FAR):
                if op == UWOP_SAVE_NONVOL_FAR and len(payload) >= 4:
                    saved_off = struct.unpack_from("<I", payload)[0]
                    name = (UNWIND_REG_NAMES[op_info]
                            if op_info < 16 else "")
                    if name:
                        state[name] = self.read_ptr(state["rsp"] + saved_off)
                        codes_text.append(f"{name} = [rsp+{saved_off:#x}]")
                else:
                    codes_text.append(
                        f"skip {UNWIND_OP_NAMES.get(op, op)} "
                        f"(no XMM state in guest)")
            elif op == UWOP_PUSH_MACHFRAME:
                # kernel interrupt frame: not reachable from user mode, but
                # account for the pushed RIP/CS/EFLAGS/RSP/SS (+error code)
                size = 0x30 if op_info else 0x28
                state["rsp"] += size
                codes_text.append(f"rsp += {size:#x} (machine frame)")
            else:
                codes_text.append(f"skip UWOP_{op}")

    def _record_unwind_failure(self, error: str, entry: Dict[str, Any],
                               control_pc: int) -> None:
        self.unwind_failures.append({
            "error": str(error), "pc": control_pc,
            "rva": int(entry.get("begin") or 0) if entry else 0,
            "entry_va": int(entry.get("entry_va") or 0) if entry else 0})
        if len(self.unwind_failures) > 64:
            del self.unwind_failures[:32]

    # ---- guest CONTEXT helpers (RtlCaptureContext / RtlVirtualUnwind) ----
    def context_to_regs(self, ctx_va: int) -> Dict[str, int]:
        if self.bits != 64 or not ctx_va:
            return {}
        raw = self.read(ctx_va, CONTEXT64_SIZE)
        if len(raw) < 0x100:
            return {}
        return {name: struct.unpack_from("<Q", raw, off)[0]
                for name, off in CONTEXT64_OFFSETS.items()}

    def write_regs_to_context(self, ctx_va: int, regs: Dict[str, int]) -> bool:
        if self.bits != 64 or not ctx_va:
            return False
        ok = True
        for name, off in CONTEXT64_OFFSETS.items():
            if name in regs:
                ok = self.write(ctx_va + off,
                                struct.pack("<Q", int(regs[name])
                                            & 0xFFFFFFFFFFFFFFFF)) and ok
        return ok

    def write_context_from_machine(self, ctx_va: int,
                                   rip_override: Optional[int] = None) -> bool:
        """Fill a guest CONTEXT with the live emulator register state."""
        if self.bits != 64 or not ctx_va:
            return False
        try:
            import unicorn.x86_const as xc
        except Exception:
            return False
        raw = bytearray(CONTEXT64_SIZE)
        struct.pack_into("<I", raw, 0x30, 0x10001F)   # ContextFlags (ALL)
        struct.pack_into("<I", raw, 0x34, 0x1F80)     # MxCsr
        struct.pack_into("<H", raw, 0x38, 0x33)       # SegCs
        struct.pack_into("<H", raw, 0x3A, 0x2B)       # SegDs
        struct.pack_into("<H", raw, 0x3C, 0x2B)       # SegEs
        struct.pack_into("<H", raw, 0x3E, 0x2B)       # SegFs
        struct.pack_into("<H", raw, 0x40, 0x2B)       # SegGs
        struct.pack_into("<H", raw, 0x42, 0x2B)       # SegSs
        struct.pack_into("<I", raw, 0x44, 0x202)      # EFlags
        for name, off in CONTEXT64_OFFSETS.items():
            reg = getattr(xc, "UC_X86_REG_" + name.upper(), None)
            if reg is None:
                continue
            try:
                value = self.uc.reg_read(reg)
            except Exception:
                continue
            struct.pack_into("<Q", raw, off, value & 0xFFFFFFFFFFFFFFFF)
        if rip_override is not None:
            struct.pack_into("<Q", raw, 0xF8, rip_override & 0xFFFFFFFFFFFFFFFF)
        self.write(ctx_va, bytes(raw))
        return True

    def build_dispatcher_context(self, control_pc: int, image_base: int,
                                 function_entry: int, establisher: int,
                                 context_record: int, handler: int,
                                 handler_data: int) -> int:
        """Write a DISPATCHER_CONTEXT for a language-specific handler call."""
        addr = self.scratch(DISPATCHER_CONTEXT_SIZE)
        raw = struct.pack("<9Q", control_pc, image_base, function_entry,
                          establisher, 0, context_record, handler,
                          handler_data, 0)
        self.write(addr, raw)
        return addr

    def exception_registrations_summary(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for rec in self.exception_registrations:
            item = dict(rec)
            if item.get("address"):
                item["address"] = hex(int(item["address"]))
            out.append(item)
        return out

    # =========================================================== memory APIs
    def api_VirtualAlloc(self, entry: FakeEntry, a: List[int]) -> int:
        addr, size, _typ, prot = (a + [0, 0, 0, 0])[:4]
        return self._alloc(size, prot or PAGE_EXECUTE_READWRITE,
                           prefer=addr, tag="VirtualAlloc")

    def api_VirtualAllocEx(self, entry: FakeEntry, a: List[int]) -> int:
        _h, addr, size, _typ, prot = (a + [0] * 5)[:5]
        return self._alloc(size, prot or PAGE_EXECUTE_READWRITE,
                           prefer=addr, tag="VirtualAllocEx")

    def api_NtAllocateVirtualMemory(self, entry: FakeEntry, a: List[int]) -> int:
        # (ProcessHandle, *BaseAddress, ZeroBits, *RegionSize, AllocationType, Protect)
        a = (a + [0] * 6)[:6]
        base_ptr, size_ptr, protect = a[1], a[3], a[5]
        want = self.read_ptr(base_ptr) if base_ptr else 0
        size = self.read_ptr(size_ptr) if size_ptr else 0x1000
        got = self._alloc(size, protect or PAGE_EXECUTE_READWRITE,
                          prefer=want, tag="NtAllocateVirtualMemory")
        if not got:
            return 0xC0000017  # STATUS_NO_MEMORY
        if base_ptr:
            self.write_ptr(base_ptr, got)
        if size_ptr:
            self.write_ptr(size_ptr, (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1))
        return 0

    def _map_pages(self, addr: int, size: int) -> int:
        """Map the guest range page-by-page if it is not already mapped.

        Used by VirtualProtect / NtProtectVirtualMemory: a protector that
        catches an access violation, protects the page and retries only makes
        progress if the protection change actually commits guest memory.
        """
        addr &= ~(PAGE_SIZE - 1)
        size = (max(size, 1) + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
        mapped = 0
        end = addr + size
        page = addr
        # Never fabricate memory in the low 64 KiB or the kernel half.
        if end > 0x00007FFFFFFF0000:
            return 0
        while page < end:
            try:
                self.uc.mem_read(page, 1)
                page += PAGE_SIZE
                continue
            except Exception:
                pass
            try:
                self.uc.mem_map(page, PAGE_SIZE)
                self._register_region(page, PAGE_SIZE, "rw-")
                mapped += 1
            except Exception:
                pass
            page += PAGE_SIZE
        return mapped

    def api_VirtualProtect(self, entry: FakeEntry, a: List[int]) -> int:
        addr, size, new_prot, old_ptr = (a + [0] * 4)[:4]
        self.protections.append((addr, size, new_prot))
        if new_prot and new_prot != PAGE_NOACCESS:
            self._map_pages(addr, size)
        if old_ptr:
            self.write_u32(old_ptr, PAGE_READWRITE)
        self._event("virtualprotect", addr=addr, size=size, protect=new_prot)
        return 1

    def api_VirtualProtectEx(self, entry: FakeEntry, a: List[int]) -> int:
        _h, addr, size, new_prot, old_ptr = (a + [0] * 5)[:5]
        self.protections.append((addr, size, new_prot))
        if new_prot and new_prot != PAGE_NOACCESS:
            self._map_pages(addr, size)
        if old_ptr:
            self.write_u32(old_ptr, PAGE_READWRITE)
        self._event("virtualprotect", addr=addr, size=size, protect=new_prot,
                    ex=True)
        return 1

    def api_VirtualFree(self, entry: FakeEntry, a: List[int]) -> int:
        addr, size, typ = (a + [0, 0, 0])[:3]
        self.deallocations.append(addr)
        self.allocations.append({"addr": addr, "size": size, "protect": 0,
                                 "tag": f"VirtualFree({typ:#x})"})
        return 1

    def api_NtProtectVirtualMemory(self, entry: FakeEntry, a: List[int]) -> int:
        # (ProcessHandle, *BaseAddress, *RegionSize, NewProtect, *OldProtect)
        a = (a + [0] * 5)[:5]
        base_ptr, size_ptr, new_prot, old_ptr = a[1], a[2], a[3], a[4]
        addr = self.read_ptr(base_ptr) if base_ptr else 0
        size = self.read_ptr(size_ptr) if size_ptr else PAGE_SIZE
        if addr:
            self.protections.append((addr, size, new_prot))
            if new_prot and new_prot != PAGE_NOACCESS:
                self._map_pages(addr, size)
            self._event("virtualprotect", addr=addr, size=size,
                        protect=new_prot)
        if old_ptr:
            self.write_u32(old_ptr, PAGE_READWRITE)
        return 0

    def api_NtQueryVirtualMemory(self, entry: FakeEntry, a: List[int]) -> int:
        # (ProcessHandle, BaseAddress, MemoryInformationClass, Buffer, Length,
        #  ReturnLength)
        a = (a + [0] * 6)[:6]
        addr, cls, buf, length, ret_len = a[1], a[2], a[3], a[4], a[5]
        if cls == 0x00:      # MemoryBasicInformation
            written = self.api_VirtualQuery(entry, [addr, buf, length])
            if written and ret_len:
                self.write_ptr(ret_len, written)
            return 0 if written else 0xC000000D
        if buf and length:
            self.write(buf, b"\x00" * min(length, 0x1000))
            if ret_len:
                self.write_ptr(ret_len, min(length, 0x1000))
        return 0

    def api_VirtualFreeEx(self, entry: FakeEntry, a: List[int]) -> int:
        return self.api_VirtualFree(entry, a[1:])

    def api_VirtualQuery(self, entry: FakeEntry, a: List[int]) -> int:
        addr, buf, _len = (a + [0, 0, 0])[:3]
        if not buf:
            return 0
        # A query on an unmapped page must fail, otherwise anti-VM probes see a
        # process whose every address is committed.
        if not self.read(addr, 1):
            return 0
        base = addr & ~(PAGE_SIZE - 1)
        size = PAGE_SIZE
        for alloc in self.allocations:
            if alloc["addr"] <= addr < alloc["addr"] + max(alloc["size"], 1):
                base, size = alloc["addr"], max(alloc["size"], PAGE_SIZE)
                break
        prot = PAGE_READWRITE
        for paddr, psize, pprot in self.protections:
            if paddr <= addr < paddr + max(psize, 1):
                prot = pprot or PAGE_READWRITE
        if self.bits == 64:
            # MEMORY_BASIC_INFORMATION (48 bytes on x64)
            mbi = struct.pack("<QQIIQIIII", 0, base, prot, 0, size,
                              MEM_COMMIT, prot, 0x20000, 0)
        else:
            # MEMORY_BASIC_INFORMATION (28 bytes on x86)
            mbi = struct.pack("<IIIIIII", 0, base, prot, size,
                              MEM_COMMIT, prot, 0x20000)
        self.write(buf, mbi)
        return len(mbi)

    def api_VirtualQueryEx(self, entry: FakeEntry, a: List[int]) -> int:
        return self.api_VirtualQuery(entry, a[1:])

    def api_GetProcessHeap(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x500000

    def api_HeapCreate(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x500010

    def api_HeapDestroy(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_HeapAlloc(self, entry: FakeEntry, a: List[int]) -> int:
        _heap, _flags, size = (a + [0, 0, 0])[:3]
        return self._alloc(size or 0x1000, PAGE_READWRITE, tag="HeapAlloc")

    def api_HeapReAlloc(self, entry: FakeEntry, a: List[int]) -> int:
        _heap, _flags, _mem, size = (a + [0] * 4)[:4]
        return self._alloc(size or 0x1000, PAGE_READWRITE, tag="HeapReAlloc")

    def api_HeapFree(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_HeapSize(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x1000

    def api_LocalAlloc(self, entry: FakeEntry, a: List[int]) -> int:
        return self._alloc(a[1] if len(a) > 1 else 0x1000, PAGE_READWRITE,
                           tag="LocalAlloc")

    def api_GlobalAlloc(self, entry: FakeEntry, a: List[int]) -> int:
        return self.api_LocalAlloc(entry, a)

    def api_LocalFree(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api_GlobalFree = api_LocalFree
    api_LocalReAlloc = api_HeapReAlloc
    api_GlobalLock = lambda self, e, a: a[0] if a else 0
    api_GlobalUnlock = lambda self, e, a: 1

    # ------------------------------------------------------------ mem helpers
    def _copy(self, dst: int, src: int, size: int) -> int:
        if size <= 0:
            return 0
        data = self.read(src, size)
        if len(data) < size:
            data = data + b"\x00" * (size - len(data))
        self.write(dst, data)
        return dst

    def api_RtlMoveMemory(self, entry: FakeEntry, a: List[int]) -> int:
        dst, src, size = (a + [0, 0, 0])[:3]
        return self._copy(dst, src, size)

    api_RtlCopyMemory = api_RtlMoveMemory

    def api_RtlZeroMemory(self, entry: FakeEntry, a: List[int]) -> int:
        dst, size = (a + [0, 0])[:2]
        if dst and 0 < size <= 0x4000000:
            self.write(dst, b"\x00" * size)
        return 0

    def api_RtlFillMemory(self, entry: FakeEntry, a: List[int]) -> int:
        dst, size, value = (a + [0, 0, 0])[:3]
        if dst and 0 < size <= 0x4000000:
            self.write(dst, bytes([value & 0xFF]) * size)
        return 0

    def api_RtlCompareMemory(self, entry: FakeEntry, a: List[int]) -> int:
        p1, p2, size = (a + [0, 0, 0])[:3]
        return 0 if self.read(p1, size or 0) == self.read(p2, size or 0) else 1

    # C runtime memory helpers (cdecl: caller cleans stack, never stdcall)
    def api_memcpy(self, entry: FakeEntry, a: List[int]) -> int:
        return self._copy(a[0], a[1], a[2]) if len(a) >= 3 else 0

    api_memmove = api_memcpy
    api_RtlCopyMemory_ = api_memcpy

    def api_memset(self, entry: FakeEntry, a: List[int]) -> int:
        dst, value, size = (a + [0, 0, 0])[:3]
        if dst and 0 < size <= 0x4000000:
            self.write(dst, bytes([value & 0xFF]) * size)
        return dst

    def api_memcmp(self, entry: FakeEntry, a: List[int]) -> int:
        p1, p2, size = (a + [0, 0, 0])[:3]
        b1, b2 = self.read(p1, size or 0), self.read(p2, size or 0)
        if b1 == b2:
            return 0
        return 1 if b1 > b2 else 0xFFFFFFFF

    def api_strlen(self, entry: FakeEntry, a: List[int]) -> int:
        return len(self.read_cstr(a[0], 0x10000)) if a else 0

    def api_strcpy(self, entry: FakeEntry, a: List[int]) -> int:
        if len(a) >= 2:
            self.write(a[0], self.read_cstr(a[1], 0x10000).encode("latin-1", "replace") + b"\x00")
        return a[0] if a else 0

    api_strcat = api_strcpy

    def api_strcmp(self, entry: FakeEntry, a: List[int]) -> int:
        if len(a) < 2:
            return 0
        return 0 if self.read_cstr(a[0]) == self.read_cstr(a[1]) else 1

    def api_strncpy(self, entry: FakeEntry, a: List[int]) -> int:
        if len(a) >= 3:
            data = self.read_cstr(a[1], a[2])
            self.write(a[0], data + b"\x00" * max(0, a[2] - len(data)))
        return a[0] if a else 0

    # =========================================================== loader APIs
    def api_LoadLibraryA(self, entry: FakeEntry, a: List[int]) -> int:
        name = self.read_cstr(a[0]) if a else ""
        return self.handle_for(name)

    api_LoadLibraryW = lambda self, e, a: self.handle_for(self.read_wstr(a[0]) if a else "")

    def api_LoadLibraryExA(self, entry: FakeEntry, a: List[int]) -> int:
        return self.handle_for(self.read_cstr(a[0]) if a else "")

    api_LoadLibraryExW = lambda self, e, a: self.handle_for(self.read_wstr(a[0]) if a else "")

    def api_GetModuleHandleA(self, entry: FakeEntry, a: List[int]) -> int:
        if not a or not a[0]:
            return self.image_base
        return self.handle_for(self.read_cstr(a[0]))

    api_GetModuleHandleW = lambda self, e, a: (
        self.image_base if (not a or not a[0]) else self.handle_for(self.read_wstr(a[0])))

    def api_GetModuleHandleExA(self, entry: FakeEntry, a: List[int]) -> int:
        # (flags, lpModuleName, *phModule)
        name = self.read_cstr(a[1]) if len(a) > 1 and a[1] else ""
        handle = self.handle_for(name) if name else self.image_base
        if len(a) >= 3 and a[2]:
            self.write_ptr(a[2], handle)
        return 1

    api_GetModuleHandleExW = api_GetModuleHandleExA

    def api_FreeLibrary(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_GetProcAddress(self, entry: FakeEntry, a: List[int]) -> int:
        hmod, name_ptr = (a + [0, 0])[:2]
        module = self.handle_names.get(hmod, "")
        if not module:
            module = self.module_bases.get(hmod, "")
        if not module and hmod == self.image_base:
            return 0
        if name_ptr and name_ptr < 0x10000:
            return self.fake_addr(module or "unknown.dll", "", ordinal=name_ptr)
        name = self.read_cstr(name_ptr) if name_ptr else ""
        if not name:
            return 0
        if not module:
            module = _module_for_name(name)
        return self.export_address(module, name) or self.fake_addr(module, name)

    def api_GetModuleFileNameA(self, entry: FakeEntry, a: List[int]) -> int:
        _h, buf, size = (a + [0, 0, 0])[:3]
        path = b"C:\\revdec\\sample.exe\x00"
        if buf and size:
            self.write(buf, path[:max(1, size)])
        return min(len(path) - 1, max(0, size - 1))

    api_GetModuleFileNameW = api_GetModuleFileNameA

    def api_GetModuleFileNameExA(self, entry: FakeEntry, a: List[int]) -> int:
        return self.api_GetModuleFileNameA(entry, a[1:])

    # ============================================================ exit / proc
    def api_ExitProcess(self, entry: FakeEntry, a: List[int]) -> int:
        raise StopEmulation("exit", "ExitProcess", a[0] if a else 0)

    def api_TerminateProcess(self, entry: FakeEntry, a: List[int]) -> int:
        raise StopEmulation("exit", "TerminateProcess", a[1] if len(a) > 1 else 0)

    def api_ExitThread(self, entry: FakeEntry, a: List[int]) -> int:
        raise StopEmulation("exit", "ExitThread", a[0] if a else 0)

    def api_TerminateThread(self, entry: FakeEntry, a: List[int]) -> int:
        raise StopEmulation("exit", "TerminateThread", a[1] if len(a) > 1 else 0)

    def api_GetCurrentProcess(self, entry: FakeEntry, a: List[int]) -> int:
        return 0xFFFFFFFF if self.bits == 32 else 0xFFFFFFFFFFFFFFFF

    def api_GetCurrentProcessId(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x1234

    def api_GetCurrentThread(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x1004

    def api_GetCurrentThreadId(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x5678

    def api_CloseHandle(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_WaitForSingleObject(self, entry: FakeEntry, a: List[int]) -> int:
        return 0  # WAIT_OBJECT_0

    api_WaitForMultipleObjects = lambda self, e, a: 0

    def api_GetExitCodeProcess(self, entry: FakeEntry, a: List[int]) -> int:
        if len(a) >= 2 and a[1]:
            self.write_u32(a[1], 0)
        return 1

    def api_CreateThread(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x1100

    def api_OpenProcess(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x1104

    def api_GetPriorityClass(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x20

    def api_SetPriorityClass(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    # ========================================================== anti-analysis
    def api_IsDebuggerPresent(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_CheckRemoteDebuggerPresent(self, entry: FakeEntry, a: List[int]) -> int:
        if len(a) >= 2 and a[1]:
            self.write_u32(a[1], 0)
        return 1

    def api_OutputDebugStringA(self, entry: FakeEntry, a: List[int]) -> int:
        if a:
            self._log(f"stub OutputDebugString: {self.read_cstr(a[0], 200)!r}")
        return 0

    api_OutputDebugStringW = api_OutputDebugStringA

    def api_NtQueryInformationProcess(self, entry: FakeEntry, a: List[int]) -> int:
        # (ProcessHandle, ProcessInformationClass, Buffer, BufferLength, ReturnLength)
        _h, cls, buf, buflen, ret_len = (a + [0] * 5)[:5]
        written = 0
        if buf and buflen:
            size = min(buflen, 0x1000)
            self.write(buf, b"\x00" * size)
            written = size
            if cls == 0x00:      # ProcessBasicInformation
                # ExitStatus, PebBaseAddress, AffinityMask, BasePriority,
                # UniqueProcessId, InheritedFromUniqueProcessId
                if self.ptr == 8:
                    raw = struct.pack("<I", 0) + b"\x00" * 4
                    raw += struct.pack("<QQI", self.peb or 0,
                                       0xFFFFFFFFFFFFFFFF, 8)
                    raw += struct.pack("<QQ", 0x1234, 0x5678)
                else:
                    raw = struct.pack("<IIIIII", 0, self.peb or 0,
                                      0xFFFFFFFF, 8, 0x1234, 0x5678)
                self.write(buf, raw[:size])
                written = min(len(raw), size)
            elif cls in (0x07, 0x1E):   # ProcessDebugPort / DebugObjectHandle
                self.write(buf, b"\x00" * self.ptr)
                written = self.ptr
            elif cls == 0x1F:           # ProcessDebugFlags (1 = not debugged)
                self.write_u32(buf, 1)
                written = 4
            elif cls == 0x1A:           # ProcessWow64Information
                self.write(buf, b"\x00" * self.ptr)
                written = self.ptr
            elif cls == 0x0C:           # ProcessPriorityClass
                self.write_u32(buf, 0x20)  # NORMAL_PRIORITY_CLASS
                written = 4
        if ret_len:
            self.write_u32(ret_len, written or 4)
        return 0                    # STATUS_SUCCESS

    def api_ZwQueryInformationProcess(self, entry: FakeEntry,
                                      a: List[int]) -> int:
        return self.api_NtQueryInformationProcess(entry, a)

    def api_NtQueryInformationThread(self, entry: FakeEntry,
                                     a: List[int]) -> int:
        _h, cls, buf, buflen, ret_len = (a + [0] * 5)[:5]
        if buf and buflen:
            self.write(buf, b"\x00" * min(buflen, 0x400))
        if ret_len:
            self.write_u32(ret_len, 4)
        return 0

    def api_NtSetInformationThread(self, entry: FakeEntry, a: List[int]) -> int:
        # ThreadHideFromDebugger and friends: accept silently, keep emulating.
        try:
            cls = a[1] if len(a) > 1 else 0
            self._log(f"stub NtSetInformationThread class=0x{cls:x} "
                      "(accepted, no debugger attached)")
        except Exception:
            pass
        return 0

    def api_ZwSetInformationThread(self, entry: FakeEntry,
                                   a: List[int]) -> int:
        return self.api_NtSetInformationThread(entry, a)

    def api_NtQuerySystemInformation(self, entry: FakeEntry,
                                     a: List[int]) -> int:
        cls, buf, buflen, ret_len = (a + [0] * 4)[:4]
        written = 0
        if buf and buflen:
            size = min(buflen, 0x1000)
            self.write(buf, b"\x00" * size)
            written = size
            if cls == 0x23:   # SystemKernelDebuggerInformation
                # {BOOLEAN KernelDebuggerEnabled; BOOLEAN KernelDebuggerNotPresent}
                self.write(buf, b"\x00\x00")
                written = 2
            elif cls == 0x00:  # SystemBasicInformation
                if self.bits == 64:
                    raw = struct.pack("<I", 0) + b"\x00" * 0x50
                else:
                    raw = struct.pack("<I", 0) + b"\x00" * 0x38
                self.write(buf, raw[:size])
                written = min(len(raw), size)
        if ret_len:
            self.write_u32(ret_len, written)
        return 0

    def api_ZwQuerySystemInformation(self, entry: FakeEntry,
                                     a: List[int]) -> int:
        return self.api_NtQuerySystemInformation(entry, a)

    def api_NtClose(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_GetThreadId(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x5678

    def api_GetThreadContext(self, entry: FakeEntry, a: List[int]) -> int:
        _h, ctx = (a + [0, 0])[:2]
        if not ctx:
            return 0
        if self.bits == 64:
            size = 0x4D0
            raw = bytearray(b"\x00" * size)
            struct.pack_into("<I", raw, 0x30, 0x0010001F)  # CONTEXT_FULL-ish
            struct.pack_into("<I", raw, 0x44, 0x0202)      # EFlags
            for i in range(8):                              # Dr0..Dr7 = 0
                struct.pack_into("<Q", raw, 0x48 + i * 8, 0)
            sp = self.uc.reg_read(x86.UC_X86_REG_RSP)
            ret = self.read_ptr(sp)
            struct.pack_into("<Q", raw, 0x98, sp + self.ptr)   # Rsp
            struct.pack_into("<Q", raw, 0xF8, ret)             # Rip
        else:
            size = 0x2CC
            raw = bytearray(b"\x00" * size)
            struct.pack_into("<I", raw, 0x00, 0x00010007)  # CONTEXT_FULL
            struct.pack_into("<I", raw, 0xC0, 0x0202)      # EFlags
            for i in range(8):
                struct.pack_into("<I", raw, 0x04 + i * 4, 0)
            sp = self.uc.reg_read(x86.UC_X86_REG_ESP)
            ret = self.read_u32(sp)
            struct.pack_into("<I", raw, 0xC4, sp + self.ptr)   # Esp
            struct.pack_into("<I", raw, 0xB8, ret)             # Eip
        self.write(ctx, bytes(raw))
        return 1

    def api_Wow64GetThreadContext(self, entry: FakeEntry, a: List[int]) -> int:
        return self.api_GetThreadContext(entry, a)

    def api_SetThreadContext(self, entry: FakeEntry, a: List[int]) -> int:
        # Software breakpoints / hardware breakpoint anti-debug checks: accept
        # the write and keep going; a real debugger would be the only thing
        # that notices the DR registers changing.
        return 1

    def api_DbgBreakPoint(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_SetUnhandledExceptionFilter(self, entry: FakeEntry, a: List[int]) -> int:
        prev = self.unhandled_filter
        handler = a[0] if a else 0
        self.unhandled_filter = handler
        self.record_exception_registration("unhandled-exception-filter",
                                           handler, previous=prev)
        return prev

    def api_UnhandledExceptionFilter(self, entry: FakeEntry, a: List[int]) -> int:
        self.record_exception_registration(
            "UnhandledExceptionFilter-call", a[0] if a else 0)
        return 1                       # EXCEPTION_CONTINUE_SEARCH

    def api_SetUnhandledExceptionFilterEx(self, entry: FakeEntry,
                                          a: List[int]) -> int:  # pragma: no cover
        return self.api_SetUnhandledExceptionFilter(entry, a)

    def api_AddVectoredExceptionHandler(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0, 0])[:2]
        first, handler = a
        if handler:
            self.vectored_handlers.append(handler)
            if first:
                self.vectored_handlers.sort(key=lambda h: 0 if h == handler else 1)
        self._next_veh_handle += 1
        handle = self._next_veh_handle
        self._veh_handles[handle] = handler
        self.record_exception_registration(
            "veh", handler, first=bool(first), handle=handle)
        return handle

    def api_RtlAddVectoredExceptionHandler(self, entry: FakeEntry,
                                           a: List[int]) -> int:
        return self.api_AddVectoredExceptionHandler(entry, a)

    def api_RemoveVectoredExceptionHandler(self, entry: FakeEntry,
                                           a: List[int]) -> int:
        handle = a[0] if a else 0
        handler = self._veh_handles.pop(handle, 0)
        if handler:
            try:
                self.vectored_handlers.remove(handler)
            except ValueError:
                pass
        self.record_exception_registration(
            "veh-remove", handler, handle=handle)
        return 1

    def api_RtlRemoveVectoredExceptionHandler(self, entry: FakeEntry,
                                              a: List[int]) -> int:
        return self.api_RemoveVectoredExceptionHandler(entry, a)

    def api_AddVectoredContinueHandler(self, entry: FakeEntry,
                                       a: List[int]) -> int:
        a = (a + [0, 0])[:2]
        if a[1]:
            self.continue_handlers.append(a[1])
        self._next_veh_handle += 1
        handler = a[1]
        self.record_exception_registration(
            "veh-continue", handler, first=bool(a[0]),
            handle=self._next_veh_handle)
        return self._next_veh_handle

    def api_RtlAddVectoredContinueHandler(self, entry: FakeEntry,
                                          a: List[int]) -> int:
        return self.api_AddVectoredContinueHandler(entry, a)

    def api_RemoveVectoredContinueHandler(self, entry: FakeEntry,
                                          a: List[int]) -> int:
        if a and a[0] in self.continue_handlers:
            self.continue_handlers.remove(a[0])
        return 1

    # ---- debugger attach APIs: always fail (no debugger present in emulation)
    def api_DebugActiveProcess(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_DebugActiveProcessStop(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_DebugBreak(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api_DbgUiRemoteBreakin = api_DebugBreak
    api_DebugBreakProcess = api_DebugBreak

    def api_WaitForDebugEvent(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api_ContinueDebugEvent = api_WaitForDebugEvent

    def api_IsDebuggerPresentEx(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    # ======================================================== benign metadata
    def api_Sleep(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api_SleepEx = lambda self, e, a: 0

    def api_GetTickCount(self, entry: FakeEntry, a: List[int]) -> int:
        # monotonic: protectors sample this twice and reject constant values
        self._tick = (self._tick + 0x10) & 0xFFFFFFFF
        return self._tick

    def api_GetTickCount64(self, entry: FakeEntry, a: List[int]) -> int:
        self._tick += 0x10
        return self._tick & 0xFFFFFFFFFFFFFFFF

    def api_QueryPerformanceCounter(self, entry: FakeEntry, a: List[int]) -> int:
        self._qpc += 0x2710
        if a:
            self.write_ptr(a[0], self._qpc)
        return 1

    def api_QueryPerformanceFrequency(self, entry: FakeEntry, a: List[int]) -> int:
        if a:
            self.write_ptr(a[0], 10000000)
        return 1

    def api_GetLastError(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_SetLastError(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_GetVersion(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x0A280105

    def _write_version_info(self, buf: int) -> bool:
        if not buf:
            return False
        size = self.bits // 8
        raw = struct.pack("<I", 284) + struct.pack("<IIII", 10, 0, 19045, 2)
        raw += b"\x00" * 128
        raw += struct.pack("<H", 2)
        self.write(buf, raw[:284])
        return True

    def api_GetVersionExA(self, entry: FakeEntry, a: List[int]) -> int:
        return 1 if self._write_version_info(a[0] if a else 0) else 0

    api_GetVersionExW = api_GetVersionExA

    def api_GetSystemInfo(self, entry: FakeEntry, a: List[int]) -> int:
        buf = a[0] if a else 0
        if not buf:
            return 0
        if self.bits == 64:
            raw = struct.pack("<HHIIQQIIIIHH", 9, 0, PAGE_SIZE, 0x10000,
                              0x1000000000000, 0x00007FFFFFFEFFFF if False else 0x7FFFFFFEFFFF,
                              1, 1, 0x8664, 1, 6, 0x3F08)
        else:
            raw = struct.pack("<HHIIIIIIIIHH", 0, 0, PAGE_SIZE, 0x10000,
                              0x10000, 0x7FFEFFFF, 1, 1, 0x586, 1, 6, 0x3F08)
        self.write(buf, raw)
        return 0

    api_GetNativeSystemInfo = api_GetSystemInfo

    def api_GetSystemTimeAsFileTime(self, entry: FakeEntry, a: List[int]) -> int:
        if a:
            self.write(a[0], struct.pack("<II", 0xE0000000, 0x01D90000))
        return 0

    def api_GetSystemTime(self, entry: FakeEntry, a: List[int]) -> int:
        return self.api_GetSystemTimeAsFileTime(entry, a)

    api_GetLocalTime = api_GetSystemTime

    def api_IsProcessorFeaturePresent(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_SetErrorMode(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_GetACP(self, entry: FakeEntry, a: List[int]) -> int:
        return 65001

    def api_GetOEMCP(self, entry: FakeEntry, a: List[int]) -> int:
        return 437

    def api_GetCPInfo(self, entry: FakeEntry, a: List[int]) -> int:
        if len(a) >= 2 and a[1]:
            self.write(a[1], struct.pack("<IBB", 65001, 1, 0) + b"\x00" * 8)
        return 1

    def api_MultiByteToWideChar(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 6)[:6]
        _cp, _flags, src, src_len, dst, dst_len = a
        if not src:
            return 0
        if src_len < 0:
            text = self.read_cstr(src, 0x1000)
        else:
            text = self.read(src, max(0, src_len)).decode("latin-1", "replace")
        out = text.encode("utf-16-le")
        if dst_len and dst:
            self.write(dst, out[:dst_len * 2] + b"\x00\x00")
        return len(text) + 1

    def api_WideCharToMultiByte(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 8)[:8]
        _cp, _flags, src, src_len, dst, dst_len, _df, _df2 = a
        if not src:
            return 0
        if src_len < 0:
            text = self.read_wstr(src, 0x1000)
        else:
            raw = self.read(src, max(0, src_len) * 2)
            text = raw.decode("utf-16-le", "replace")
        out = text.encode("latin-1", "replace")
        if dst_len and dst:
            self.write(dst, out[:dst_len] + b"\x00")
        return len(text) + 1

    def _write_dir(self, a: List[int], path: str) -> int:
        if len(a) >= 2 and a[0]:
            self.write(a[0], path.encode("latin-1", "replace") + b"\x00")
        return len(path)

    def api_GetSystemDirectoryA(self, entry: FakeEntry, a: List[int]) -> int:
        return self._write_dir(a, "C:\\Windows\\System32")

    api_GetSystemDirectoryW = api_GetSystemDirectoryA

    def api_GetWindowsDirectoryA(self, entry: FakeEntry, a: List[int]) -> int:
        return self._write_dir(a, "C:\\Windows")

    api_GetWindowsDirectoryW = api_GetWindowsDirectoryA

    def api_GetTempPathA(self, entry: FakeEntry, a: List[int]) -> int:
        return self._write_dir(a, "C:\\Users\\revdec\\AppData\\Local\\Temp\\")

    def api_GetCurrentDirectoryA(self, entry: FakeEntry, a: List[int]) -> int:
        return self._write_dir(a, "C:\\revdec")

    def api_GetComputerNameA(self, entry: FakeEntry, a: List[int]) -> int:
        return self._write_dir(a, "REVDEC")

    api_GetUserNameA = api_GetComputerNameA

    def api_GetCommandLineA(self, entry: FakeEntry, a: List[int]) -> int:
        if self._command_line is None:
            buf = self.scratch(64)
            self.write(buf, b"sample.exe\x00")
            self._command_line = buf
        return self._command_line

    api_GetCommandLineW = api_GetCommandLineA

    def api_GetEnvironmentStringsW(self, entry: FakeEntry, a: List[int]) -> int:
        buf = self.scratch(64)
        self.write(buf, b"\x00\x00\x00\x00")
        return buf

    api_GetEnvironmentStringsA = api_GetEnvironmentStringsW
    api_FreeEnvironmentStringsW = lambda self, e, a: 1
    api_FreeEnvironmentStringsA = lambda self, e, a: 1

    def api_GetStartupInfoA(self, entry: FakeEntry, a: List[int]) -> int:
        if a and a[0]:
            self.write(a[0], b"\x00" * 104)
        return 0

    api_GetStartupInfoW = api_GetStartupInfoA

    def api_GetStdHandle(self, entry: FakeEntry, a: List[int]) -> int:
        which = a[0] if a else 0
        return {-10: 0x100, -11: 0x104, -12: 0x108}.get(which, 0x100)

    def api_SetStdHandle(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_GetFileType(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_GetConsoleMode(self, entry: FakeEntry, a: List[int]) -> int:
        if len(a) >= 2 and a[1]:
            self.write_u32(a[1], 3)
        return 1

    def api_SetConsoleMode(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_AllocConsole(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_GetConsoleCP(self, entry: FakeEntry, a: List[int]) -> int:
        return 65001

    api_GetConsoleOutputCP = api_GetConsoleCP

    def api_CreateFileA(self, entry: FakeEntry, a: List[int]) -> int:
        return 0xFFFFFFFF if self.bits == 32 else 0xFFFFFFFFFFFFFFFF

    api_CreateFileW = api_CreateFileA
    api_CreateFile2 = api_CreateFileA

    def api_ReadFile(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        _h, _buf, n, read_ptr, _ov = a
        if read_ptr:
            self.write_u32(read_ptr, 0)
        return 0

    def api_WriteFile(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        _h, _buf, n, written_ptr, _ov = a
        if written_ptr:
            self.write_u32(written_ptr, n)
        return 1

    api_WriteFileEx = api_WriteFile
    api_ReadFileEx = api_ReadFile

    def api_GetFileSize(self, entry: FakeEntry, a: List[int]) -> int:
        if len(a) >= 2 and a[1]:
            self.write_u32(a[1], 0)
        return 0

    def api_SetFilePointer(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api_SetFilePointerEx = api_SetFilePointer

    def api_GetFileAttributesA(self, entry: FakeEntry, a: List[int]) -> int:
        return 0xFFFFFFFF

    api_GetFileAttributesW = api_GetFileAttributesA

    def api_DeleteFileA(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    api_DeleteFileW = api_DeleteFileA

    def api_AreFileApisANSI(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_IsBadReadPtr(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api_IsBadWritePtr = api_IsBadReadPtr
    api_IsBadCodePtr = api_IsBadReadPtr

    def api_GetFullPathNameA(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 4)[:4]
        if a[0]:
            name = self.read_cstr(a[0], 260)
            if len(a) > 2 and a[2]:
                self.write(a[2], name.encode("latin-1", "replace") + b"\x00")
            return len(name)
        return 0

    def api_GlobalMemoryStatus(self, entry: FakeEntry, a: List[int]) -> int:
        if a and a[0]:
            self.write(a[0], struct.pack("<IIIIIIII", 64, 64, 0x7FFFFFFF,
                                        0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF,
                                        0x7FFFFFFF, 0x7FFFFFFF))
        return 0

    def api_GlobalMemoryStatusEx(self, entry: FakeEntry, a: List[int]) -> int:
        if a and a[0]:
            self.write(a[0], struct.pack("<IIQQQQQ", 64, 0, 0x7FFFFFFF000,
                                        0x7FFFFFFF000, 0x7FFFFFFF000,
                                        0x7FFFFFFF000, 0x7FFFFFFF000))
        return 1

    def api_GetProcessAffinityMask(self, entry: FakeEntry, a: List[int]) -> int:
        if len(a) >= 3:
            if a[1]:
                self.write_ptr(a[1], 1)
            if a[2]:
                self.write_ptr(a[2], 1)
        return 1

    def api_SetProcessAffinityMask(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_SetThreadExecutionState(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x80000000

    def api_GetSystemMetrics(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_GetSystemTimes(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_GetProcessTimes(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    api_GetThreadTimes = api_GetProcessTimes

    def api_GetConsoleWindow(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x1300

    def api_GetTempFileNameA(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_CreateMutexA(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x1400

    def api_ReleaseMutex(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_InitializeCriticalSection(self, entry: FakeEntry, a: List[int]) -> int:
        if a and a[0]:
            self.write(a[0], b"\x00" * 40)
        return 0

    api_InitializeCriticalSectionAndSpinCount = api_InitializeCriticalSection

    def api_EnterCriticalSection(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api_LeaveCriticalSection = api_EnterCriticalSection
    api_DeleteCriticalSection = api_EnterCriticalSection

    def api_CryptAcquireContextA(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api_CryptReleaseContext = lambda self, e, a: 1

    def api_GetStringTypeW(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api_GetStringTypeA = api_GetStringTypeW

    def api_RtlCaptureContext(self, entry: FakeEntry, a: List[int]) -> int:
        ctx = a[0] if a else 0
        if ctx and self.bits == 64:
            self.write_context_from_machine(ctx)
        elif ctx:
            self.write(ctx, b"\x00" * 0x2CC)
        return 0

    # ---- x64 table-driven exception environment (v1.3) -------------------
    def api_RtlAddFunctionTable(self, entry: FakeEntry, a: List[int]) -> int:
        """RtlAddFunctionTable(FunctionTable, EntryCount, BaseAddress)."""
        a = (a + [0, 0, 0])[:3]
        table_va, count, base = a
        base = base or self.image_base
        if not table_va or count <= 0 or count > 0x400000:
            self.record_exception_registration(
                "function-table-rejected", table_va, count=count, base=base)
            return 0
        table = {"table_va": int(table_va), "count": int(count),
                 "base": int(base), "label": "RtlAddFunctionTable"}
        self.function_tables.append(table)
        self.record_exception_registration(
            "function-table", table_va, count=count, base=base)
        return 1

    def api_RtlDeleteFunctionTable(self, entry: FakeEntry, a: List[int]) -> int:
        table_va = a[0] if a else 0
        self.function_tables = [t for t in self.function_tables
                                if t.get("table_va") != table_va]
        self.record_exception_registration("function-table-delete", table_va)
        return 1

    def api_RtlLookupFunctionEntry(self, entry: FakeEntry,
                                   a: List[int]) -> int:
        """RtlLookupFunctionEntry(ControlPc, *ImageBase, HistoryTable)."""
        a = (a + [0, 0, 0])[:3]
        pc, image_base_ptr, history = a
        found = self.lookup_function_entry(pc)
        if found is None:
            if image_base_ptr:
                self.write_ptr(image_base_ptr, 0)
            return 0
        if image_base_ptr:
            self.write_ptr(image_base_ptr, found["base"])
        if history:
            self.write(history, b"\x00" * 0x20)
        return int(found["entry_va"])

    def api_RtlVirtualUnwind(self, entry: FakeEntry, a: List[int]) -> int:
        """RtlVirtualUnwind as far as a guest handler can observe it."""
        a = (a + [0] * 8)[:8]
        (_handler_type, image_base, control_pc, function_entry_va,
         context_va, handler_data_ptr, establisher_ptr, _ctx_pointers) = a
        if self.bits != 64 or not function_entry_va or not context_va:
            return 0
        raw = self.read(function_entry_va, 12)
        if len(raw) < 12:
            return 0
        begin, end, unwind_rva = struct.unpack("<III", raw)
        base = image_base or self.image_base
        frame = {"begin": begin, "end": end, "unwind_rva": unwind_rva,
                 "unwind_va": base + unwind_rva, "base": base,
                 "entry_va": function_entry_va, "source": "RtlVirtualUnwind"}
        regs = self.context_to_regs(context_va)
        if not regs:
            return 0
        res = self.unwind_frame_regs(frame, regs, control_pc)
        if not res.get("ok"):
            if handler_data_ptr:
                self.write_ptr(handler_data_ptr, 0)
            if establisher_ptr:
                self.write_ptr(establisher_ptr, 0)
            return 0
        self.write_regs_to_context(context_va, res["regs"])
        if handler_data_ptr:
            self.write_ptr(handler_data_ptr, res.get("handler_data") or 0)
        if establisher_ptr:
            self.write_ptr(establisher_ptr, res.get("establisher_frame") or 0)
        return int(res.get("handler") or 0)

    def api_RtlUnwind(self, entry: FakeEntry, a: List[int]) -> int:
        return self.api_RtlUnwindEx(entry, a)

    def api_RtlUnwindEx(self, entry: FakeEntry, a: List[int]) -> int:
        """RtlUnwindEx/TargetIp/TargetFrame: resume at the target context."""
        a = (a + [0] * 6)[:6]
        target_frame, target_ip, _record, _retval = a[0], a[1], a[2], a[3]
        context_va = a[4]
        if context_va and self.bits == 64:
            regs = self.context_to_regs(context_va)
            if target_ip:
                regs["rip"] = target_ip
            if target_frame:
                regs["rsp"] = target_frame
            self.write_regs_to_context(context_va, regs)
            self.last_restore_context = context_va
            self.last_continue_context = context_va
            raise StopEmulation("ntcontinue", "RtlUnwindEx", 0)
        return 0

    def api_RtlRestoreContext(self, entry: FakeEntry, a: List[int]) -> int:
        context_va = a[0] if a else 0
        if context_va:
            self.last_restore_context = context_va
            self.last_continue_context = context_va
            raise StopEmulation("ntcontinue", "RtlRestoreContext", 0)
        return 0

    def api_RaiseException(self, entry: FakeEntry, a: List[int]) -> int:
        """RaiseException -> guest exception dispatch (v1.3)."""
        a = (a + [0] * 4)[:4]
        self.pending_raise = {"code": a[0], "flags": a[1], "nargs": a[2],
                              "args_ptr": a[3], "source": "RaiseException"}
        raise StopEmulation("raise-exception", "RaiseException", 0)

    def api_RtlPcToFileHeader(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0, 0])[:2]
        if a[1]:
            self.write_ptr(a[1], self.image_base)
        return self.image_base

    def api_FlushInstructionCache(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    # ==================================================== UCRT / msvcrt CRT
    def _zero_slot(self, size: int = 4, key: str = "") -> int:
        slots = getattr(self, "_data_slots", None)
        if slots is None:
            slots = self._data_slots = {}
        if key and key in slots:
            return slots[key]
        addr = self.scratch(max(size, 16))
        self.write(addr, b"\x00" * size)
        if key:
            slots[key] = addr
        return addr

    def api___p__fmode(self, entry: FakeEntry, a: List[int]) -> int:
        return self._zero_slot(4, "__fmode")

    api___p__commode = lambda self, e, a: self._zero_slot(4, "__commode")
    api___p___argc = lambda self, e, a: self._zero_slot(4, "__argc")
    api___p___argv = lambda self, e, a: self._zero_slot(self.ptr, "__argv")
    api___p___wargv = lambda self, e, a: self._zero_slot(self.ptr, "__wargv")
    api___p__environ = lambda self, e, a: self._zero_slot(self.ptr, "__environ")
    api___p__wenviron = lambda self, e, a: self._zero_slot(self.ptr, "__wenviron")
    api___p__acmdln = lambda self, e, a: self._zero_slot(self.ptr, "__acmdln")

    def api___acrt_iob_func(self, entry: FakeEntry, a: List[int]) -> int:
        idx = a[0] if a else 0
        base = self._zero_slot(0x100, "__iob")
        return base + (idx & 0xFFFF) * 0x100

    def api_TlsAlloc(self, entry: FakeEntry, a: List[int]) -> int:
        return 0x40 + (self._calls_counter() % 8)

    def _calls_counter(self) -> int:
        return len(self.calls)

    def api_TlsFree(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    def api_TlsGetValue(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_TlsSetValue(self, entry: FakeEntry, a: List[int]) -> int:
        return 1

    api_FlsAlloc = api_TlsAlloc
    api_FlsFree = api_TlsFree
    api_FlsGetValue = api_TlsGetValue
    api_FlsSetValue = api_TlsSetValue

    def api_InitializeSListHead(self, entry: FakeEntry, a: List[int]) -> int:
        if a and a[0]:
            self.write(a[0], b"\x00" * self.ptr)
        return 0

    # ---- exit paths: these never return, so stop emulation cleanly
    def api_exit(self, entry: FakeEntry, a: List[int]) -> int:
        raise StopEmulation("exit", "exit", a[0] if a else 0)

    api__exit = api_exit
    api_quick_exit = api_exit
    api_RtlExitUserProcess = api_exit
    api_RtlExitUserThread = api_exit

    def api_abort(self, entry: FakeEntry, a: List[int]) -> int:
        raise StopEmulation("exit", "abort", 3)

    def api__cexit(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api__c_exit = api__cexit

    def api__initterm(self, entry: FakeEntry, a: List[int]) -> int:
        # Skipping CRT initialiser tables is harmless for unpacking: the stub
        # only needs the code pages, not a working C runtime.
        return 0

    api__initterm_e = api__initterm

    def api__crt_atexit(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api__crt_at_quick_exit = api__crt_atexit
    api_atexit = api__crt_atexit
    api__register_onexit_function = api__crt_atexit

    def api__set_app_type(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api__set_invalid_parameter_handler = api__set_app_type
    api__get_invalid_parameter_handler = lambda self, e, a: 0
    api__fpreset = lambda self, e, a: 0
    api__configure_narrow_argv = api__set_app_type
    api__initialize_narrow_environment = lambda self, e, a: 0
    api__configthreadlocale = api__set_app_type
    api__seh_filter_exe = api__set_app_type
    api__set_new_mode = api__set_app_type
    api__setmode = api__set_app_type

    # ---- heap (malloc etc): real guest allocations so callers can write
    def api_malloc(self, entry: FakeEntry, a: List[int]) -> int:
        return self._alloc(max(a[0] if a else 0, 1), PAGE_READWRITE, tag="malloc")

    def api_calloc(self, entry: FakeEntry, a: List[int]) -> int:
        count = a[0] if a else 1
        size = a[1] if len(a) > 1 else 1
        return self._alloc(max(count * size, 1), PAGE_READWRITE, tag="calloc")

    def api_realloc(self, entry: FakeEntry, a: List[int]) -> int:
        size = a[1] if len(a) > 1 else 0x100
        return self._alloc(max(size, 1), PAGE_READWRITE, tag="realloc")

    def api_free(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    api__malloc_base = api_malloc
    api__calloc_base = api_calloc
    api__realloc_base = api_realloc
    api__free_base = api_free
    api__recalloc = lambda self, e, a: self._alloc(max((a[0] if a else 0) * (a[1] if len(a) > 1 else 1), 1), PAGE_READWRITE, tag="recalloc")
    api__msize = lambda self, e, a: 0x1000

    # ---- stdio (output is discarded; we only care about control flow)
    def api_puts(self, entry: FakeEntry, a: List[int]) -> int:
        text = self.read_cstr(a[0], 4096) if a else ""
        if text:
            self._log(f"stub stdout: {text[:200]!r}")
        return 1

    api_putchar = lambda self, e, a: 1
    api_printf = lambda self, e, a: 0
    api_fprintf = lambda self, e, a: 0
    api_vfprintf = lambda self, e, a: 0
    api_sprintf = lambda self, e, a: 0
    api_snprintf = lambda self, e, a: 0
    api_fputs = lambda self, e, a: 1
    api_fputc = api_fputs
    api_fwrite = lambda self, e, a: (a[2] if len(a) > 2 else 0)
    api_fread = lambda self, e, a: 0
    api_fflush = lambda self, e, a: 0
    api_setvbuf = lambda self, e, a: 0
    api_setbuf = lambda self, e, a: 0
    api_fclose = lambda self, e, a: 0
    api_fopen = lambda self, e, a: 0
    api_fopen_s = lambda self, e, a: 0
    api_freopen = lambda self, e, a: 0
    api___stdio_common_vfprintf = lambda self, e, a: 0
    api___stdio_common_vsprintf = lambda self, e, a: 0
    api___stdio_common_vsnprintf = lambda self, e, a: 0

    api_GetEnvironmentVariableA = lambda self, e, a: 0
    api_GetEnvironmentVariableW = lambda self, e, a: 0
    api_ExpandEnvironmentStringsA = lambda self, e, a: 0
    api_lstrlenA = lambda self, e, a: len(self.read_cstr(a[0], 0x10000)) if a else 0
    api_lstrlenW = lambda self, e, a: len(self.read_wstr(a[0], 0x10000)) if a else 0
    api_lstrcpyA = api_strcpy
    api_lstrcmpA = api_strcmp
    api_lstrcmpiA = api_strcmp

    # -------------------------------------------------------------- fallback
    def api_generic(self, entry: FakeEntry, a: List[int]) -> int:
        key = f"{entry.module}!{entry.name}".lstrip("!")
        self.unimplemented[key] = self.unimplemented.get(key, 0) + 1
        return 0

    # ===================================================================
    # v1.2 hardening: synthetic PE module images
    # ===================================================================
    def _module_names(self) -> Dict[str, List[str]]:
        cache = getattr(self, "_names_by_module_cache", None)
        if cache is not None:
            return cache
        cache = {}
        for name in ARGC:
            cache.setdefault(_module_for_name(name).lower(), []).append(name)
        for name in X64_SYSCALLS.values():
            if not name.endswith("_"):
                cache.setdefault("ntdll.dll", [])
                if name not in cache["ntdll.dll"]:
                    cache["ntdll.dll"].append(name)
                    alias = "Zw" + name[2:]
                    cache["ntdll.dll"].append(alias)
        self._names_by_module_cache = cache
        return cache

    def provision_module(self, name: str, names: Optional[List[str]] = None,
                         base: int = 0) -> Optional[Dict[str, Any]]:
        """Create (or extend) a synthetic PE image exporting ``names``.

        Protectors that resolve imports by walking the PEB->Ldr module list and
        parsing each module's export directory can only succeed if those modules
        look like real PE images: valid DOS/NT/optional headers, an export
        directory, and name/ordinal/function tables whose RVAs resolve to our
        fake API pages (or to ``syscall`` stubs for ntdll).  We therefore build
        tiny read-only PE images for the modules a stub is likely to walk.
        """
        key = (name or "unknown.dll").strip().lower()
        if not key:
            return None
        mod = self.modules.get(key)
        if mod is None:
            if base:
                mod_base = base
            else:
                if len(self.modules) >= SYNTH_MODULE_MAX:
                    return None
                mod_base = SYNTH_MODULE_BASE + self._module_next * SYNTH_MODULE_STRIDE
                self._module_next += 1
            mod = {"name": name, "base": mod_base, "size": SYNTH_MODULE_SIZE,
                   "exports": {}, "kind": "synthetic", "built": False}
            self.modules[key] = mod
            self.module_bases[mod_base] = name
            self.handle_names[mod_base] = name
        wanted = list(names or [])
        wanted.extend(self._module_names().get(key, []))
        wanted.extend(_UNIVERSAL_EXPORTS)
        dirty = False
        for api_name in wanted:
            if not api_name:
                continue
            if api_name in mod["exports"]:
                continue
            target = self._export_target(name, api_name)
            if not target:
                continue
            mod["exports"][api_name] = target
            dirty = True
        if dirty or not mod["built"]:
            if not self._write_module_image(mod):
                return None
            mod["built"] = True
        return mod

    def register_image_module(self, name: str, base: int, size: int) -> None:
        """Register an already-mapped image (the main EXE) in the module list."""
        key = (name or "image.exe").strip().lower()
        if not key or not base:
            return
        if key in self.modules:
            return
        self.modules[key] = {"name": name, "base": base, "size": size,
                             "exports": {}, "kind": "image", "built": True}
        self.module_bases[base] = name
        self.handle_names[base] = name

    def provision_modules(self, import_map: Dict[str, List[Tuple[str, Optional[int]]]]
                          ) -> None:
        """Provision one synthetic module per imported DLL + the core modules.

        Core modules (kernel32/ntdll) are provisioned *first*: a protector that
        calls LoadLibraryA("ntdll.dll") must get a real export table back, and a
        module-count limit must never starve it.
        """
        self.provision_core_modules()
        for module, entries in (import_map or {}).items():
            names = [n for n, _ord in entries if n]
            self.provision_module(module, names)

    def provision_core_modules(self) -> None:
        if getattr(self, "_core_provisioned", False):
            return
        self._core_provisioned = True
        for module in ("kernel32.dll", "ntdll.dll", "user32.dll",
                       "gdi32.dll", "advapi32.dll", "shell32.dll",
                       "shlwapi.dll", "ole32.dll", "version.dll",
                       "wininet.dll", "crypt32.dll", "ws2_32.dll",
                       "psapi.dll", "oleaut32.dll", "comctl32.dll",
                       "winmm.dll", "imm32.dll", "uxtheme.dll"):
            self.provision_module(module)

    def _export_target(self, module: str, api_name: str) -> int:
        """Guest address an export should resolve to.

        Nt*/Zw* names resolve to a real ``syscall`` stub page, every other name
        to the canonical fake API page for that name.  Sharing one stub per API
        name keeps the API-page budget bounded even though every synthetic
        module exposes the universal resolver set.
        """
        ssn = _NT_NAME_TO_SSN.get(api_name)
        if ssn is None and api_name.startswith("Zw"):
            ssn = _NT_NAME_TO_SSN.get("Nt" + api_name[2:])
        if ssn is not None:
            return self._syscall_stub(ssn)
        canonical = _module_for_name(api_name)
        return self.fake_addr(canonical, api_name)

    def export_address(self, module: str, api_name: str) -> int:
        mod = self.modules.get((module or "").strip().lower())
        if mod is None:
            return 0
        addr = mod["exports"].get(api_name)
        if addr:
            return addr
        # case-insensitive fallback (protectors hash the table name verbatim,
        # but some normalise the case before comparing)
        low = (api_name or "").lower()
        for nm, val in mod["exports"].items():
            if nm.lower() == low:
                return val
        return 0

    def _write_module_image(self, mod: Dict[str, Any]) -> bool:
        base = int(mod["base"])
        size = SYNTH_MODULE_SIZE
        data = bytearray(b"\x00" * size)
        # ---- DOS header
        data[0:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x80)
        # ---- NT headers
        off = 0x80
        data[off:off + 4] = b"PE\x00\x00"
        off += 4
        struct.pack_into("<HHIIIHH", data, off,
                         0x8664 if self.bits == 64 else 0x014C, 1, 0,
                         0, 0, 0x00F0 if self.bits == 64 else 0x00E0, 0x2022)
        opt = off + 20
        export_names = sorted(mod["exports"].items(), key=lambda kv: kv[0])
        # ---- export directory layout (all RVAs are relative to module base)
        n = len(export_names)
        dir_off = 0x1000
        names_rva = 0x1100
        funcs_rva = names_rva + max(n, 1) * 4
        ords_rva = funcs_rva + max(n, 1) * 4
        str_off = (ords_rva + max(n, 1) * 2 + 0xF) & ~0xF
        cur = str_off
        name_rvas: List[int] = []
        func_rvas: List[int] = []
        for nm, target in export_names:
            raw = nm.encode("latin-1", "replace") + b"\x00"
            if cur + len(raw) + 4 >= size:
                break
            name_rvas.append(cur)
            data[cur:cur + len(raw)] = raw
            cur += len(raw)
            rva = target - base
            if rva < 0 or rva > 0xFFFFFFFF:
                rva = 0
            func_rvas.append(rva)
        n = len(func_rvas)
        mod_rva = cur
        mod_raw = (mod["name"] or "module.dll").encode("latin-1", "replace") + b"\x00"
        data[cur:cur + len(mod_raw)] = mod_raw
        cur += len(mod_raw)
        export_size = max(cur - dir_off, 0x40)
        # export directory
        struct.pack_into("<IIHHIIIIIII", data, dir_off,
                         0, 0, 0, 0, mod_rva, 1, n, n,
                         funcs_rva, names_rva, ords_rva)
        for i, (name_rva, func_rva) in enumerate(zip(name_rvas, func_rvas)):
            struct.pack_into("<I", data, names_rva + i * 4, name_rva)
            struct.pack_into("<I", data, funcs_rva + i * 4, func_rva)
            struct.pack_into("<H", data, ords_rva + i * 2, i)
        # ---- optional header
        if self.bits == 64:
            struct.pack_into("<H", data, opt + 0x00, 0x20B)
            struct.pack_into("<I", data, opt + 0x08, export_size)   # init data
            struct.pack_into("<Q", data, opt + 0x18, base)          # ImageBase
            struct.pack_into("<I", data, opt + 0x38, size)          # SizeOfImage
            struct.pack_into("<I", data, opt + 0x3C, 0x200)         # headers
            struct.pack_into("<HH", data, opt + 0x28, 10, 0)
            struct.pack_into("<HH", data, opt + 0x30, 6, 0)
            struct.pack_into("<HH", data, opt + 0x44, 3, 0)
            struct.pack_into("<QQQQ", data, opt + 0x48,
                             0x100000, 0x1000, 0x100000, 0x1000)
            struct.pack_into("<I", data, opt + 0x6C, 16)
            struct.pack_into("<II", data, opt + 0x70, dir_off, export_size)
            struct.pack_into("<II", data, opt + 0x20, 0x1000, 0x200)
            sect = opt + 0x00F0
        else:
            struct.pack_into("<H", data, opt + 0x00, 0x10B)
            struct.pack_into("<I", data, opt + 0x08, export_size)
            struct.pack_into("<I", data, opt + 0x1C, base)          # ImageBase
            struct.pack_into("<I", data, opt + 0x38, size)
            struct.pack_into("<I", data, opt + 0x3C, 0x200)
            struct.pack_into("<HH", data, opt + 0x28, 10, 0)
            struct.pack_into("<HH", data, opt + 0x30, 6, 0)
            struct.pack_into("<HH", data, opt + 0x44, 3, 0)
            struct.pack_into("<IIII", data, opt + 0x48,
                             0x100000, 0x1000, 0x100000, 0x1000)
            struct.pack_into("<I", data, opt + 0x5C, 16)
            struct.pack_into("<II", data, opt + 0x60, dir_off, export_size)
            struct.pack_into("<II", data, opt + 0x20, 0x1000, 0x200)
            sect = opt + 0x00E0
        # ---- section header ".edata"
        data[sect:sect + 8] = b".edata\x00\x00"
        struct.pack_into("<IIII", data, sect + 8, export_size, dir_off,
                         (export_size + 0x1FF) & ~0x1FF, 0x200)
        struct.pack_into("<I", data, sect + 36, 0x40000040)
        # ---- map + copy
        try:
            self.uc.mem_read(base, 1)
            mapped = True
        except Exception:
            mapped = False
        if not mapped:
            try:
                self.uc.mem_map(base, size)
                self._register_region(base, size, "r--")
            except Exception:
                return False
        try:
            self.uc.mem_write(base, bytes(data))
        except Exception:
            return False
        mod["exports"] = dict(mod["exports"])
        mod["image_size"] = export_size
        return True

    # ===================================================================
    # v1.2 hardening: direct system call support
    # ===================================================================
    def _syscall_stub(self, ssn: int) -> int:
        """Return a page address holding ``mov eax, ssn; syscall/int 2e; ret``."""
        ssn &= 0xFFFFFFFF
        addr = self._syscall_stubs.get(ssn)
        if addr:
            return addr
        per_page = PAGE_SIZE // SYSCALL_STUB_SLOT
        index = self._syscall_stub_next
        if index >= per_page * 64:      # 64 pages = 4096 stubs
            return 0
        page = SYSCALL_STUB_BASE + (index // per_page) * PAGE_SIZE
        if page not in self._syscall_stub_pages:
            try:
                self.uc.mem_read(page, 1)
            except Exception:
                self.map_region(page, PAGE_SIZE, "r-x")
            self._syscall_stub_pages.add(page)
        addr = page + (index % per_page) * SYSCALL_STUB_SLOT
        if self.bits == 64:
            code = b"\xb8" + struct.pack("<I", ssn) + b"\x0f\x05\xc3"
        else:
            code = b"\xb8" + struct.pack("<I", ssn) + b"\xcd\x2e\xc3"
        self.write(addr, code)
        self._syscall_stubs[ssn] = addr
        self._syscall_stub_next += 1
        return addr

    def _syscall_args(self) -> List[int]:
        """Read the syscall arguments from the guest registers / stack."""
        if self.bits == 64:
            try:
                regs = [x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX,
                        x86.UC_X86_REG_R8, x86.UC_X86_REG_R9]
                vals = [self.uc.reg_read(r) for r in regs]
                sp = self.uc.reg_read(x86.UC_X86_REG_RSP)
            except Exception:
                return []
            for i in range(8):
                vals.append(self.read_ptr(sp + 0x28 + i * 8))
            return vals
        try:
            sp = self.uc.reg_read(x86.UC_X86_REG_ESP)
        except Exception:
            return []
        # int 2e / sysenter stub: [esp] = return address, args follow
        return [self.read_u32(sp + 4 + i * 4) for i in range(12)]

    def syscall_dispatch(self, ssn: int) -> int:
        """Handle one direct system call and return the NTSTATUS for RAX."""
        ssn &= 0xFFFFFFFF
        name = X64_SYSCALLS.get(ssn, "")
        if not name:
            name = f"UnknownSyscall_0x{ssn:x}"
            self.syscall_unknown[ssn] = self.syscall_unknown.get(ssn, 0) + 1
        self.syscall_total += 1
        self.syscall_counts[name] = self.syscall_counts.get(name, 0) + 1
        args = self._syscall_args()
        ret = 0
        call = FakeEntry(addr=0, module="ntdll.dll", name=name, ordinal=None)
        handler = getattr(self, "api_" + name, None) if not name.startswith(
            "UnknownSyscall") else None
        if handler is not None:
            try:
                ret = handler(call, args) or 0
            except StopEmulation:
                raise
            except Exception as exc:
                self._log(f"syscall handler {name} raised "
                          f"{type(exc).__name__}: {exc}")
                ret = 0
        else:
            ret = self._syscall_default(name, args)
        ret &= 0xFFFFFFFF
        if len(self.syscalls) < 4000:
            self.syscalls.append({"nr": ssn, "name": name,
                                  "args": [hex(int(v)) for v in args[:8]],
                                  "ret": hex(ret)})
        self._event("syscall", name=name, nr=ssn)
        return ret

    def _syscall_default(self, name: str, args: List[int]) -> int:
        """Clean-environment fallback for a syscall we do not model."""
        n = name.lower()
        if "terminate" in n:
            raise StopEmulation("exit", name, 0)
        if "delay" in n or "wait" in n or "yield" in n or "alert" in n:
            return 0
        return 0

    def syscalls_summary(self) -> Dict[str, Any]:
        unknown = {hex(k): v for k, v in sorted(self.syscall_unknown.items())}
        return {
            "total": self.syscall_total,
            "by_name": dict(sorted(self.syscall_counts.items(),
                                   key=lambda kv: -kv[1])),
            "unknown": unknown,
            "calls": list(self.syscalls[-200:]),
        }

    # ---- individual Nt*/syscall implementations -------------------------
    def _write_status_ptr(self, ptr: int, value: int) -> None:
        if ptr:
            self.write_u32(ptr, value)

    def api_NtFreeVirtualMemory(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 4)[:4]
        base_ptr, size_ptr = a[1], a[2]
        addr = self.read_ptr(base_ptr) if base_ptr else 0
        if addr:
            self.deallocations.append(addr)
        if base_ptr:
            self.write_ptr(base_ptr, 0)
        if size_ptr:
            self.write_ptr(size_ptr, 0)
        return 0

    def api_NtCreateThreadEx(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 11)[:11]
        handle_ptr = a[0]
        if handle_ptr:
            self.handle_next_thread = getattr(self, "handle_next_thread",
                                              0x1100) + 0x10
            self.write_ptr(handle_ptr, self.handle_next_thread)
        return 0

    def api_NtDelayExecution(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_NtQueryPerformanceCounter(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0, 0])[:2]
        self._qpc += 0x2710
        if a[0]:
            self.write_ptr(a[0], self._qpc)
        if a[1]:
            self.write_ptr(a[1], 10000000)
        return 0

    def api_NtDuplicateObject(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 7)[:7]
        if a[3]:
            self.write_ptr(a[3], 0x1500)
        return 0

    def api_NtQueryObject(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        cls, buf, length, ret_len = a[1], a[2], a[3], a[4]
        written = 0
        if buf and length:
            size = min(length, 0x1000)
            self.write(buf, b"\x00" * size)
            written = size
            if cls == 0x00:      # ObjectBasicInformation
                raw = struct.pack("<IIIIII", 1, 1, 0, 0x20, 0, 0)
                self.write(buf, raw[:size])
                written = min(len(raw), size)
            elif cls == 0x02:    # ObjectTypeInformation
                # ObjectTypeInformation: UNICODE_STRING TypeName
                text = "Process\x00".encode("utf-16-le")
                name_addr = self.scratch(len(text) + 8)
                self.write(name_addr, text)
                raw = struct.pack("<HHI", len(text), len(text) + 2, name_addr)
                self.write(buf, raw[:size])
                written = min(len(raw), size)
            if ret_len:
                self.write_u32(ret_len, written)
        return 0

    def api_NtOpenProcess(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 4)[:4]
        if a[0]:
            self.write_ptr(a[0], 0x1104)
        return 0

    def api_NtOpenThread(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 4)[:4]
        if a[0]:
            self.write_ptr(a[0], 0x1004)
        return 0

    def api_NtOpenThreadToken(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 4)[:4]
        if a[3]:
            self.write_ptr(a[3], 0x1600)
        return 0

    def api_NtOpenProcessToken(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 3)[:3]
        if a[2]:
            self.write_ptr(a[2], 0x1604)
        return 0

    def api_NtOpenThreadTokenEx(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        if a[4]:
            self.write_ptr(a[4], 0x1608)
        return 0

    def api_NtOpenProcessTokenEx(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 4)[:4]
        if a[3]:
            self.write_ptr(a[3], 0x160C)
        return 0

    def api_NtQueryInformationThread(self, entry: FakeEntry,
                                     a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        _h, cls, buf, buflen, ret_len = a
        written = 0
        if buf and buflen:
            size = min(buflen, 0x400)
            self.write(buf, b"\x00" * size)
            written = size
            if cls == 0x00 and self.bits == 64:   # ThreadBasicInformation
                raw = struct.pack("<I", 0) + b"\x00" * 4
                raw += struct.pack("<QQQQII", self.teb, 0x1234, 0x5678,
                                   1, 0x20, 0x8)
                self.write(buf, raw[:size])
                written = min(len(raw), size)
            elif cls == 0x11:                     # ThreadHideFromDebugger
                self.write_u32(buf, 0)
                written = 4
            elif cls == 0x26:                     # ThreadIsTerminated/Last
                self.write_u32(buf, 1)
                written = 4
            if ret_len:
                self.write_u32(ret_len, written)
        return 0

    def api_NtReadVirtualMemory(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        base, buf, size, read_ptr = a[1], a[2], a[3], a[4]
        data = self.read(base, min(max(size, 0), 0x200000))
        if len(data) < size:
            if read_ptr:
                self.write_ptr(read_ptr, 0)
            return 0xC0000005
        if buf:
            self.write(buf, data)
        if read_ptr:
            self.write_ptr(read_ptr, len(data))
        return 0

    def api_NtWriteVirtualMemory(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        base, buf, size, written_ptr = a[1], a[2], a[3], a[4]
        data = self.read(buf, min(max(size, 0), 0x200000))
        if not data and size:
            if written_ptr:
                self.write_ptr(written_ptr, 0)
            return 0xC0000005
        self.write(base, data)
        if written_ptr:
            self.write_ptr(written_ptr, len(data))
        return 0

    def api_NtContinue(self, entry: FakeEntry, a: List[int]) -> int:
        # NtContinue never returns: surface the CONTEXT so the exception
        # dispatcher can restore it (see emulate._run_exception_handler).
        self.last_continue_context = a[0] if a else 0
        raise StopEmulation("ntcontinue", "NtContinue", 0)

    def api_NtQuerySystemTime(self, entry: FakeEntry, a: List[int]) -> int:
        if a and a[0]:
            self._tick += 0x100
            self.write_ptr(a[0], (0x01D9000000000000 + self._tick))
        return 0

    def api_NtQueryTimerResolution(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0, 0, 0])[:3]
        for i, value in enumerate((156250, 10000, 10000)):
            if a[i]:
                self.write_u32(a[i], value)
        return 0

    def api_NtSetTimerResolution(self, entry: FakeEntry, a: List[int]) -> int:
        if len(a) > 2 and a[2]:
            self.write_u32(a[2], 10000)
        return 0

    def api_NtPowerInformation(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        _cls, inbuf, inlen, outbuf, outlen = a
        if outbuf and outlen:
            self.write(outbuf, b"\x00" * min(outlen, 0x400))
        return 0

    def api_NtYieldExecution(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_NtWaitForSingleObject(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_NtWaitForMultipleObjects(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_NtWaitForMultipleObjects32(self, entry: FakeEntry,
                                       a: List[int]) -> int:
        return 0

    def api_NtCreateEvent(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        if a[0]:
            self.write_ptr(a[0], 0x1700)
        return 0

    def api_NtOpenEvent(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 3)[:3]
        if a[0]:
            self.write_ptr(a[0], 0x1704)
        return 0

    def api_NtSetEvent(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0, 0])[:2]
        if a[1]:
            self.write_u32(a[1], 1)
        return 0

    def api_NtCreateMutant(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 4)[:4]
        if a[0]:
            self.write_ptr(a[0], 0x1708)
        return 0

    def api_NtCreateSection(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 7)[:7]
        if a[0]:
            self.write_ptr(a[0], 0x1800)
        return 0

    def api_NtMapViewOfSection(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 10)[:10]
        size_ptr = a[6] if len(a) > 6 else 0
        base_ptr = a[2] if len(a) > 2 else 0
        size = self.read_ptr(size_ptr) if size_ptr else 0x1000
        got = self._alloc(max(size, PAGE_SIZE), PAGE_READWRITE,
                          prefer=self.read_ptr(base_ptr) if base_ptr else 0,
                          tag="NtMapViewOfSection")
        if base_ptr:
            self.write_ptr(base_ptr, got)
        return 0

    def api_NtUnmapViewOfSection(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0, 0])[:2]
        if a[1]:
            self.deallocations.append(a[1])
        return 0

    def api_NtOpenKey(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 3)[:3]
        if a[0]:
            self.write_ptr(a[0], 0)
        return 0xC0000034      # STATUS_OBJECT_NAME_NOT_FOUND (clean VM)

    api_NtOpenKeyEx = api_NtOpenKey

    def api_NtCreateKey(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 7)[:7]
        if a[0]:
            self.write_ptr(a[0], 0)
        if a[5]:
            self.write_u32(a[5], 0)
        return 0xC0000034

    def api_NtQueryValueKey(self, entry: FakeEntry, a: List[int]) -> int:
        return 0xC0000034

    def api_NtEnumerateKey(self, entry: FakeEntry, a: List[int]) -> int:
        return 0xC0000034

    def api_NtEnumerateValueKey(self, entry: FakeEntry, a: List[int]) -> int:
        return 0xC0000034

    def api_NtQueryAttributesFile(self, entry: FakeEntry, a: List[int]) -> int:
        return 0xC0000034

    api_NtQueryFullAttributesFile = api_NtQueryAttributesFile

    def api_NtOpenFile(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 6)[:6]
        if a[0]:
            self.write_ptr(a[0], 0)
        return 0xC0000034

    def api_NtCreateFile(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 11)[:11]
        if a[0]:
            self.write_ptr(a[0], 0)
        if a[6]:     # IoStatusBlock -> Status, Information
            self.write(a[6], b"\x00" * 16)
        return 0xC0000034

    def api_NtQueryInformationFile(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        if a[2] and a[3]:
            self.write(a[2], b"\x00" * min(a[3], 0x100))
        return 0

    def api_NtSetInformationFile(self, entry: FakeEntry, a: List[int]) -> int:
        return 0xC0000034

    def api_NtQueryVolumeInformationFile(self, entry: FakeEntry,
                                         a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        if a[2] and a[3]:
            self.write(a[2], b"\x00" * min(a[3], 0x100))
        return 0

    def api_NtQueryInformationToken(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        cls, buf, length, ret_len = a[1], a[2], a[3], a[4]
        written = 0
        if buf and length:
            written = min(length, 0x100)
            self.write(buf, b"\x00" * written)
            if cls == 0x14:      # TokenElevation
                self.write_u32(buf, 0)
                written = 4
            elif cls == 0x12:    # TokenElevationType
                self.write_u32(buf, 1)
                written = 4
            elif cls == 0x11:    # TokenStatistics (basic sane numbers)
                raw = struct.pack("<IIII", 0, 1, 0x1000, 0)
                self.write(buf, raw[:min(len(raw), written)])
            if ret_len:
                self.write_u32(ret_len, written)
        return 0

    def api_NtAdjustPrivilegesToken(self, entry: FakeEntry, a: List[int]) -> int:
        return 0

    def api_NtDuplicateToken(self, entry: FakeEntry, a: List[int]) -> int:
        a = (a + [0] * 6)[:6]
        if a[5]:
            self.write_ptr(a[5], 0x1600)
        return 0

    def api_NtSystemDebugControl(self, entry: FakeEntry, a: List[int]) -> int:
        return 0xC0000022      # STATUS_ACCESS_DENIED

    def api_NtSetDebugFilterState(self, entry: FakeEntry, a: List[int]) -> int:
        return 0xC0000022

    def api_NtQueryDebugFilterState(self, entry: FakeEntry, a: List[int]) -> int:
        return 0xC0000022

    def api_NtRaiseHardError(self, entry: FakeEntry, a: List[int]) -> int:
        raise StopEmulation("exit", "NtRaiseHardError", 1)

    def api_NtRaiseException(self, entry: FakeEntry, a: List[int]) -> int:
        """NtRaiseException(ExceptionRecord, ContextRecord, FirstChance)."""
        a = (a + [0] * 3)[:3]
        self.pending_raise = {"record_va": a[0], "context_va": a[1],
                              "first_chance": a[2], "source": "NtRaiseException"}
        raise StopEmulation("raise-exception", "NtRaiseException", 0)

    def api_NtSetInformationProcess(self, entry: FakeEntry,
                                    a: List[int]) -> int:
        a = (a + [0] * 4)[:4]
        info_class = a[1] if len(a) > 1 else 0
        value = a[2] if len(a) > 2 else 0
        # ProcessExceptionPort (0x2c) / ProcessExecuteFlags (0x22) /
        # ProcessMitigationPolicy (0x34) are the classes a protector uses to
        # install an out-of-band exception environment; record them so the
        # dispatcher can see what the shell tried to register.
        if info_class in (0x22, 0x2C, 0x34, 0x0):
            self.record_exception_registration(
                "nt-set-information-process", value,
                info_class=info_class, size=a[3] if len(a) > 3 else 0)
        return 0

    def api_NtQueryInformationJobObject(self, entry: FakeEntry,
                                        a: List[int]) -> int:
        a = (a + [0] * 5)[:5]
        if a[3] and a[4]:
            self.write(a[3], b"\x00" * min(a[4], 0x100))
        return 0

    def api_NtSuspendThread(self, entry: FakeEntry, a: List[int]) -> int:
        if len(a) > 1 and a[1]:
            self.write_u32(a[1], 0)
        return 0

    def api_NtResumeThread(self, entry: FakeEntry, a: List[int]) -> int:
        if len(a) > 1 and a[1]:
            self.write_u32(a[1], 0)
        return 0

    # ===================================================================
    # v1.2 hardening: API-hash resolution helpers
    # ===================================================================
    def hash_lookup(self, value: int) -> List[Tuple[str, str]]:
        return resolve_api_hash(value)

    def note_hash(self, value: int) -> List[Tuple[str, str]]:
        """Resolve a value against the hash tables and remember the mapping."""
        hits = resolve_api_hash(value)
        for algo, api_name in hits:
            self._hash_hits[(value & 0xFFFFFFFF, algo)] = api_name
        return hits

    def hash_summary(self) -> Dict[str, Any]:
        return {f"{h:08x}": name for (h, _algo), name
                in list(self._hash_hits.items())[:400]}


# name -> syscall number reverse map (Nt only; Zw is an alias of the same SSN)
_NT_NAME_TO_SSN: Dict[str, int] = {
    name: ssn for ssn, name in X64_SYSCALLS.items()
    if not name.endswith("_")}

