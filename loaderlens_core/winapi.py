"""Built-in WinAPI seed list, grouped by DLL.

Enough to resolve most hand-written loaders out of the box. For broader
coverage pass a wordlist (one name per line, optional `dll!Name` form) via
`load_wordlist()` or the LOADERLENS_WORDLIST environment variable.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, Iterator

SEED_APIS: dict[str, tuple[str, ...]] = {
    "kernel32.dll": (
        "CloseHandle", "CreateEventA", "CreateEventW", "CreateFileA", "CreateFileW",
        "CreateFileMappingA", "CreateFileMappingW", "CreateMutexA", "CreateMutexW",
        "CreatePipe", "CreateProcessA", "CreateProcessW", "CreateRemoteThread",
        "CreateThread", "CreateToolhelp32Snapshot", "DebugBreak", "DuplicateHandle",
        "ExitProcess", "ExpandEnvironmentStringsA", "FindResourceA", "FindResourceW",
        "FlushInstructionCache", "GetComputerNameA", "GetComputerNameW",
        "GetCurrentProcess", "GetCurrentProcessId", "GetCurrentThreadId",
        "GetEnvironmentVariableA", "GetEnvironmentVariableW", "GetFileSize",
        "GetLastError", "GetModuleFileNameA", "GetModuleFileNameW", "GetModuleHandleA",
        "GetModuleHandleW", "GetProcAddress", "GetProcessHeap", "GetStartupInfoA",
        "GetStartupInfoW", "GetSystemDirectoryA", "GetSystemDirectoryW",
        "GetSystemInfo", "GetTempPathA", "GetTempPathW", "GetThreadContext",
        "GetTickCount", "GetTickCount64", "GetUserNameA", "GetUserNameW",
        "GetVersionExA", "GetVersionExW", "GetWindowsDirectoryA", "GetWindowsDirectoryW",
        "GlobalAlloc", "GlobalFree", "HeapAlloc", "HeapFree", "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent", "LoadLibraryA", "LoadLibraryW", "LoadResource",
        "LocalAlloc", "LocalFree", "LockResource", "MapViewOfFile", "Module32First",
        "Module32Next", "OpenMutexA", "OpenMutexW", "OpenProcess", "OutputDebugStringA",
        "OutputDebugStringW", "PeekNamedPipe", "Process32First", "Process32FirstW",
        "Process32Next", "Process32NextW", "QueryPerformanceCounter", "ReadFile",
        "ReadProcessMemory", "ReleaseMutex", "ResetEvent", "ResumeThread",
        "SetEvent", "SetFilePointer", "SetThreadContext", "SizeofResource", "Sleep",
        "SuspendThread", "TerminateProcess", "UnmapViewOfFile", "VirtualAlloc",
        "VirtualAllocEx", "VirtualFree", "VirtualProtect", "VirtualProtectEx",
        "WaitForMultipleObjects", "WaitForSingleObject", "WinExec", "WriteFile",
        "WriteProcessMemory",
    ),
    "ntdll.dll": (
        "LdrGetProcedureAddress", "LdrLoadDll", "NtAllocateVirtualMemory", "NtClose",
        "NtContinue", "NtCreateSection", "NtCreateThreadEx", "NtDelayExecution",
        "NtFlushInstructionCache", "NtGetContextThread", "NtMapViewOfSection",
        "NtOpenProcess", "NtProtectVirtualMemory", "NtQueryInformationProcess",
        "NtQuerySystemInformation", "NtQueryVirtualMemory", "NtReadVirtualMemory",
        "NtSetContextThread", "NtSetInformationThread", "NtTerminateProcess",
        "NtUnmapViewOfSection", "NtWriteVirtualMemory", "RtlAddVectoredExceptionHandler",
        "RtlAllocateHeap", "RtlFreeHeap", "RtlInitUnicodeString", "RtlMoveMemory",
        "RtlZeroMemory",
    ),
    "advapi32.dll": (
        "AdjustTokenPrivileges", "ControlService", "CreateServiceA", "CreateServiceW",
        "CryptAcquireContextA", "CryptAcquireContextW", "CryptCreateHash",
        "CryptGenRandom", "CryptGetHashParam", "CryptHashData", "CryptReleaseContext",
        "DeleteService", "GetTokenInformation", "LookupPrivilegeValueA",
        "LookupPrivilegeValueW", "OpenProcessToken", "OpenSCManagerA", "OpenSCManagerW",
        "OpenServiceA", "OpenServiceW", "RegCloseKey", "RegCreateKeyExA",
        "RegCreateKeyExW", "RegOpenKeyExA", "RegOpenKeyExW", "RegQueryValueExA",
        "RegQueryValueExW", "RegSetValueExA", "RegSetValueExW", "StartServiceA",
        "StartServiceW",
    ),
    "user32.dll": (
        "CallNextHookEx", "EnumWindows", "FindWindowA", "FindWindowW",
        "GetAsyncKeyState", "GetClipboardData", "GetDesktopWindow",
        "GetForegroundWindow", "GetKeyState", "GetWindowTextA", "GetWindowTextW",
        "MessageBoxA", "MessageBoxW", "OpenClipboard", "SetWindowsHookExA",
        "SetWindowsHookExW", "UnhookWindowsHookEx",
    ),
    "ws2_32.dll": (
        "WSACleanup", "WSAStartup", "accept", "bind", "closesocket", "connect",
        "getaddrinfo", "gethostbyname", "htons", "inet_addr", "listen", "recv",
        "recvfrom", "select", "send", "sendto", "socket",
    ),
    "wininet.dll": (
        "HttpOpenRequestA", "HttpOpenRequestW", "HttpSendRequestA", "HttpSendRequestW",
        "InternetCloseHandle", "InternetConnectA", "InternetConnectW",
        "InternetCrackUrlA", "InternetCrackUrlW", "InternetOpenA", "InternetOpenUrlA",
        "InternetOpenUrlW", "InternetOpenW", "InternetReadFile", "InternetSetOptionA",
        "InternetSetOptionW", "InternetWriteFile",
    ),
    "winhttp.dll": (
        "WinHttpCloseHandle", "WinHttpConnect", "WinHttpOpen", "WinHttpOpenRequest",
        "WinHttpReadData", "WinHttpReceiveResponse", "WinHttpSendRequest",
        "WinHttpSetOption",
    ),
    "shell32.dll": (
        "CommandLineToArgvW", "SHFileOperationA", "SHFileOperationW",
        "SHGetFolderPathA", "SHGetFolderPathW", "ShellExecuteA", "ShellExecuteExA",
        "ShellExecuteExW", "ShellExecuteW",
    ),
    "crypt32.dll": (
        "CertCloseStore", "CertOpenStore", "CryptProtectData", "CryptUnprotectData",
    ),
    "ole32.dll": (
        "CoCreateInstance", "CoInitialize", "CoInitializeEx", "CoUninitialize",
        "OleInitialize",
    ),
    "psapi.dll": (
        "EnumProcessModules", "EnumProcesses", "GetModuleBaseNameA",
        "GetModuleBaseNameW", "GetModuleInformation",
    ),
    "iphlpapi.dll": (
        "GetAdaptersInfo", "GetExtendedTcpTable", "GetExtendedUdpTable",
    ),
    "dbghelp.dll": (
        "MiniDumpWriteDump", "SymFromAddr", "SymInitialize",
    ),
}


def seed_entries() -> Iterator[tuple[str, str]]:
    for dll, names in SEED_APIS.items():
        for name in names:
            yield dll, name


def parse_wordlist(lines: Iterable[str]) -> list[tuple[str, str]]:
    """Parse `Name` or `dll!Name` lines; blanks and `#` comments are ignored."""
    entries: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "!" in line:
            dll, name = line.split("!", 1)
        else:
            dll, name = "", line
        dll = dll.strip().lower()
        name = name.strip()
        if not name:
            continue
        key = (dll, name)
        if key not in seen:
            seen.add(key)
            entries.append(key)
    return entries


def load_wordlist(path: str | os.PathLike[str]) -> list[tuple[str, str]]:
    """Read a wordlist file, or stdin when `path` is `-`."""
    if str(path) == "-":
        import sys

        return parse_wordlist(sys.stdin.read().splitlines())
    return parse_wordlist(Path(path).read_text(encoding="utf-8", errors="replace").splitlines())


def extra_entries_from_env() -> list[tuple[str, str]]:
    path = os.environ.get("LOADERLENS_WORDLIST", "").strip()
    if not path or not Path(path).is_file():
        return []
    return load_wordlist(path)


def entries_with_extra(extra: Iterable[tuple[str, str]] | None = None) -> list[tuple[str, str]]:
    entries = list(seed_entries())
    if extra is None:
        extra = extra_entries_from_env()
    entries.extend(extra)
    return entries
