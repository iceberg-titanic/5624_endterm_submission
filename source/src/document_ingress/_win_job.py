# TUNABLE PARAMETERS
ACTIVE_PROCESS_LIMIT = 1        # the worker itself only: it can start no other process
UI_RESTRICT_ALL = 0xFF          # JOB_OBJECT_UILIMIT_*: no desktop, clipboard, global atoms, display or exit-windows access

"""Windows resource limits for the PDF worker (the Linux worker uses setrlimit instead).

The parent puts the worker in a Job Object right after starting it and before writing any PDF bytes, so untrusted
input is only ever parsed inside the job:
    per-process CPU time and committed memory limits, one active process, no UI access, killed when the job closes.
The worker calls `limits_in_place()` and refuses to parse when its job does not carry these limits (fail closed).
Only kernel32 through ctypes: nothing leaves the machine.
"""

import ctypes
from ctypes import wintypes

_EXTENDED_LIMITS = 9            # JobObjectExtendedLimitInformation
_UI_RESTRICTIONS = 4            # JobObjectBasicUIRestrictions
LIMIT_PROCESS_TIME = 0x0002
LIMIT_ACTIVE_PROCESS = 0x0008
LIMIT_PROCESS_MEMORY = 0x0100
LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x0400
LIMIT_KILL_ON_JOB_CLOSE = 0x2000
REQUIRED = LIMIT_PROCESS_TIME | LIMIT_ACTIVE_PROCESS | LIMIT_PROCESS_MEMORY | LIMIT_KILL_ON_JOB_CLOSE


class _Basic(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]


class _Io(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in ("ReadOps", "WriteOps", "OtherOps", "ReadBytes", "WriteBytes", "OtherBytes")]


class _Extended(ctypes.Structure):
    _fields_ = [("Basic", _Basic), ("Io", _Io), ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t)]


def _k32():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateJobObjectW.restype = wintypes.HANDLE
    k.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
    k.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    k.QueryInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                            ctypes.POINTER(wintypes.DWORD))
    k.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    k.CloseHandle.argtypes = (wintypes.HANDLE,)
    return k


def confine(process_handle: int, cpu_seconds: int, memory_bytes: int) -> int:
    """A new job with the limits, holding `process_handle`. Returns the job handle; close it (close()) once the
    process is done: KILL_ON_JOB_CLOSE ends the worker then if it is still running. Raises OSError on failure."""
    k = _k32()
    job = k.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        info = _Extended()
        info.Basic.LimitFlags = REQUIRED | LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        info.Basic.PerProcessUserTimeLimit = int(cpu_seconds) * 10_000_000      # 100 ns units
        info.Basic.ActiveProcessLimit = ACTIVE_PROCESS_LIMIT
        info.ProcessMemoryLimit = int(memory_bytes)
        if not k.SetInformationJobObject(job, _EXTENDED_LIMITS, ctypes.byref(info), ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        ui = wintypes.DWORD(UI_RESTRICT_ALL)
        if not k.SetInformationJobObject(job, _UI_RESTRICTIONS, ctypes.byref(ui), ctypes.sizeof(ui)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not k.AssignProcessToJobObject(job, process_handle):
            raise ctypes.WinError(ctypes.get_last_error())
    except BaseException:
        k.CloseHandle(job)
        raise
    return job


def close(job: int) -> None:
    _k32().CloseHandle(job)


def limits_in_place(cpu_seconds: int, memory_bytes: int) -> bool:
    """Run inside the worker: its own job has the required flags, and limits no looser than asked."""
    info = _Extended()
    got = wintypes.DWORD()
    if not _k32().QueryInformationJobObject(None, _EXTENDED_LIMITS, ctypes.byref(info), ctypes.sizeof(info),
                                            ctypes.byref(got)):
        return False    # not in a job at all
    b = info.Basic
    return (b.LimitFlags & REQUIRED == REQUIRED and b.ActiveProcessLimit <= ACTIVE_PROCESS_LIMIT
            and 0 < b.PerProcessUserTimeLimit <= int(cpu_seconds) * 10_000_000
            and 0 < info.ProcessMemoryLimit <= int(memory_bytes))
