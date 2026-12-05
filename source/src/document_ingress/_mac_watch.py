# TUNABLE PARAMETERS
POLL_S = 0.02                 # how often the worker's resident memory is read
PROC_PIDTASKINFO = 4          # <sys/proc_info.h> flavor for proc_pidinfo

"""macOS memory cap for the PDF worker. macOS accepts RLIMIT_AS but does not enforce it, so the parent reads the
worker's resident size through libproc and kills it when it passes the cap. CPU, file-size and open-file limits are
still set inside the worker with setrlimit (macOS enforces those)."""

import ctypes
import ctypes.util
import threading


class _TaskInfo(ctypes.Structure):
    _fields_ = [("virtual_size", ctypes.c_uint64), ("resident_size", ctypes.c_uint64),
                ("total_user", ctypes.c_uint64), ("total_system", ctypes.c_uint64),
                ("threads_user", ctypes.c_uint64), ("threads_system", ctypes.c_uint64)] + \
               [(name, ctypes.c_int32) for name in ("policy", "faults", "pageins", "cow_faults", "messages_sent",
                                                    "messages_received", "syscalls_mach", "syscalls_unix", "csw",
                                                    "threadnum", "numrunning", "priority")]


def _libproc():
    path = ctypes.util.find_library("proc") or "/usr/lib/libproc.dylib"
    lib = ctypes.CDLL(path, use_errno=True)
    lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    lib.proc_pidinfo.restype = ctypes.c_int
    return lib


def resident_bytes(lib, pid: int) -> int | None:
    info = _TaskInfo()
    n = lib.proc_pidinfo(pid, PROC_PIDTASKINFO, 0, ctypes.byref(info), ctypes.sizeof(info))
    return info.resident_size if n == ctypes.sizeof(info) else None


def watch(process, limit: int) -> threading.Event:
    """Start a thread that kills `process` once its resident memory passes `limit`. Set the returned event to stop it.
    Raises OSError when libproc cannot be loaded or cannot read the worker (then the PDF is not parsed)."""
    lib = _libproc()
    if resident_bytes(lib, process.pid) is None:
        raise OSError("cannot read the worker's memory use")
    stop = threading.Event()

    def run():
        while not stop.wait(POLL_S):
            used = resident_bytes(lib, process.pid)
            if used is None:          # the worker has exited
                return
            if used > limit:
                process.kill()
                return

    threading.Thread(target=run, name="pdf-memory-cap", daemon=True).start()
    return stop
