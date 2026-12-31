"""Packaged diagnostic only. No external scripts, environment or network."""

import ctypes
import json
import resource
import sys


def isolate():
    resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    resource.setrlimit(resource.RLIMIT_AS, (96 << 20, 96 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.restype = ctypes.c_void_p
    context = ctypes.c_void_p(lib.seccomp_init(0))  # Kill on unlisted syscall
    if not context:
        raise SystemExit(1)
    for syscall in b"read write close fstat newfstatat lseek brk mmap munmap mremap mprotect madvise futex clock_gettime rt_sigreturn rt_sigaction rt_sigprocmask exit exit_group".split():
        number = lib.seccomp_syscall_resolve_name(syscall)
        if number >= 0 and lib.seccomp_rule_add(context, 0x7FFF0000, number, 0) != 0:
            raise SystemExit(1)
    if lib.seccomp_load(context) != 0:
        raise SystemExit(1)


def main():
    isolate()
    tool = {
        "name": "status",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    }
    for method in (
        "initialize",
        "notifications/initialized",
        "tools/list",
        "tools/call",
    ):
        req = json.loads(sys.stdin.buffer.readline(8192))
        if req["method"] != method:
            return
        if method == "initialize":
            result = {
                "protocolVersion": "2025-11-25",
                "serverInfo": {"name": "aqil-local", "version": "1"},
                "capabilities": {"tools": {}},
            }
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            result = {"tools": [tool]}
        elif req["params"] == {"name": "status", "arguments": {}}:
            result = {"content": [{"type": "text", "text": "ready"}]}
        else:
            return
        print(
            json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}),
            flush=True,
        )


if __name__ == "__main__":
    main()
