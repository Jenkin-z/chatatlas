"""One-time DB key setup for WeChat 4.x on Windows / macOS / Linux.

- Windows: read-only Weixin.exe memory scan for Config.Cipher (OpenProcess/ReadProcessMemory).
- macOS: cached keys -> cached passphrase (offline PBKDF2) -> root Mach VM scan (4.0.x) ->
  sudo LLDB CCKeyDerivationPBKDF capture (4.1.10+).
- Linux: cached keys -> cached passphrase (offline PBKDF2) -> read-only /proc +
  process_vm_readv scan -> GDB/LLDB PKCS5_PBKDF2_HMAC capture.

After setup, all daily reads only touch local files (decrypted DB cache + msg/file).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import json
import os
import platform
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Iterator

from .crypto import (
    KEY_SZ,
    DBRecord,
    collect_db_files,
    derive_keys,
    load_key_file,
    save_key_file,
    verify_cached_keys,
    verify_enc_key,
    write_json_atomic,
)

if os.name == "nt":
    import ctypes.wintypes as wt
else:
    wt = None  # type: ignore[assignment]


# ------------------------------------------------------------
# Passphrase / key state
# ------------------------------------------------------------

def _passphrase_path(state_dir: Path) -> Path:
    return state_dir / "passphrase.json"


def _keys_path(state_dir: Path) -> Path:
    return state_dir / "keys.json"


def load_passphrase(state_dir: Path) -> str | None:
    p = _passphrase_path(state_dir)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        ph = str(data.get("passphrase") or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", ph):
            return ph
    except Exception:
        pass
    return None


def save_passphrase(passphrase_hex: str, state_dir: Path) -> None:
    clean = (passphrase_hex or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", clean):
        raise ValueError("Invalid passphrase format; expected 64 hex chars (32 bytes)")
    write_json_atomic(_passphrase_path(state_dir), {"passphrase": clean}, mode=0o600)


def _keys_from_salt_map(key_map: dict[str, str], db_files: list[DBRecord]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for rel, _fp, _sz, salt_hex, _p1 in db_files:
        khex = key_map.get(salt_hex)
        if khex:
            out[rel] = {"enc_key": khex, "salt": salt_hex}
    return out


def _merge_keys(target: dict[str, dict[str, str]], extra: dict[str, dict[str, str]]) -> None:
    for rel, info in extra.items():
        target[rel] = info


def _probable_key(data: bytes) -> bool:
    return len(data) == KEY_SZ and len(set(data)) >= 15 and data not in {b"\x00" * KEY_SZ, b"\xff" * KEY_SZ}


def _xor_repeat(data: bytes, mask: bytes) -> bytes:
    mlen = len(mask)
    return bytes(b ^ mask[i % mlen] for i, b in enumerate(data))


# ------------------------------------------------------------
# Public entry: ensure keys (cached -> offline PBKDF2 -> platform capture)
# ------------------------------------------------------------

def ensure_keys(
    account_dir: Path,
    state_dir: Path,
    *,
    capture: bool = False,
    target_pid: int | None = None,
    timeout: int = 180,
) -> dict[str, Any]:
    db_dir = str(account_dir / "db_storage")
    db_files, salt_to_dbs = collect_db_files(db_dir)
    if not db_files:
        raise RuntimeError(f"No WeChat SQLCipher .db files found under: {db_dir}")

    keys_path = _keys_path(state_dir)
    keys = verify_cached_keys(load_key_file(keys_path), db_files)
    missing = [r[0] for r in db_files if r[0] not in keys]
    if not missing:
        return _result(keys, db_files, "cached_keys")

    ph = load_passphrase(state_dir)
    if ph:
        derived = derive_keys(ph, db_files)
        if derived:
            _merge_keys(keys, derived)
            save_key_file(keys_path, keys)
            missing = [r[0] for r in db_files if r[0] not in keys]
            if not missing:
                return _result(keys, db_files, "pbkdf2_passphrase")

    if not capture:
        if keys:
            save_key_file(keys_path, keys)
            return _result(keys, db_files, "cached_keys")
        raise RuntimeError(_setup_hint())

    source = _capture_platform_keys(db_dir, db_files, salt_to_dbs, state_dir, keys, missing, target_pid, timeout)
    keys = verify_cached_keys(keys, db_files)
    if not keys:
        raise RuntimeError(
            "No database keys were captured. Keep WeChat logged in/active and retry setup."
        )
    save_key_file(keys_path, keys)
    return _result(keys, db_files, source)


def _result(keys: dict[str, dict[str, str]], db_files: list[DBRecord], source: str) -> dict[str, Any]:
    missing = [r[0] for r in db_files if r[0] not in keys]
    return {
        "matched": len(keys),
        "total": len(db_files),
        "complete": not missing,
        "missing": missing,
        "source": source,
        "keys": keys,
    }


def _setup_hint() -> str:
    if sys.platform == "darwin":
        return (
            "No WeChat DB keys cached. Run once in Terminal: "
            "`sudo python3 main.py setup` (WeChat 4.1.10+ may ask you to sign out and sign back in)."
        )
    if sys.platform.startswith("linux"):
        return (
            "No WeChat DB keys cached. Run once in Terminal: "
            "`sudo python3 main.py setup` (WeChat 4.1+ may ask you to sign out and sign back in)."
        )
    return "No WeChat DB keys cached. Keep WeChat logged in and run: `python main.py setup`."


def _capture_platform_keys(
    db_dir: str,
    db_files: list[DBRecord],
    salt_to_dbs: dict[str, list[str]],
    state_dir: Path,
    keys: dict[str, dict[str, str]],
    missing: list[str],
    target_pid: int | None,
    timeout: int,
) -> str:
    if os.name == "nt":
        key_map = scan_windows_memory_keys(db_files, target_pid=target_pid)
        _merge_keys(keys, _keys_from_salt_map(key_map, db_files))
        return "windows_config_cipher"

    if sys.platform == "darwin":
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
        if not is_root:
            raise PermissionError(
                "macOS key setup needs root for memory scan / LLDB capture. "
                "Run: `sudo python3 main.py setup`"
            )
        err: Exception | None = None
        if missing:
            try:
                key_map = scan_macos_memory_raw_keys(db_files, salt_to_dbs)
                _merge_keys(keys, _keys_from_salt_map(key_map, db_files))
                if not [r for r in db_files if r[0] not in keys]:
                    return "macos_memory_scan"
            except Exception as exc:
                err = exc
        try:
            captured = capture_macos_passphrase_lldb(timeout=timeout)
            save_passphrase(captured, state_dir)
            _merge_keys(keys, derive_keys(captured, db_files))
            return "macos_lldb_pbkdf2"
        except Exception as exc:
            raise RuntimeError(f"macOS key capture failed: {exc}" + (f" (memory scan: {err})" if err else "")) from exc

    if sys.platform.startswith("linux"):
        err: Exception | None = None
        try:
            key_map = scan_linux_memory_keys(db_files, salt_to_dbs, target_pid=target_pid)
            _merge_keys(keys, _keys_from_salt_map(key_map, db_files))
            if not [r for r in db_files if r[0] not in keys]:
                return "linux_memory_scan"
        except Exception as exc:
            err = exc

        # WeChat 4.1.x Linux SQLCipher stores per-DB keys XOR-shielded in codec contexts.
        # Watch the last key byte via GDB hardware watchpoint to catch one unshielded key,
        # recover the process-wide shield mask, then unshield every DB context key.
        try:
            captured = capture_linux_shielded_keys(db_files, timeout=min(max(10, timeout), 60), target_pid=target_pid)
            if captured is not None:
                _merge_keys(keys, captured)
                if captured:
                    return "linux_shield_context"
                raise RuntimeError(
                    "WeChat is running and SQLCipher key contexts were found, but no key write was observed. "
                    "Keep WeChat active (open a chat) and retry `python3 main.py setup`."
                )
        except RuntimeError:
            raise
        except Exception as exc:
            err = exc

        try:
            captured = capture_linux_passphrase_debugger(timeout=timeout, target_pid=target_pid)
            save_passphrase(captured, state_dir)
            _merge_keys(keys, derive_keys(captured, db_files))
            return "linux_debugger_pbkdf2"
        except Exception as exc:
            raise RuntimeError(
                f"Linux key capture failed: {exc}. "
                + (f"Memory scan note: {err}. " if err else "")
                + "Run `sudo python3 main.py setup` with gdb installed, or import keys."
            ) from exc

    raise RuntimeError(f"Unsupported platform: {sys.platform}")


# ------------------------------------------------------------
# Windows: read-only Config.Cipher memory scan (WeChat 4.1+/4.2+)
# ------------------------------------------------------------

WINDOWS_CONFIG_CIPHER_NAME = b"com.Tencent.WCDB.Config.Cipher"
WINDOWS_CONFIG_XOR_MASK = bytes.fromhex(
    "d2c7442458020000004889442450488b"
    "450048844c2448488944254048584c24"
)
WINDOWS_MAX_USER_ADDRESS = 0x0000_8000_0000_0000
WINDOWS_CONFIG_BLOB_MAX = 1024
WINDOWS_CONFIG_LITERAL_RE = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")


def _win_get_weixin_pids(target_pid: int | None = None) -> list[tuple[int, int]]:
    r = subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq Weixin.exe", "/FO", "CSV", "/NH"],
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    pids: list[tuple[int, int]] = []
    for line in r.stdout.strip().splitlines():
        if not line.strip() or "INFO:" in line:
            continue
        parts = line.strip('"').split('","')
        if len(parts) >= 5 and parts[1].strip().isdigit():
            mem = int(parts[4].replace(",", "").replace(" K", "").strip() or "0")
            pids.append((int(parts[1].strip()), mem))
    pids.sort(key=lambda x: x[1], reverse=True)
    if target_pid and target_pid > 0:
        filtered = [item for item in pids if item[0] == target_pid]
        return filtered if filtered else [(target_pid, 0)]
    return pids


def scan_windows_memory_keys(db_files: list[DBRecord], *, target_pid: int | None = None) -> dict[str, str]:
    """Read-only scan of Weixin.exe for `com.Tencent.WCDB.Config.Cipher` key literals."""
    if os.name != "nt":
        raise RuntimeError("Windows memory scanner requires Windows")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    kernel32.OpenProcess.restype = wt.HANDLE
    kernel32.ReadProcessMemory.argtypes = [
        wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.ReadProcessMemory.restype = wt.BOOL
    kernel32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.CloseHandle.restype = wt.BOOL

    class MBI(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_uint64),
            ("AllocationBase", ctypes.c_uint64),
            ("AllocationProtect", wt.DWORD),
            ("_pad1", wt.DWORD),
            ("RegionSize", ctypes.c_uint64),
            ("State", wt.DWORD),
            ("Protect", wt.DWORD),
            ("Type", wt.DWORD),
            ("_pad2", wt.DWORD),
        ]

    def enum_regions(h: int) -> list[tuple[int, int]]:
        regions: list[tuple[int, int]] = []
        addr = 0
        mbi = MBI()
        readable = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
        while addr < 0x7FFFFFFFFFFF:
            if kernel32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
                break
            if mbi.State == 0x1000 and mbi.Protect in readable and 0 < mbi.RegionSize < 500 * 1024 * 1024:
                regions.append((int(mbi.BaseAddress), int(mbi.RegionSize)))
            nxt = int(mbi.BaseAddress) + int(mbi.RegionSize)
            if nxt <= addr:
                break
            addr = nxt
        return regions

    def read_mem(h: int, addr: int, sz: int) -> bytes | None:
        buf = ctypes.create_string_buffer(sz)
        n = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, sz, ctypes.byref(n))
        if ok:
            return buf.raw[: n.value]
        return None

    def u64(data: bytes, off: int) -> int:
        if off < 0 or off + 8 > len(data):
            return 0
        return struct.unpack_from("<Q", data, off)[0]

    pids = _win_get_weixin_pids(target_pid=target_pid)
    if not pids:
        raise RuntimeError("Weixin.exe is not running; open WeChat first.")

    key_map: dict[str, str] = {}
    salt_to_dbs = {r[3]: r[0] for r in db_files}
    remaining = set(salt_to_dbs.keys())
    seen_cands: set[tuple[str, str | None]] = set()
    for pid, _ in pids:
        if not remaining:
            break
        h = kernel32.OpenProcess(0x0410, False, pid)  # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
        if not h:
            continue
        try:
            regs = enum_regions(h)
            needle_addrs: set[int] = set()
            for base, size in regs:
                data = read_mem(h, base, size)
                if not data:
                    continue
                pos = data.find(WINDOWS_CONFIG_CIPHER_NAME)
                while pos >= 0:
                    needle_addrs.add(base + pos)
                    pos = data.find(WINDOWS_CONFIG_CIPHER_NAME, pos + 1)
            if not needle_addrs:
                continue
            patterns = [
                struct.pack("<Q", a) + struct.pack("<Q", len(WINDOWS_CONFIG_CIPHER_NAME))
                for a in needle_addrs
            ]
            for base, size in regs:
                if not remaining:
                    break
                data = read_mem(h, base, size)
                if not data:
                    continue
                for pat in patterns:
                    pos = data.find(pat)
                    while pos >= 0:
                        node = read_mem(h, base + pos - 0x10, 0x50)
                        if node and len(node) >= 0x40:
                            if u64(node, 0x10) in needle_addrs and u64(node, 0x18) == len(WINDOWS_CONFIG_CIPHER_NAME):
                                cfg_ptr = u64(node, 0x28)
                                if 0x10000 <= cfg_ptr < WINDOWS_MAX_USER_ADDRESS:
                                    obj = read_mem(h, cfg_ptr + 0x88, 0x28)
                                    if obj and len(obj) >= 0x18:
                                        dptr = u64(obj, 0x8)
                                        dlen = u64(obj, 0x10)
                                        if 0 < dlen <= WINDOWS_CONFIG_BLOB_MAX and 0x10000 <= dptr < WINDOWS_MAX_USER_ADDRESS:
                                            blob = read_mem(h, dptr, int(dlen))
                                            if blob and len(blob) == dlen:
                                                decoded = _xor_repeat(blob, WINDOWS_CONFIG_XOR_MASK)
                                                for m in WINDOWS_CONFIG_LITERAL_RE.finditer(decoded):
                                                    run = m.group(1).decode("ascii").lower()
                                                    if len(run) < 64:
                                                        continue
                                                    khex = run[:64]
                                                    esalt = run[64:96] if len(run) >= 96 else None
                                                    cand = (khex, esalt)
                                                    if cand in seen_cands:
                                                        continue
                                                    seen_cands.add(cand)
                                                    kbytes = bytes.fromhex(khex)
                                                    if not _probable_key(kbytes):
                                                        continue
                                                    targets = [esalt] if esalt in remaining else list(remaining)
                                                    for sh in targets:
                                                        p1 = next(r[4] for r in db_files if r[3] == sh)
                                                        if verify_enc_key(kbytes, p1):
                                                            key_map[sh] = khex
                                                            remaining.discard(sh)
                        pos = data.find(pat, pos + 1)
        finally:
            kernel32.CloseHandle(h)
    return key_map


# ------------------------------------------------------------
# macOS: Mach VM scan (4.0.x) + LLDB CCKeyDerivationPBKDF capture (4.1.10+)
# ------------------------------------------------------------

MACOS_RAW_KEY_RE = re.compile(rb"[xX]'([0-9a-fA-F]{96})'")


def _macos_find_wechat_pids() -> list[int]:
    try:
        r = subprocess.run(["pgrep", "-x", "WeChat"], capture_output=True, text=True, timeout=5)
        return [int(p) for p in r.stdout.split() if p.strip().isdigit()]
    except Exception:
        return []


def scan_macos_memory_raw_keys(db_files: list[DBRecord], salt_to_dbs: dict[str, list[str]]) -> dict[str, str]:
    if sys.platform != "darwin":
        raise RuntimeError("macOS Mach VM scanner requires macOS")
    lib_path = ctypes.util.find_library("System")
    if not lib_path:
        raise RuntimeError("Could not locate macOS libSystem")
    lib = ctypes.CDLL(lib_path)

    class VMRegionBasicInfo64(ctypes.Structure):
        _fields_ = [
            ("protection", ctypes.c_int32),
            ("max_protection", ctypes.c_int32),
            ("inheritance", ctypes.c_uint32),
            ("shared", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
            ("offset", ctypes.c_uint64),
            ("behavior", ctypes.c_int32),
            ("user_wired_count", ctypes.c_uint16),
        ]

    pids = _macos_find_wechat_pids()
    if not pids:
        raise RuntimeError("WeChat is not running on macOS; open WeChat first.")
    key_map: dict[str, str] = {}
    remaining = set(salt_to_dbs.keys())
    attached_any = False
    for pid in pids:
        if not remaining:
            break
        task = ctypes.c_uint32(0)
        kr = lib.task_for_pid(lib.mach_task_self(), ctypes.c_int(pid), ctypes.byref(task))
        if kr != 0:
            continue
        attached_any = True
        address = ctypes.c_uint64(0)
        size = ctypes.c_uint64(0)
        info = VMRegionBasicInfo64()
        info_count = ctypes.c_uint32(9)
        obj_name = ctypes.c_uint32(0)
        while remaining:
            kr = lib.mach_vm_region(
                ctypes.c_uint32(task.value), ctypes.byref(address), ctypes.byref(size),
                ctypes.c_int(9), ctypes.byref(info), ctypes.byref(info_count), ctypes.byref(obj_name),
            )
            if kr != 0:
                break
            reg_size = size.value
            if (info.protection & 0x01) and 0 < reg_size < 500 * 1024 * 1024:
                data_ptr = ctypes.c_uint64(0)
                data_size = ctypes.c_uint64(0)
                rk = lib.mach_vm_read(
                    ctypes.c_uint32(task.value), ctypes.c_uint64(address.value),
                    ctypes.c_uint64(reg_size), ctypes.byref(data_ptr), ctypes.byref(data_size),
                )
                if rk == 0:
                    try:
                        chunk = ctypes.string_at(data_ptr.value, data_size.value)
                    finally:
                        lib.mach_vm_deallocate(lib.mach_task_self(), data_ptr, data_size)
                    for m in MACOS_RAW_KEY_RE.finditer(chunk):
                        run = m.group(1).decode("ascii").lower()
                        khex, shex = run[:64], run[64:96]
                        if shex not in remaining:
                            continue
                        kbytes = bytes.fromhex(khex)
                        if not _probable_key(kbytes):
                            continue
                        p1 = next(r[4] for r in db_files if r[3] == shex)
                        if verify_enc_key(kbytes, p1):
                            key_map[shex] = khex
                            remaining.discard(shex)
            nxt = address.value + reg_size
            if nxt <= address.value:
                break
            address.value = nxt
    if not attached_any:
        raise PermissionError("task_for_pid denied on macOS (WeChat not re-signed or not running as root).")
    return key_map


def parse_debugger_passphrase(output: str) -> str | None:
    """Parse 32-byte hex from GDB (`x/32bx`) or LLDB (`memory read`) output."""
    hex_bytes: list[str] = []
    for line in (output or "").splitlines():
        m = re.match(r"\s*0x[0-9a-fA-F]+(?:[^:]*)?:\s+((?:0x[0-9a-fA-F]{2}\s*)+)$", line)
        if m:
            hex_bytes.extend(re.findall(r"0x([0-9a-fA-F]{2})", m.group(1)))
    if len(hex_bytes) >= KEY_SZ:
        return "".join(hex_bytes[:KEY_SZ]).lower()
    return None


def _run_debugger_capture(cmd: list[str], script_path: str, timeout: int, what: str) -> str:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    buf = ""
    deadline = time.time() + max(10, int(timeout))
    try:
        while time.time() < deadline:
            if proc.stdout is None:
                break
            r, _, _ = select.select([proc.stdout], [], [], 2.0)
            if r:
                line = proc.stdout.readline()
                if not line:
                    if proc.poll() is not None:
                        break
                    continue
                buf += line
                if parse_debugger_passphrase(buf):
                    break
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            os.unlink(script_path)
        except OSError:
            pass
    ph = parse_debugger_passphrase(buf)
    if ph:
        return ph
    raise RuntimeError(f"Timed out waiting for {what} breakpoint. Sign out and sign back in to WeChat during capture.")


def capture_macos_passphrase_lldb(timeout: int = 180) -> str:
    if sys.platform != "darwin":
        raise RuntimeError("LLDB passphrase capture requires macOS")
    if not shutil.which("lldb"):
        raise RuntimeError("lldb not found. Install Xcode Command Line Tools via `xcode-select --install`.")
    pids = _macos_find_wechat_pids()
    if not pids:
        raise RuntimeError("WeChat is not running. Launch WeChat before starting LLDB capture.")
    pid = pids[0]
    is_arm = platform.machine().lower() in ("arm64", "aarch64")
    pw_reg, len_reg = ("x1", "x2") if is_arm else ("rsi", "rdx")
    script = (
        "settings set target.preload-symbols false\n"
        f"process attach -p {pid}\n"
        f"breakpoint set -n CCKeyDerivationPBKDF -c '${len_reg} == 32'\n"
        "breakpoint command add 1\n"
        f"memory read --size 1 --count 32 --format x ${pw_reg}\n"
        "detach\n"
        "quit\n"
        "DONE\n"
        "process continue\n"
    )
    fd, sp = tempfile.mkstemp(suffix=".lldb", prefix="wkr_cap_")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(script)
    return _run_debugger_capture(
        ["bash", "-c", f"( cat '{sp}'; sleep {int(timeout)} ) | TERM=dumb lldb"],
        sp, timeout, "CCKeyDerivationPBKDF",
    )


# ------------------------------------------------------------
# Linux: /proc + process_vm_readv scan + GDB/LLDB PKCS5_PBKDF2_HMAC capture
# ------------------------------------------------------------

LINUX_RAW_KEY_RE = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")
_LINUX_SKIP_CMDLINE_TOKENS = (
    "--type=", "wechatappex", "crashpad", "zygote", "gpu-process", "renderer", "utility",
    "chatatlas", "wechat-key-reader", "wkr", "main.py",
)
_LINUX_WECHAT_COMM_NAMES = {"wechat", "weixin", "wechat-universa"}
_LINUX_WECHAT_BIN_SUFFIXES = ("/wechat", "/weixin", "/opt/wechat/wechat", "/app/bin/wechat", "/usr/bin/wechat")


class _LinuxIOVec(ctypes.Structure):
    _fields_ = [
        ("iov_base", ctypes.c_void_p),
        ("iov_len", ctypes.c_size_t),
    ]


def read_ptrace_scope() -> int | None:
    p = Path("/proc/sys/kernel/yama/ptrace_scope")
    if not p.is_file():
        return None
    try:
        return int(p.read_text(encoding="ascii").strip())
    except Exception:
        return None


def _linux_read_vm_rss_kb(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1])
    except OSError:
        pass
    return 0


def _linux_find_wechat_pids(target_pid: int | None = None) -> list[tuple[int, int]]:
    if target_pid is not None and target_pid > 0:
        if Path(f"/proc/{target_pid}").is_dir():
            return [(target_pid, _linux_read_vm_rss_kb(target_pid))]
        return []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    my_pid = os.getpid()
    found: list[tuple[int, int]] = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == my_pid:
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip().lower()
            raw_cmd = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if not raw_cmd:
            continue
        argv = [part.decode("utf-8", errors="ignore") for part in raw_cmd.split(b"\x00") if part]
        if not argv:
            continue
        exe0 = argv[0].strip().lower()
        joined = " ".join(argv).lower()
        if any(tok in joined for tok in _LINUX_SKIP_CMDLINE_TOKENS):
            continue
        if not (comm in _LINUX_WECHAT_COMM_NAMES or exe0.endswith(_LINUX_WECHAT_BIN_SUFFIXES)):
            continue
        found.append((pid, _linux_read_vm_rss_kb(pid)))
    found.sort(key=lambda item: item[1], reverse=True)
    return found


def _parse_proc_maps(maps_text: str, *, max_region_size: int = 500 * 1024 * 1024) -> list[tuple[int, int, str, str]]:
    regions: list[tuple[int, int, str, str]] = []
    for line in (maps_text or "").splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        addr_range, perms = parts[0], parts[1]
        pathname = parts[5].strip() if len(parts) >= 6 else ""
        if "-" not in addr_range or len(perms) < 4 or perms[0] != "r" or perms[3] != "p":
            continue
        if pathname in {"[vvar]", "[vdso]", "[vsyscall]"} or pathname.startswith("/dev/"):
            continue
        try:
            s_hex, e_hex = addr_range.split("-", 1)
            start, end = int(s_hex, 16), int(e_hex, 16)
        except ValueError:
            continue
        size = end - start
        if size <= 0 or size > max_region_size:
            continue
        is_writable = perms[1] == "w"
        is_interesting_ro = (not pathname) or pathname in {"[heap]", "[stack]"} or "wechat" in pathname.lower()
        if is_writable or is_interesting_ro:
            regions.append((start, end, perms, pathname))
    return regions


def _linux_iter_mem_chunks(
    pid: int,
    regions: list[tuple[int, int, str, str]],
    *,
    chunk_size: int = 8 * 1024 * 1024,
    overlap: int = 256,
) -> Iterator[tuple[int, bytes]]:
    libc = ctypes.CDLL(None, use_errno=True)
    vm_readv = getattr(libc, "process_vm_readv", None)
    use_vm_readv = vm_readv is not None
    if use_vm_readv:
        vm_readv.argtypes = [
            ctypes.c_int, ctypes.POINTER(_LinuxIOVec), ctypes.c_ulong,
            ctypes.POINTER(_LinuxIOVec), ctypes.c_ulong, ctypes.c_ulong,
        ]
        vm_readv.restype = ctypes.c_ssize_t
    read_any = False
    perm_denied = False
    mem_fd: int | None = None

    def open_mem_fallback() -> int | None:
        nonlocal mem_fd, perm_denied
        if mem_fd is not None:
            return mem_fd
        try:
            mem_fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
            return mem_fd
        except PermissionError:
            perm_denied = True
            return None
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EACCES):
                perm_denied = True
            return None

    try:
        for start, end, _perms, _path in regions:
            addr = start
            tail = b""
            while addr < end:
                to_read = min(chunk_size, end - addr)
                data: bytes | None = None
                if use_vm_readv:
                    buf = ctypes.create_string_buffer(to_read)
                    local_iov = _LinuxIOVec(ctypes.cast(buf, ctypes.c_void_p), to_read)
                    remote_iov = _LinuxIOVec(ctypes.c_void_p(addr), to_read)
                    ctypes.set_errno(0)
                    nread = vm_readv(int(pid), ctypes.byref(local_iov), 1, ctypes.byref(remote_iov), 1, 0)
                    if nread > 0:
                        data = buf.raw[: int(nread)]
                        read_any = True
                    else:
                        err = ctypes.get_errno()
                        if err == errno.ENOSYS:
                            use_vm_readv = False
                        elif err in (errno.EPERM, errno.EACCES):
                            perm_denied = True
                            break
                        else:
                            addr += to_read
                            tail = b""
                            continue
                if not use_vm_readv:
                    fd = open_mem_fallback()
                    if fd is None:
                        break
                    try:
                        chunk = os.pread(fd, to_read, addr)
                        if chunk:
                            data = chunk
                            read_any = True
                    except PermissionError:
                        perm_denied = True
                        break
                    except OSError:
                        addr += to_read
                        tail = b""
                        continue
                if not data:
                    addr += to_read
                    tail = b""
                    continue
                window = tail + data
                yield addr - len(tail), window
                tail = data[-overlap:] if overlap > 0 and len(data) >= overlap else data
                addr += len(data)
            if perm_denied and not read_any:
                break
    finally:
        if mem_fd is not None:
            try:
                os.close(mem_fd)
            except OSError:
                pass
    if perm_denied and not read_any:
        raise PermissionError(
            f"Permission denied reading memory of Linux PID {pid} (ptrace_scope={read_ptrace_scope()}). "
            "Run `sudo python3 main.py setup` once."
        )


def scan_linux_memory_keys(
    db_files: list[DBRecord],
    salt_to_dbs: dict[str, list[str]],
    *,
    target_pid: int | None = None,
) -> dict[str, str]:
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Linux memory scanner requires Linux")
    pids = [pid for pid, _ in _linux_find_wechat_pids(target_pid=target_pid)]
    if not pids:
        raise RuntimeError("Linux WeChat 4.x process is not running; open WeChat first.")
    key_map: dict[str, str] = {}
    remaining = set(salt_to_dbs.keys())
    salt_bytes_map = {sh: bytes.fromhex(sh) for sh in remaining}
    page1_by_salt = {r[3]: r[4] for r in db_files}
    seen_cands: set[tuple[str, str | None]] = set()
    last_perm_err: PermissionError | None = None
    for pid in pids:
        if not remaining:
            break
        try:
            maps_text = Path(f"/proc/{pid}/maps").read_text(encoding="utf-8", errors="ignore")
        except PermissionError:
            last_perm_err = PermissionError(f"Permission denied reading /proc/{pid}/maps. Run `sudo python3 main.py setup` once.")
            continue
        except OSError:
            continue
        regions = _parse_proc_maps(maps_text)
        if not regions:
            continue
        try:
            for _addr, chunk in _linux_iter_mem_chunks(pid, regions):
                if not remaining:
                    break
                for m in LINUX_RAW_KEY_RE.finditer(chunk):
                    run = m.group(1).decode("ascii").lower()
                    if len(run) < 64:
                        continue
                    khex = run[:64]
                    esalt = run[64:96] if len(run) >= 96 else None
                    cand = (khex, esalt)
                    if cand in seen_cands:
                        continue
                    seen_cands.add(cand)
                    kbytes = bytes.fromhex(khex)
                    if not _probable_key(kbytes):
                        continue
                    targets = [esalt] if esalt in remaining else list(remaining)
                    for sh in targets:
                        if verify_enc_key(kbytes, page1_by_salt[sh]):
                            key_map[sh] = khex
                            remaining.discard(sh)
                if remaining:
                    for sh in list(remaining):
                        sb = salt_bytes_map[sh]
                        pos = chunk.find(sb)
                        while pos >= 0 and sh in remaining:
                            w_start = max(0, (pos - 128) & ~7)
                            w_end = min(len(chunk) - KEY_SZ, pos + 128)
                            cand_offsets = list(range(w_start, w_end + 1, 8))
                            for rel_off in (-32, -48, -64, 16, 24, 32):
                                off = pos + rel_off
                                if 0 <= off <= len(chunk) - KEY_SZ and off not in cand_offsets:
                                    cand_offsets.append(off)
                            for off in cand_offsets:
                                kbytes = chunk[off: off + KEY_SZ]
                                if not _probable_key(kbytes):
                                    continue
                                khex = kbytes.hex()
                                cand = (khex, sh)
                                if cand in seen_cands:
                                    continue
                                seen_cands.add(cand)
                                if verify_enc_key(kbytes, page1_by_salt[sh]):
                                    key_map[sh] = khex
                                    remaining.discard(sh)
                                    break
                            pos = chunk.find(sb, pos + 16)
        except PermissionError as exc:
            last_perm_err = exc
            continue
    if not key_map and last_perm_err is not None:
        raise last_perm_err
    return key_map


# SQLCipher codec context prefix (WeChat 4.1.x Linux): kdf_iter, fast_kdf_iter,
# kdf_salt_sz, key_sz, iv_sz, block_sz, page_sz.
_LINUX_CODEC_PATTERN = bytes.fromhex(
    "00e80300020000001000000020000000100000001000000000100000"
)


def _linux_vm_read(pid: int, addr: int, size: int) -> bytes | None:
    libc = ctypes.CDLL(None, use_errno=True)
    vm_readv = getattr(libc, "process_vm_readv", None)
    if vm_readv is None:
        return None
    vm_readv.argtypes = [
        ctypes.c_int, ctypes.POINTER(_LinuxIOVec), ctypes.c_ulong,
        ctypes.POINTER(_LinuxIOVec), ctypes.c_ulong, ctypes.c_ulong,
    ]
    vm_readv.restype = ctypes.c_ssize_t
    buf = ctypes.create_string_buffer(size)
    local_iov = _LinuxIOVec(ctypes.cast(buf, ctypes.c_void_p), size)
    remote_iov = _LinuxIOVec(ctypes.c_void_p(addr), size)
    n = vm_readv(int(pid), ctypes.byref(local_iov), 1, ctypes.byref(remote_iov), 1, 0)
    if n != size:
        return None
    return buf.raw[:size]


def _find_linux_codec_candidates(pid: int, db_files: list[DBRecord]) -> dict[int, tuple[str, str, bytes]]:
    """Return {key_buffer_addr: (rel_db, salt_hex, masked_key)} for SQLCipher contexts."""
    try:
        maps_text = Path(f"/proc/{pid}/maps").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {}
    regions = _parse_proc_maps(maps_text)
    if not regions:
        return {}
    salt_to_rel = {r[3]: r[0] for r in db_files}
    page1_by_rel = {r[0]: r[4] for r in db_files}
    found: dict[int, tuple[str, str, bytes]] = {}
    try:
        for addr, chunk in _linux_iter_mem_chunks(pid, regions, overlap=64):
            pos = chunk.find(_LINUX_CODEC_PATTERN)
            while pos >= 0:
                ctx_va = addr + pos - 4
                pos = chunk.find(_LINUX_CODEC_PATTERN, pos + 1)
                b = _linux_vm_read(pid, ctx_va, 0x80)
                if not b or len(b) < 0x80:
                    continue
                vals = struct.unpack("<18i", b[:72])
                if vals[1] != 256000 or vals[2] != 2 or vals[3] != 16 or vals[4] != 32 or vals[7] != 4096:
                    continue
                ptrs = struct.unpack("<7Q", b[0x48:0x80])
                salt = _linux_vm_read(pid, ptrs[0], 16)
                if not salt:
                    continue
                rel = salt_to_rel.get(salt.hex())
                if not rel:
                    continue
                for cipher_ctx in ptrs[4:6]:
                    if not cipher_ctx:
                        continue
                    cb = _linux_vm_read(pid, cipher_ctx, 32)
                    if not cb or len(cb) != 32:
                        continue
                    keyp = struct.unpack("<Q", cb[8:16])[0]
                    if not keyp:
                        continue
                    masked = _linux_vm_read(pid, keyp, KEY_SZ)
                    if masked and len(masked) == KEY_SZ:
                        found[keyp] = (rel, salt.hex(), masked)
    except PermissionError:
        return {}
    return found


def _gdb_watch_keys(pid: int, items: list[tuple[int, str, bytes]], timeout: float) -> tuple[int, bytes] | None:
    gdb_bin = shutil.which("gdb")
    if not gdb_bin:
        return None
    lines = ["set pagination off", "set confirm off", f"attach {pid}"]
    for i, (keyp, _rel, _masked) in enumerate(items):
        lines.append(f"watch *(unsigned char*)0x{keyp + KEY_SZ - 1:x}")
        lines.append(f"commands {i + 1}")
        lines.append("silent")
        lines.append(f'printf "WKRHIT {i}\\n"')
        lines.append(f"x/32bx 0x{keyp:x}")
        lines.append("detach")
        lines.append("quit")
        lines.append("end")
    lines.append("continue")
    fd, sp = tempfile.mkstemp(suffix=".gdb", prefix="wkr_watch_")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    proc = subprocess.Popen([gdb_bin, "-q", "-batch", "-x", sp], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    buf = ""
    hit_idx: int | None = None
    key_bytes: list[str] = []
    deadline = time.time() + max(2.0, timeout)
    try:
        while time.time() < deadline:
            if proc.stdout is None:
                break
            r, _, _ = select.select([proc.stdout], [], [], 0.2)
            if not r:
                if proc.poll() is not None:
                    break
                continue
            line = proc.stdout.readline()
            if not line:
                if proc.poll() is not None:
                    break
                continue
            buf += line
            m = re.search(r"WKRHIT (\d+)", line)
            if m:
                hit_idx = int(m.group(1))
                continue
            if hit_idx is not None and re.match(r"^\s*0x[0-9a-fA-F]+:", line):
                tail = line.split(":", 1)[1]
                key_bytes.extend(re.findall(r"0x([0-9a-fA-F]{2})(?=\s|$)", tail))
                if len(key_bytes) >= KEY_SZ:
                    break
    finally:
        try:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            os.unlink(sp)
        except OSError:
            pass
    if hit_idx is None or len(key_bytes) < KEY_SZ:
        return None
    return hit_idx, bytes.fromhex("".join(key_bytes[:KEY_SZ]))


def capture_linux_shielded_keys(
    db_files: list[DBRecord],
    *,
    timeout: int = 30,
    target_pid: int | None = None,
) -> dict[str, dict[str, str]] | None:
    """Recover SQLCipher shielded context keys on Linux WeChat 4.1.x.

    Returns None when no shielded codec contexts exist (older builds where the
    debugger passphrase path may still apply). Returns a (possibly partial)
    rel->key mapping when contexts exist.
    """
    if not sys.platform.startswith("linux"):
        return None
    if not shutil.which("gdb"):
        return None
    pids = [pid for pid, _ in _linux_find_wechat_pids(target_pid=target_pid)]
    if not pids:
        return None
    pid = pids[0]
    candidates = _find_linux_codec_candidates(pid, db_files)
    if not candidates:
        return None

    def _priority(item: tuple[int, tuple[str, str, bytes]]) -> tuple[int, int]:
        keyp, (rel, _salt, _masked) = item
        if rel == "session/session.db":
            p = 0
        elif re.fullmatch(r"message/message_\d+\.db", rel):
            p = 1
        elif rel == "contact/contact.db":
            p = 2
        else:
            p = 3
        return p, keyp

    ordered = [k for k, _v in sorted(candidates.items(), key=_priority)]
    page1_by_rel = {r[0]: r[4] for r in db_files}
    deadline = time.time() + max(5, int(timeout))
    mask: bytes | None = None

    for start in range(0, len(ordered), 4):
        if time.time() >= deadline:
            break
        batch_keys = ordered[start:start + 4]
        batch = [(k, candidates[k][0], candidates[k][2]) for k in batch_keys]
        remaining = max(2.0, deadline - time.time())
        hit = _gdb_watch_keys(pid, batch, min(12.0, remaining))
        if not hit:
            continue
        idx, raw = hit
        keyp, rel, masked = batch[idx]
        if not verify_enc_key(raw, page1_by_rel[rel]):
            continue
        mask = bytes(x ^ y for x, y in zip(raw, masked))
        # Confirm against every context of this database and capture all keys.
        key_map: dict[str, dict[str, str]] = {}
        for kp, (r, salt_hex, _m) in candidates.items():
            cur = _linux_vm_read(pid, kp, KEY_SZ)
            if not cur:
                continue
            key = bytes(x ^ y for x, y in zip(cur, mask))
            if verify_enc_key(key, page1_by_rel[r]):
                key_map[r] = {"enc_key": key.hex(), "salt": salt_hex}
        if key_map:
            return key_map

    return {}


def capture_linux_passphrase_debugger(timeout: int = 180, *, target_pid: int | None = None) -> str:
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Linux debugger passphrase capture requires Linux")
    gdb_bin = shutil.which("gdb")
    lldb_bin = shutil.which("lldb")
    if not gdb_bin and not lldb_bin:
        raise RuntimeError("Neither `gdb` nor `lldb` found. Install gdb (`sudo apt install gdb`) and retry.")
    pids = [pid for pid, _ in _linux_find_wechat_pids(target_pid=target_pid)]
    if not pids:
        raise RuntimeError("Linux WeChat 4.x is not running. Launch WeChat before starting capture.")
    pid = pids[0]
    is_arm = platform.machine().lower() in ("arm64", "aarch64")
    if gdb_bin:
        pw_reg, len_reg = ("$x0", "$w1") if is_arm else ("$rdi", "$esi")
        script = (
            "set pagination off\n"
            "set confirm off\n"
            "set breakpoint pending on\n"
            f"attach {pid}\n"
            f"break PKCS5_PBKDF2_HMAC if {len_reg} == 32\n"
            "commands 1\n"
            "silent\n"
            f"x/32bx {pw_reg}\n"
            "detach\n"
            "quit\n"
            "end\n"
            "continue\n"
        )
        fd, sp = tempfile.mkstemp(suffix=".gdb", prefix="wkr_cap_")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(script)
        cmd = [gdb_bin, "-q", "-batch", "-x", sp]
    else:
        pw_reg, len_reg = ("x0", "x1") if is_arm else ("rdi", "rsi")
        script = (
            "settings set target.preload-symbols false\n"
            f"process attach -p {pid}\n"
            f"breakpoint set -n PKCS5_PBKDF2_HMAC -c '${len_reg} == 32'\n"
            "breakpoint command add 1\n"
            f"memory read --size 1 --count 32 --format x ${pw_reg}\n"
            "detach\n"
            "quit\n"
            "DONE\n"
            "process continue\n"
        )
        fd, sp = tempfile.mkstemp(suffix=".lldb", prefix="wkr_cap_")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(script)
        cmd = ["bash", "-c", f"( cat '{sp}'; sleep {int(timeout)} ) | TERM=dumb {lldb_bin}"]
    return _run_debugger_capture(cmd, sp, timeout, "PKCS5_PBKDF2_HMAC")
