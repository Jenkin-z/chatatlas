"""WeChat 4.x account discovery, SQLCipher 4 page/WAL decryption and local cache."""

from __future__ import annotations

import ctypes
import hashlib
import hmac as hmac_mod
import json
import os
import re
import struct
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from Crypto.Cipher import AES

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
RESERVE_SZ = 80  # IV(16) + HMAC-SHA512(64)
SQLITE_HDR = b"SQLite format 3\x00"
WAL_HEADER_SZ = 32
WAL_FRAME_HEADER_SZ = 24

DBRecord = tuple[str, str, int, str, bytes]  # rel, abs_path, size, salt_hex, page1


# ------------------------------------------------------------
# Paths / permissions
# ------------------------------------------------------------

def user_home() -> Path:
    """Resolve invoking user's home even when the setup command runs via sudo."""
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if os.name != "nt" and sudo_user and sudo_user != "root":
        try:
            import pwd

            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except Exception:
            pass
    return Path.home()


def default_state_root() -> Path:
    env = (os.environ.get("CHATATLAS_HOME", "") or os.environ.get("WECHAT_READER_HOME", "")).strip()
    if env:
        return Path(env).expanduser()
    return user_home() / ".chatatlas"


def safe_slug(name: str) -> str:
    slug = re.sub(r"[^0-9A-Za-z._-]+", "_", (name or "").strip()).strip("._-")
    return slug or "default"


def fix_ownership_and_mode(path: Path, mode: int = 0o600) -> None:
    if os.name == "nt":
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    sudo_uid = os.environ.get("SUDO_UID", "").strip()
    sudo_gid = os.environ.get("SUDO_GID", "").strip()
    if sudo_uid.isdigit() and sudo_gid.isdigit():
        try:
            os.chown(path, int(sudo_uid), int(sudo_gid))
        except OSError:
            pass


def write_json_atomic(path: Path, data: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fix_ownership_and_mode(path.parent, 0o700)
    tmp = Path(f"{path}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    fix_ownership_and_mode(tmp, mode)
    os.replace(tmp, path)
    fix_ownership_and_mode(path, mode)


# ------------------------------------------------------------
# WeChat 4.x account discovery
# ------------------------------------------------------------

def _linux_xdg_documents_dir(home: Path) -> Path | None:
    env_docs = os.environ.get("XDG_DOCUMENTS_DIR", "").strip()
    if env_docs:
        expanded = env_docs.replace("$HOME", str(home)).replace("${HOME}", str(home))
        return Path(expanded).expanduser()
    cfg = home / ".config" / "user-dirs.dirs"
    if cfg.is_file():
        try:
            for raw_line in cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or not line.startswith("XDG_DOCUMENTS_DIR="):
                    continue
                val = line.split("=", 1)[1].strip().strip('"').strip("'")
                if val:
                    val = val.replace("$HOME", str(home)).replace("${HOME}", str(home))
                    return Path(val).expanduser()
        except OSError:
            pass
    return None


def candidate_xwechat_roots() -> list[Path]:
    home = user_home()
    roots: list[Path] = []
    if sys.platform == "darwin":
        container = home / "Library" / "Containers" / "com.tencent.xinWeChat" / "Data"
        roots.extend([
            container / "Documents" / "xwechat_files",
            container / "Library" / "Application Support" / "com.tencent.xinWeChat" / "xwechat_files",
            home / "Documents" / "xwechat_files",
        ])
    elif sys.platform.startswith("linux"):
        xdg_docs = _linux_xdg_documents_dir(home)
        if xdg_docs is not None:
            roots.append(xdg_docs / "xwechat_files")
        roots.extend([
            home / "Documents" / "xwechat_files",
            home / "文档" / "xwechat_files",
            home / "xwechat_files",
            home / ".local" / "share" / "xwechat_files",
            home / ".var" / "app" / "com.tencent.WeChat" / "xwechat_files",
            home / ".var" / "app" / "com.tencent.WeChat" / "Documents" / "xwechat_files",
            home / ".var" / "app" / "com.tencent.WeChat" / "文档" / "xwechat_files",
            home / ".var" / "app" / "com.tencent.WeChat" / "data" / "xwechat_files",
            home / "snap" / "wechat" / "current" / "Documents" / "xwechat_files",
            home / "snap" / "wechat" / "common" / "xwechat_files",
        ])
    else:
        roots.append(home / "Documents" / "xwechat_files")
        if os.name == "nt":
            try:
                buf = ctypes.create_unicode_buffer(260)
                ctypes.windll.shell32.SHGetFolderPathW(None, 5, None, 0, buf)
                if buf.value:
                    sh_docs = Path(buf.value) / "xwechat_files"
                    if sh_docs not in roots:
                        roots.append(sh_docs)
            except Exception:
                pass

    deduped: list[Path] = []
    seen: set[Path] = set()
    for r in roots:
        if r not in seen:
            seen.add(r)
            deduped.append(r)
    return deduped


def infer_account_username(account_dir_name: str) -> str:
    m = re.fullmatch(r"(.+)_([0-9a-fA-F]{4,})", account_dir_name or "")
    return m.group(1) if m else (account_dir_name or "")


def discover_accounts() -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for root in candidate_xwechat_roots():
        if not root.is_dir():
            continue
        try:
            children = list(root.iterdir())
        except OSError:
            continue
        for child in children:
            if not child.is_dir() or child.name.lower() in {"all_users", "backup", "applet", "wxid_anonymous"}:
                continue
            db_storage = child / "db_storage"
            if not db_storage.is_dir():
                continue
            try:
                resolved_key = str(child.resolve(strict=False))
                if os.name == "nt":
                    resolved_key = resolved_key.lower()
            except OSError:
                resolved_key = str(child)
            if resolved_key in seen_paths:
                continue
            seen_paths.add(resolved_key)
            try:
                mtime = (db_storage / "session" / "session.db").stat().st_mtime
            except OSError:
                try:
                    mtime = db_storage.stat().st_mtime
                except OSError:
                    mtime = 0.0
            found.append({
                "account_id": child.name,
                "username": infer_account_username(child.name),
                "account_dir": str(child),
                "last_active": datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S") if mtime > 0 else "",
                "mtime": mtime,
            })
    found.sort(key=lambda item: item["mtime"], reverse=True)
    return found


def resolve_account(configured_dir: str = "", account: str = "") -> Path | None:
    """Resolve `<wxid>/db_storage` account folder by explicit path or auto-discovery."""
    configured_dir = configured_dir or os.environ.get("WECHAT_ACCOUNT_DIR", "")
    account = account or os.environ.get("WECHAT_ACCOUNT", "")
    if configured_dir:
        p = Path(configured_dir).expanduser()
        if (p / "db_storage").is_dir():
            return p
        if p.name == "db_storage" and p.is_dir():
            return p.parent
        if p.is_dir():
            return p
        return None

    accounts = discover_accounts()
    if not accounts:
        return None
    flt = (account or "").strip()
    if flt:
        al = flt.lower()
        for item in accounts:
            if item["account_id"].lower() == al or item["username"].lower() == al:
                return Path(item["account_dir"])
        for item in accounts:
            if al in item["account_id"].lower() or al in item["username"].lower():
                return Path(item["account_dir"])
        return None
    return Path(accounts[0]["account_dir"])


def account_state_dir(account_dir: Path, state_root: Path | None = None) -> Path:
    root = state_root or default_state_root()
    return root / "accounts" / safe_slug(account_dir.name)


# ------------------------------------------------------------
# SQLCipher 4 primitives
# ------------------------------------------------------------

def collect_db_files(db_dir: str) -> tuple[list[DBRecord], dict[str, list[str]]]:
    """Walk db_storage and collect SQLCipher `.db` files with page 1 and salt."""
    db_files: list[DBRecord] = []
    salt_to_dbs: dict[str, list[str]] = {}
    for root, _, files in os.walk(db_dir):
        for name in files:
            if not name.endswith(".db") or name.endswith("-wal") or name.endswith("-shm"):
                continue
            fp = os.path.join(root, name)
            try:
                sz = os.path.getsize(fp)
            except OSError:
                continue
            if sz < PAGE_SZ:
                continue
            try:
                with open(fp, "rb") as f:
                    page1 = f.read(PAGE_SZ)
            except OSError:
                continue
            if len(page1) < PAGE_SZ:
                continue
            rel = os.path.relpath(fp, db_dir).replace("\\", "/")
            salt_hex = page1[:SALT_SZ].hex()
            db_files.append((rel, fp, sz, salt_hex, page1))
            salt_to_dbs.setdefault(salt_hex, []).append(rel)
    db_files.sort(key=lambda r: r[0])
    return db_files, salt_to_dbs


def verify_enc_key(enc_key: bytes, page1: bytes) -> bool:
    """Verify SQLCipher 4 (HMAC-SHA512) or 3.9+ (HMAC-SHA1) page 1 MAC."""
    if len(enc_key) != KEY_SZ or len(page1) < PAGE_SZ:
        return False
    salt = page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    try:
        mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)
        hmac_data = page1[SALT_SZ: PAGE_SZ - RESERVE_SZ + 16]
        stored_hmac = page1[PAGE_SZ - 64: PAGE_SZ]
        hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha512)
        hm.update(struct.pack("<I", 1))
        if hm.digest() == stored_hmac:
            return True
    except Exception:
        pass
    try:
        mac_key = hashlib.pbkdf2_hmac("sha1", enc_key, mac_salt, 64000, dklen=KEY_SZ)
        hmac_data = page1[SALT_SZ: PAGE_SZ - 32]
        stored_hmac = page1[PAGE_SZ - 32: PAGE_SZ - 12]
        hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha1)
        hm.update(struct.pack("<I", 1))
        return hm.digest()[:20] == stored_hmac
    except Exception:
        return False


def derive_keys(passphrase_hex: str, db_files: list[DBRecord]) -> dict[str, dict[str, str]]:
    """Derive per-salt SQLCipher 4 keys offline: PBKDF2-HMAC-SHA512(passphrase, salt, 256000)."""
    clean = (passphrase_hex or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", clean):
        raise ValueError("Passphrase must be a 64-char hex string (32 bytes)")
    pass_bytes = bytes.fromhex(clean)
    salt_cache: dict[str, str] = {}
    by_salt: dict[str, list[DBRecord]] = {}
    for rec in db_files:
        by_salt.setdefault(rec[3], []).append(rec)
    result: dict[str, dict[str, str]] = {}
    for salt_hex, recs in by_salt.items():
        if salt_hex not in salt_cache:
            enc_key = hashlib.pbkdf2_hmac("sha512", pass_bytes, bytes.fromhex(salt_hex), 256000, dklen=KEY_SZ)
            if not any(verify_enc_key(enc_key, r[4]) for r in recs):
                continue
            salt_cache[salt_hex] = enc_key.hex()
        for rel, _fp, _sz, _salt, _p1 in recs:
            result[rel] = {"enc_key": salt_cache[salt_hex], "salt": salt_hex}
    return result


def load_key_file(path: Path) -> dict[str, dict[str, str]]:
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    mapping = raw.get("keys", raw) if isinstance(raw, dict) else {}
    out: dict[str, dict[str, str]] = {}
    for rel, info in (mapping or {}).items():
        if not isinstance(rel, str) or rel.startswith("_") or not isinstance(info, dict):
            continue
        enc_key = str(info.get("enc_key", "")).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", enc_key):
            continue
        out[rel.replace("\\", "/")] = {
            "enc_key": enc_key,
            "salt": str(info.get("salt", "")).strip().lower(),
        }
    return out


def save_key_file(path: Path, keys: dict[str, dict[str, str]]) -> None:
    write_json_atomic(path, {"version": 1, "keys": keys}, mode=0o600)


def verify_cached_keys(keys: dict[str, dict[str, str]], db_files: list[DBRecord]) -> dict[str, dict[str, str]]:
    valid: dict[str, dict[str, str]] = {}
    for rel, _fp, _sz, _salt, p1 in db_files:
        info = keys.get(rel)
        if info and verify_enc_key(bytes.fromhex(info["enc_key"]), p1):
            valid[rel] = info
    return valid


def decrypt_page(enc_key: bytes, page_data: bytes, pgno: int) -> bytes:
    iv = page_data[PAGE_SZ - RESERVE_SZ: PAGE_SZ - RESERVE_SZ + 16]
    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    if pgno == 1:
        decrypted = cipher.decrypt(page_data[SALT_SZ: PAGE_SZ - RESERVE_SZ])
        return SQLITE_HDR + decrypted + b"\x00" * RESERVE_SZ
    decrypted = cipher.decrypt(page_data[: PAGE_SZ - RESERVE_SZ])
    return decrypted + b"\x00" * RESERVE_SZ


def full_decrypt(db_path: str, out_path: str, enc_key: bytes) -> int:
    """Decrypt a whole SQLCipher 4 DB to an atomic plaintext copy."""
    file_size = os.path.getsize(db_path)
    total_pages = file_size // PAGE_SZ
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    tmp_out = out_path + f".tmp.{os.getpid()}"
    chunk_pages = 256
    zero_res = b"\x00" * RESERVE_SZ
    try:
        with open(db_path, "rb") as fin, open(tmp_out, "wb") as fout:
            pgno = 1
            while pgno <= total_pages:
                n_pages = min(chunk_pages, total_pages - pgno + 1)
                raw = fin.read(n_pages * PAGE_SZ)
                if not raw:
                    break
                actual = len(raw) // PAGE_SZ
                out_parts = []
                for i in range(actual):
                    page = raw[i * PAGE_SZ:(i + 1) * PAGE_SZ]
                    iv = page[PAGE_SZ - RESERVE_SZ: PAGE_SZ - RESERVE_SZ + 16]
                    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
                    if pgno == 1:
                        dec = cipher.decrypt(page[SALT_SZ: PAGE_SZ - RESERVE_SZ])
                        out_parts.append(SQLITE_HDR + dec + zero_res)
                    else:
                        dec = cipher.decrypt(page[: PAGE_SZ - RESERVE_SZ])
                        out_parts.append(dec + zero_res)
                    pgno += 1
                fout.write(b"".join(out_parts))
        os.replace(tmp_out, out_path)
    except Exception:
        try:
            os.remove(tmp_out)
        except OSError:
            pass
        raise
    return total_pages


def decrypt_wal(wal_path: str, out_path: str, enc_key: bytes) -> int:
    """Patch all valid encrypted WAL frames onto the plaintext cache DB."""
    if not os.path.exists(wal_path):
        return 0
    wal_size = os.path.getsize(wal_path)
    if wal_size <= WAL_HEADER_SZ:
        return 0
    patched = 0
    with open(wal_path, "rb") as wf, open(out_path, "r+b") as df:
        wal_hdr = wf.read(WAL_HEADER_SZ)
        if len(wal_hdr) < WAL_HEADER_SZ:
            return 0
        wal_salt1, wal_salt2 = struct.unpack(">II", wal_hdr[16:24])
        frame_size = WAL_FRAME_HEADER_SZ + PAGE_SZ
        pos = WAL_HEADER_SZ
        while pos + frame_size <= wal_size:
            fh = wf.read(WAL_FRAME_HEADER_SZ)
            ep = wf.read(PAGE_SZ)
            if len(fh) < WAL_FRAME_HEADER_SZ or len(ep) < PAGE_SZ:
                break
            pgno = struct.unpack(">I", fh[0:4])[0]
            frame_salt1, frame_salt2 = struct.unpack(">II", fh[8:16])
            pos += frame_size
            if pgno == 0 or pgno > 2_000_000:
                continue
            if frame_salt1 != wal_salt1 or frame_salt2 != wal_salt2:
                continue
            df.seek((pgno - 1) * PAGE_SZ)
            df.write(decrypt_page(enc_key, ep, pgno))
            patched += 1
    return patched


class DBCache:
    """mtime/size-checked plaintext SQLite cache for decrypted WeChat DBs."""

    def __init__(self, keys: dict[str, dict[str, str]], db_dir: str, cache_dir: Path) -> None:
        self._keys = keys
        self._db_dir = db_dir
        self._cache_dir = cache_dir
        self._meta_file = cache_dir / "_cache.json"
        self._meta: dict[str, dict[str, Any]] = {}
        cache_dir.mkdir(parents=True, exist_ok=True)
        if self._meta_file.is_file():
            try:
                self._meta = json.loads(self._meta_file.read_text(encoding="utf-8"))
            except Exception:
                self._meta = {}

    def _cache_path(self, rel_key: str) -> str:
        norm = rel_key.replace("\\", "/")
        h = hashlib.md5(norm.encode("utf-8")).hexdigest()[:12]
        return str(self._cache_dir / f"{Path(norm).stem}_{h}.db")

    def _save_meta(self) -> None:
        try:
            tmp = str(self._meta_file) + ".tmp"
            Path(tmp).write_text(json.dumps(self._meta, indent=2), encoding="utf-8")
            os.replace(tmp, self._meta_file)
        except OSError:
            pass

    def get(self, rel_key: str) -> str | None:
        norm = rel_key.replace("\\", "/")
        info = self._keys.get(norm)
        if not info:
            return None
        db_path = os.path.join(self._db_dir, *norm.split("/"))
        if not os.path.exists(db_path):
            return None
        wal_path = db_path + "-wal"
        try:
            db_st = os.stat(db_path)
            wal_st = os.stat(wal_path) if os.path.exists(wal_path) else None
        except OSError:
            return None
        out_path = self._cache_path(norm)
        prev = self._meta.get(norm)
        if (
            prev
            and os.path.exists(out_path)
            and prev.get("db_mt") == db_st.st_mtime
            and prev.get("db_sz") == db_st.st_size
            and prev.get("wal_mt") == (wal_st.st_mtime if wal_st else 0.0)
            and prev.get("wal_sz") == (wal_st.st_size if wal_st else 0)
        ):
            return out_path

        enc_key = bytes.fromhex(info["enc_key"])
        full_decrypt(db_path, out_path, enc_key)
        if wal_st:
            decrypt_wal(wal_path, out_path, enc_key)
        self._meta[norm] = {
            "db_mt": db_st.st_mtime,
            "db_sz": db_st.st_size,
            "wal_mt": wal_st.st_mtime if wal_st else 0.0,
            "wal_sz": wal_st.st_size if wal_st else 0,
            "path": out_path,
        }
        self._save_meta()
        return out_path
