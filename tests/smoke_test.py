#!/usr/bin/env python3
"""Offline smoke test: build synthetic SQLCipher-4-style WeChat DBs and query via CLI."""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import sqlite3
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from Crypto.Cipher import AES

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PAGE_SZ = 4096
RESERVE_SZ = 80
SALT_SZ = 16


def _encrypt_sqlcipher_db(plain_path: Path, out_path: Path, pass_bytes: bytes) -> None:
    plain = plain_path.read_bytes()
    assert len(plain) >= PAGE_SZ and len(plain) % PAGE_SZ == 0
    pages = [plain[i: i + PAGE_SZ] for i in range(0, len(plain), PAGE_SZ)]
    salt = os.urandom(SALT_SZ)
    enc_key = hashlib.pbkdf2_hmac("sha512", pass_bytes, salt, 256000, 32)
    out = bytearray()
    for idx, page in enumerate(pages, start=1):
        iv = os.urandom(16)
        cipher = AES.new(enc_key, AES.MODE_CBC, iv)
        if idx == 1:
            ct = cipher.encrypt(page[SALT_SZ: PAGE_SZ - RESERVE_SZ].ljust(PAGE_SZ - SALT_SZ - RESERVE_SZ, b"\x00"))
            out.extend(salt)
            out.extend(ct)
            out.extend(iv)
            mac_salt = bytes(b ^ 0x3A for b in salt)
            mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, 32)
            mac = hmac.new(mac_key, bytes(out[SALT_SZ: PAGE_SZ - 64]), hashlib.sha512)
            mac.update(struct.pack("<I", 1))
            out.extend(mac.digest())
        else:
            ct = cipher.encrypt(page[: PAGE_SZ - RESERVE_SZ])
            out.extend(ct)
            out.extend(iv)
            out.extend(os.urandom(64))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(out[: len(pages) * PAGE_SZ]))


def _make_plain_db(path: Path, setup) -> None:
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA page_size=4096")
    conn.execute("PRAGMA journal_mode=DELETE")
    setup(conn)
    conn.commit()
    conn.close()
    # Rebuild pages with 80-byte reserve space (as SQLCipher/WeChat 4.x does).
    lib = ctypes.CDLL(ctypes.util.find_library("sqlite3"))
    db = ctypes.c_void_p()
    assert lib.sqlite3_open(str(path).encode(), ctypes.byref(db)) == 0
    reserve = ctypes.c_int(80)
    assert lib.sqlite3_file_control(db, b"main", 38, ctypes.byref(reserve)) == 0
    err = ctypes.c_char_p()
    assert lib.sqlite3_exec(db, b"VACUUM", None, None, ctypes.byref(err)) == 0, err.value
    lib.sqlite3_close(db)
    size = path.stat().st_size
    assert size % PAGE_SZ == 0, size
    assert path.read_bytes()[20] == 80


def build_fake_account(base: Path, state: Path) -> Path:
    account = base / "xwechat_files" / "wxid_self_abcd"
    db_dir = account / "db_storage"
    contacts_plain = base / "plain_contact.db"

    def setup_contacts(conn: sqlite3.Connection) -> None:
        conn.execute("CREATE TABLE contact (username TEXT, nick_name TEXT, remark TEXT, alias TEXT)")
        conn.executemany(
            "INSERT INTO contact VALUES (?, ?, ?, ?)",
            [
                ("wxid_alice_1234", "张三", "阿三", "alice_wx"),
                ("wxid_bob_5678", "李四", "", ""),
                ("12345678@chatroom", "测试群", "", ""),
            ],
        )

    _make_plain_db(contacts_plain, setup_contacts)
    msg_plain = base / "plain_message.db"
    chat_alice = "wxid_alice_1234"
    chat_group = "12345678@chatroom"
    tbl_alice = "Msg_" + hashlib.md5(chat_alice.encode()).hexdigest()
    tbl_group = "Msg_" + hashlib.md5(chat_group.encode()).hexdigest()
    now = 1_700_000_000

    def setup_messages(conn: sqlite3.Connection) -> None:
        conn.execute("CREATE TABLE Name2Id (user_name TEXT)")
        for uid in (chat_alice, chat_group, "wxid_bob_5678", "wxid_self"):
            conn.execute("INSERT INTO Name2Id(user_name) VALUES (?)", (uid,))
        for tbl in (tbl_alice, tbl_group):
            conn.execute(
                f"CREATE TABLE {tbl} (local_id INTEGER, local_type INTEGER, create_time INTEGER, "
                "real_sender_id INTEGER, message_content TEXT, WCDB_CT_message_content INTEGER)"
            )
        # Alice private chat: sender ids 1 (alice), 4 (self)
        conn.executemany(
            f"INSERT INTO {tbl_alice} VALUES (?, ?, ?, ?, ?, ?)",
            [
                (1, 1, now + 1, 1, "你好", 0),
                (2, 3, now + 2, 1, "<msg><img md5=\"abcdef\"/></msg>", 0),
                (3, 43, now + 3, 4, "<msg><videomsg/></msg>", 0),
                (4, 34, now + 4, 1, "<msg><voicemsg/></msg>", 0),
                (5, 49, now + 5, 1,
                 '<msg><appmsg><title>需求.pdf</title><type>6</type></appmsg></msg>', 0),
                (6, 47, now + 6, 4, "<msg><emoji/></msg>", 0),
            ],
        )
        # Group chat: Name2Id rowid 1=alice, 2=group, 3=bob, 4=self;
        # message 3 has real_sender_id=0 and falls back to body prefix.
        conn.executemany(
            f"INSERT INTO {tbl_group} VALUES (?, ?, ?, ?, ?, ?)",
            [
                (1, 1, now + 10, 1, "群里好", 0),
                (2, 3, now + 11, 3, "<msg><img/></msg>", 0),
                (3, 1, now + 12, 0, "wxid_alice_1234:\n前缀识别", 0),
            ],
        )

    _make_plain_db(msg_plain, setup_messages)

    pass_hex = os.urandom(32).hex()
    pass_bytes = bytes.fromhex(pass_hex)
    _encrypt_sqlcipher_db(contacts_plain, db_dir / "contact" / "contact.db", pass_bytes)
    _encrypt_sqlcipher_db(msg_plain, db_dir / "message" / "message_0.db", pass_bytes)
    state.mkdir(parents=True, exist_ok=True)
    (state / "passphrase.json").write_text(json.dumps({"passphrase": pass_hex}), encoding="utf-8")
    return account


def run_cli(*args: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), *args],
        capture_output=True, text=True, cwd=str(ROOT), check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"CLI failed rc={proc.returncode}\nargs={args}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return proc


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="wkr_smoke_") as td:
        base = Path(td)
        account = build_fake_account(base, base / "state")
        common = ["--account-dir", str(account), "--state-dir", str(base / "state")]

        out = run_cli("contacts", *common, "--json")
        contacts = json.loads(out.stdout)
        assert any(c["username"] == "wxid_alice_1234" and c["display_name"] == "阿三" for c in contacts), contacts
        assert any(c["username"] == "12345678@chatroom" for c in contacts), contacts

        out = run_cli("messages", "阿三", *common, "--json")
        data = json.loads(out.stdout)
        assert data["chat_id"] == "wxid_alice_1234"
        msgs = data["messages"]
        by_id = {m["local_id"]: m for m in msgs}
        assert by_id[1]["sender"] == "阿三" and by_id[1]["text"] == "你好"
        assert by_id[2]["sender"] == "阿三" and by_id[2]["type"] == "image" and by_id[2]["text"] == "[图片]"
        assert by_id[3]["sender"] == "我" and by_id[3]["type"] == "video"
        assert by_id[4]["sender"] == "阿三" and by_id[4]["type"] == "voice"
        assert by_id[5]["sender"] == "阿三" and by_id[5]["type"] == "file" and by_id[5]["file_name"] == "需求.pdf"
        assert by_id[6]["sender"] == "我" and by_id[6]["type"] == "emoji"

        out = run_cli("messages", "测试群", *common, "--json")
        gmsgs = {m["local_id"]: m for m in json.loads(out.stdout)["messages"]}
        assert gmsgs[1]["sender"] == "阿三" and gmsgs[1]["text"] == "群里好"
        assert gmsgs[2]["sender"] == "李四" and gmsgs[2]["type"] == "image"
        assert gmsgs[3]["sender"] == "阿三" and gmsgs[3]["text"] == "前缀识别"

        out = run_cli("messages", "阿三", *common, "--type", "video", "--json")
        vdata = json.loads(out.stdout)
        assert len(vdata["messages"]) == 1 and vdata["messages"][0]["sender"] == "我", vdata

        text_out = run_cli("messages", "阿三", *common)
        assert "阿三: [图片]" in text_out.stdout and "我: [视频消息]" in text_out.stdout
        assert (base / "state" / "keys.json").is_file()
        print("SMOKE OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
