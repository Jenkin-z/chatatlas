"""Read-only WeChat 4.x queries: contacts and per-contact message records."""

from __future__ import annotations

import hashlib
import re
import sqlite3
import xml.etree.ElementTree as ET
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any

from .crypto import DBCache, infer_account_username

_XML_UNSAFE_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_SAFE_MSG_TBL_RE = re.compile(r"^Msg_[0-9a-f]{32}$")

try:
    import zstandard as _zstd
except ImportError:  # pragma: no cover - reported when compressed rows are hit
    _zstd = None

MSG_TYPE_LABELS = {
    1: "text",
    3: "image",
    34: "voice",
    42: "contact_card",
    43: "video",
    47: "emoji",
    48: "location",
    49: "appmsg",
    50: "call",
    10000: "system",
    10002: "revoke",
}

MSG_TYPE_FILTERS = {
    "text": 1,
    "image": 3,
    "voice": 34,
    "video": 43,
    "emoji": 47,
    "location": 48,
    "appmsg": 49,
    "file": 49,
    "link": 49,
    "call": 50,
    "system": 10000,
}


def _ro_connect(db_path: str) -> sqlite3.Connection:
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    return sqlite3.connect(uri, uri=True, timeout=15.0)


def _decompress(content: Any, ct: Any) -> str:
    if content is None:
        return ""
    if ct == 4 and isinstance(content, bytes):
        if _zstd is None:
            return "(zstd_missing: pip install zstandard)"
        try:
            return _zstd.decompress(content).decode("utf-8", errors="replace")
        except Exception:
            return "(zstd_decompress_failed)"
    if isinstance(content, bytes):
        return content.decode("utf-8", errors="replace")
    return str(content)


def _parse_xml(text: str) -> ET.Element | None:
    if not text or len(text) > 200_000 or _XML_UNSAFE_RE.search(text):
        return None
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        return None


def _collapse(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def _split_type(t: Any) -> tuple[int, int]:
    try:
        v = int(t)
    except (TypeError, ValueError):
        return 0, 0
    if v > 0xFFFFFFFF:
        return v & 0xFFFFFFFF, v >> 32
    return v, 0


def parse_time_range(start_time: str = "", end_time: str = "") -> tuple[int | None, int | None]:
    def parse_one(val: str, is_end: bool) -> int | None:
        v = (val or "").strip()
        if not v:
            return None
        for fmt, date_only in (("%Y-%m-%d %H:%M:%S", False), ("%Y-%m-%d %H:%M", False), ("%Y-%m-%d", True)):
            try:
                dt = datetime.strptime(v, fmt)
                if date_only and is_end:
                    dt = dt.replace(hour=23, minute=59, second=59)
                return int(dt.timestamp())
            except ValueError:
                continue
        raise ValueError(f"Invalid time format: {v}. Expected YYYY-MM-DD[ HH:MM[:SS]]")

    return parse_one(start_time, False), parse_one(end_time, True)


class Store:
    def __init__(self, account_dir: Path, keys: dict[str, dict[str, str]], state_dir: Path) -> None:
        self.account_dir = account_dir
        self.db_dir = str(account_dir / "db_storage")
        self._keys = keys
        self.cache = DBCache(keys, self.db_dir, state_dir / "db_cache")
        self._self_username = infer_account_username(account_dir.name)
        self._contacts_cache: list[dict[str, str]] | None = None
        self._names: dict[str, str] = {}

    # ---- Contacts ----

    def _load_contacts(self) -> list[dict[str, str]]:
        if self._contacts_cache is not None:
            return self._contacts_cache
        p = self.cache.get("contact/contact.db")
        contacts: list[dict[str, str]] = []
        if p:
            try:
                with closing(_ro_connect(p)) as conn:
                    rows = conn.execute(
                        "SELECT username, nick_name, remark, alias FROM contact"
                    ).fetchall()
                for username, nick, remark, alias in rows:
                    username = str(username or "")
                    if not username:
                        continue
                    nick = str(nick or "")
                    remark = str(remark or "")
                    alias = str(alias or "")
                    display = remark or nick or username
                    contacts.append({
                        "username": username,
                        "display_name": display,
                        "nick_name": nick,
                        "remark": remark,
                        "alias": alias,
                        "is_group": "@chatroom" in username,
                    })
            except sqlite3.Error:
                contacts = []
        contacts.sort(key=lambda c: c["display_name"].lower())
        self._contacts_cache = contacts
        self._names = {c["username"]: c["display_name"] for c in contacts}
        return contacts

    def _display_sender(self, username: str) -> str:
        if not username:
            return ""
        if username == self._self_username:
            return "我"
        return self._names.get(username, username)

    def list_contacts(self, query: str = "", limit: int = 50) -> list[dict[str, str]]:
        contacts = self._load_contacts()
        q = (query or "").strip().lower()
        if q:
            contacts = [
                c for c in contacts
                if q in c["username"].lower()
                or q in c["nick_name"].lower()
                or q in c["remark"].lower()
                or q in c["alias"].lower()
                or q in c["display_name"].lower()
            ]
        return contacts[: max(1, int(limit))]

    def resolve_contact(self, query: str) -> tuple[str, str]:
        """Resolve a contact by wxid / remark / nickname / alias, or exact match."""
        q = (query or "").strip()
        if not q:
            raise ValueError("Contact query cannot be empty")
        contacts = self._load_contacts()
        ql = q.lower()

        def _exact(c: dict[str, str]) -> bool:
            return ql in {
                c["username"].lower(), c["nick_name"].lower(), c["remark"].lower(),
                c["alias"].lower(), c["display_name"].lower(),
            }

        exact = [c for c in contacts if _exact(c)]
        if len(exact) == 1:
            return exact[0]["username"], exact[0]["display_name"]
        matches = exact or [
            c for c in contacts
            if ql in c["username"].lower() or ql in c["nick_name"].lower()
            or ql in c["remark"].lower() or ql in c["alias"].lower() or ql in c["display_name"].lower()
        ]
        if len(matches) == 1:
            return matches[0]["username"], matches[0]["display_name"]
        if len(matches) > 1:
            preview = "，".join(f"{c['display_name']}({c['username']})" for c in matches[:8])
            raise ValueError(f"联系人 '{q}' 匹配到多个：{preview}。请用更精确的名字或 wxid/username。")
        if q.startswith("wxid_") or q.endswith("@chatroom"):
            return q, q
        raise ValueError(f"未找到联系人 '{q}'。可用 `python3 main.py contacts` 查看联系人列表。")

    # ---- Messages ----

    def _message_db_rels(self) -> list[str]:
        def shard_num(rel: str) -> int:
            m = re.search(r"message_(\d+)\.db$", rel)
            return int(m.group(1)) if m else -1

        rels = [
            k.replace("\\", "/") for k in self._keys
            if re.fullmatch(r"message/message_\d+\.db", k.replace("\\", "/"))
        ]
        rels.sort(key=shard_num, reverse=True)
        return rels

    def _find_tables_for_chat(self, chat_id: str) -> list[tuple[str, str]]:
        tbl = f"Msg_{hashlib.md5(chat_id.encode('utf-8')).hexdigest()}"
        if not _SAFE_MSG_TBL_RE.fullmatch(tbl):
            return []
        hits: list[tuple[int, str, str]] = []
        for rel in self._message_db_rels():
            p = self.cache.get(rel)
            if not p:
                continue
            try:
                with closing(_ro_connect(p)) as conn:
                    exists = conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)
                    ).fetchone()
                    if exists:
                        mx = conn.execute(f"SELECT MAX(create_time) FROM [{tbl}]").fetchone()[0] or 0
                        hits.append((int(mx), p, tbl))
            except sqlite3.Error:
                continue
        hits.sort(key=lambda x: x[0], reverse=True)
        return [(p, tbl) for _, p, tbl in hits]

    def _parse_message(
        self,
        local_id: int,
        local_type: int,
        create_time: int,
        real_sender_id: int,
        raw_content: Any,
        ct: Any,
        chat_id: str,
        is_group: bool,
        id_to_user: dict[int, str],
    ) -> dict[str, Any]:
        content = _decompress(raw_content, ct)
        sender_from_body = ""
        body = content
        if is_group and ":\n" in content:
            sender_from_body, body = content.split(":\n", 1)

        sender_uid = id_to_user.get(real_sender_id, "")
        if is_group:
            if sender_uid and sender_uid != chat_id:
                sender_name = self._display_sender(sender_uid)
            elif sender_from_body:
                sender_name = self._display_sender(sender_from_body)
            else:
                sender_name = ""
        else:
            sender_name = self._display_sender(sender_uid) if sender_uid else ""

        base_type, sub_type = _split_type(local_type)
        msg_type = MSG_TYPE_LABELS.get(base_type, f"type_{base_type}")
        record: dict[str, Any] = {
            "local_id": local_id,
            "time": datetime.fromtimestamp(create_time).strftime("%Y-%m-%d %H:%M:%S"),
            "timestamp": create_time,
            "sender": sender_name,
            "type": msg_type,
            "text": "",
        }

        if base_type == 1:
            record["text"] = body
        elif base_type == 3:
            record["text"] = "[图片]"
        elif base_type == 34:
            record["text"] = "[语音消息]"
        elif base_type == 43:
            record["text"] = "[视频消息]"
        elif base_type == 47:
            record["text"] = "[表情]"
        elif base_type == 48:
            root = _parse_xml(body)
            loc = root.find(".//location") if root is not None else None
            if loc is not None:
                record["text"] = f"[位置] {loc.attrib.get('poiname', '')} {loc.attrib.get('label', '')}".strip()
            else:
                record["text"] = "[位置]"
        elif base_type == 49:
            root = _parse_xml(body)
            appmsg = root.find(".//appmsg") if root is not None else None
            if appmsg is not None:
                title = _collapse(appmsg.findtext("title") or "")
                desc = _collapse(appmsg.findtext("des") or "")
                url = (appmsg.findtext("url") or "").strip()
                try:
                    app_type = int((appmsg.findtext("type") or "").strip() or sub_type)
                except ValueError:
                    app_type = sub_type
                if app_type == 57:
                    record["type"] = "quote"
                    ref = appmsg.find(".//refermsg")
                    ref_name = _collapse(ref.findtext("displayname") or "") if ref is not None else ""
                    ref_body = _collapse(ref.findtext("content") or "") if ref is not None else ""
                    if len(ref_body) > 300:
                        ref_body = ref_body[:300] + "..."
                    record["text"] = title
                    if ref_body:
                        record["quoted"] = {"sender": ref_name, "text": ref_body}
                elif app_type == 6:
                    record["type"] = "file"
                    record["text"] = f"[文件] {title}"
                    record["file_name"] = title
                elif app_type == 19:
                    record["type"] = "merged_forward"
                    record["text"] = f"[合并转发] {title}"
                    if desc:
                        record["description"] = desc
                elif app_type == 5:
                    record["type"] = "link"
                    record["text"] = f"[链接] {title}"
                    if desc:
                        record["description"] = desc
                    if url:
                        record["url"] = url
                elif app_type in (33, 36, 44):
                    record["type"] = "miniprogram"
                    record["text"] = f"[小程序] {title}"
                    if desc:
                        record["description"] = desc
                else:
                    record["type"] = f"appmsg_{app_type}"
                    record["text"] = title or desc or f"[应用消息 type={app_type}]"
                    if url:
                        record["url"] = url
            else:
                record["text"] = body[:500]
        elif base_type == 50:
            root = _parse_xml(body)
            raw_voip = _collapse(root.findtext(".//msg") or "") if root is not None else ""
            record["text"] = f"[通话] {raw_voip}" if raw_voip else "[通话]"
        elif base_type == 10000:
            clean = re.sub(r"<[^>]+>", "", body).strip()
            record["text"] = f"[系统] {clean}" if clean else "[系统消息]"
        elif base_type == 10002:
            clean = re.sub(r"<[^>]+>", "", body).strip()
            record["text"] = f"[撤回/系统] {clean[:200]}"
        elif base_type == 42:
            record["text"] = "[名片]"
        else:
            record["text"] = body[:500] if body else f"[{msg_type}]"
        return record

    def get_messages(
        self,
        chat_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
        msg_type: str = "",
        start_ts: int | None = None,
        end_ts: int | None = None,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        is_group = "@chatroom" in chat_id
        self._load_contacts()
        type_filter = MSG_TYPE_FILTERS.get((msg_type or "").strip().lower())
        if (msg_type or "").strip() and type_filter is None:
            raise ValueError(f"Unknown message type: {msg_type}. Options: {', '.join(MSG_TYPE_FILTERS)}")
        tables = self._find_tables_for_chat(chat_id)
        if not tables:
            return []

        clauses: list[str] = []
        params: list[Any] = []
        if start_ts is not None:
            clauses.append("create_time >= ?")
            params.append(start_ts)
        if end_ts is not None:
            clauses.append("create_time <= ?")
            params.append(end_ts)
        if type_filter is not None:
            clauses.append("(local_type & 0xFFFFFFFF) = ?")
            params.append(type_filter)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        need = limit + offset + 1
        collected: list[tuple[int, int, dict[str, Any]]] = []
        for db_path, tbl in tables:
            try:
                with closing(_ro_connect(db_path)) as conn:
                    id_to_user = {r[0]: r[1] for r in conn.execute("SELECT rowid, user_name FROM Name2Id").fetchall()}
                    rows = conn.execute(
                        f"""
                        SELECT local_id, local_type, create_time, real_sender_id,
                               message_content, WCDB_CT_message_content
                        FROM [{tbl}] {where_sql}
                        ORDER BY create_time DESC, local_id DESC
                        LIMIT ?
                        """,
                        (*params, need),
                    ).fetchall()
                    for row in rows:
                        rec = self._parse_message(
                            int(row[0]), int(row[1]), int(row[2]), int(row[3] or 0),
                            row[4], row[5], chat_id, is_group, id_to_user,
                        )
                        if msg_type.lower() in {"file", "link"} and rec.get("type") != msg_type.lower():
                            continue
                        collected.append((rec["timestamp"], rec["local_id"], rec))
            except sqlite3.Error:
                continue

        collected.sort(key=lambda x: (x[0], x[1]), reverse=True)
        page = collected[offset: offset + limit]
        page.sort(key=lambda x: (x[0], x[1]))
        return [x[2] for x in page]
