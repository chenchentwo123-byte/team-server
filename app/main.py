#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Team journal, deployable with one command.

One shared daily log for a small team. Records live in PostgreSQL so they can
be grouped and ordered; sessions live in Redis so a restart does not log
everyone out. The personal edition in the parent directory is untouched.

Plain HTTP. Run it only on a network you trust, never exposed to the internet.
"""
from __future__ import annotations

import io
import os
import re
import secrets
import zipfile
from datetime import date, datetime, timedelta

import psycopg
import redis
from fastapi import FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
REDIS_URL = os.environ["REDIS_URL"]
ADMIN_NAME = os.environ.get("ADMIN_NAME", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "")
BEHIND_HTTPS = os.environ.get("BEHIND_HTTPS", "0") == "1"

PORT = 8876
SESSION_HOURS = 24
MAX_TEXT = 20000
MAX_FILE = 8 * 1024 * 1024
IMAGE_MIME = {"image/png", "image/jpeg", "image/gif", "image/webp"}
LOGIN_LIMIT = 8
LOGIN_WINDOW = 600

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
USER_RE = re.compile(r"^[A-Za-z0-9_\-一-龥]{1,32}$")
KEY_MARKERS = ("结论", "实测", "发现", "风险", "未达", "不行", "解决了", "已解决")
NUM_RE = re.compile(r"\d+(?:\.\d+)?\s?(?:ms|s|%|MB|GB)")
WEEK_CN = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"]

app = FastAPI()
rds = redis.Redis.from_url(REDIS_URL, decode_responses=True)


def db():
    return psycopg.connect(DATABASE_URL)


def weekday_cn(d: str) -> str:
    try:
        return WEEK_CN[date.fromisoformat(d).weekday()]
    except ValueError:
        return ""


def valid_date(d: str) -> bool:
    if not DATE_RE.match(d or ""):
        return False
    try:
        date.fromisoformat(d)
        return True
    except ValueError:
        return False


# ---- schema and seed --------------------------------------------------------
SCHEMA = """
create table if not exists users (
    name text primary key,
    password text not null,
    role text not null default 'member',
    position integer not null default 0,
    created_at timestamptz not null default now()
);
create table if not exists entries (
    id bigserial primary key,
    day date not null,
    author text not null references users(name),
    body text not null,
    created_at timestamptz not null default now()
);
create index if not exists entries_day on entries(day);
create table if not exists matters (
    name text primary key,
    keywords text not null default '',
    position integer not null default 0
);
alter table users add column if not exists active boolean not null default true;
create table if not exists audit (
    id bigserial primary key,
    at timestamptz not null default now(),
    who text not null,
    action text not null,
    detail text not null default ''
);
create table if not exists comments (
    id bigserial primary key,
    entry_id bigint not null references entries(id) on delete cascade,
    author text not null references users(name),
    body text not null,
    created_at timestamptz not null default now()
);
create table if not exists files (
    id bigserial primary key,
    entry_id bigint not null references entries(id) on delete cascade,
    name text not null,
    mime text not null,
    data bytea not null,
    size integer not null
);
"""


def seed() -> None:
    with db() as conn, conn.cursor() as cur:
        cur.execute(SCHEMA)
        cur.execute("select count(*) from users")
        if cur.fetchone()[0] == 0 and ADMIN_PASS:
            cur.execute(
                "insert into users (name, password, role, position) values (%s, %s, 'admin', 0)",
                (ADMIN_NAME, hash_password(ADMIN_PASS)))


@app.on_event("startup")
def on_startup() -> None:
    seed()


# ---- passwords and sessions --------------------------------------------------
def hash_password(password: str, salt: str = "") -> str:
    import hashlib
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                 bytes.fromhex(salt), 200000).hex()
    return f"{salt}${digest}"


def check_password(password: str, stored: str) -> bool:
    import hmac as _hmac
    salt = stored.split("$", 1)[0]
    return _hmac.compare_digest(hash_password(password, salt), stored)


def new_session(name: str, role: str) -> str:
    token = secrets.token_hex(24)
    rds.hset(f"sess:{token}", mapping={"name": name, "role": role})
    rds.expire(f"sess:{token}", SESSION_HOURS * 3600)
    return token


def who(request: Request) -> dict | None:
    token = request.cookies.get("wlteam", "")
    if not token or not re.fullmatch(r"[0-9a-f]+", token):
        return None
    data = rds.hgetall(f"sess:{token}")
    return data or None


def audit(who: str, action: str, detail: str) -> None:
    with db() as conn, conn.cursor() as cur:
        cur.execute("insert into audit (who, action, detail) values (%s, %s, %s)",
                    (who, action, detail[:500]))


def require(request: Request, admin: bool = False) -> dict:
    sess = who(request)
    if not sess:
        raise HTTPException(401, "未登录")
    if admin and sess.get("role") != "admin":
        raise HTTPException(403, "需要管理员")
    return sess


def cookie_flags() -> dict:
    return {"httponly": True, "samesite": "lax", "secure": BEHIND_HTTPS,
            "max_age": SESSION_HOURS * 3600, "path": "/"}


def locked(ip: str) -> bool:
    try:
        return int(rds.get(f"fail:{ip}") or 0) >= LOGIN_LIMIT
    except redis.RedisError:
        return False


def record_failure(ip: str) -> None:
    key = f"fail:{ip}"
    count = rds.incr(key)
    if count == 1:
        rds.expire(key, LOGIN_WINDOW)


# ---- records ----------------------------------------------------------------
def list_days() -> list:
    with db() as conn, conn.cursor() as cur:
        cur.execute("""
            select day, author, id, body, position, files from (
                select e.day, e.author, e.id, e.body, u.position,
                       coalesce(array_agg(f.id) filter (where f.id is not null), '{}') as files
                from entries e join users u on u.name = e.author
                left join files f on f.entry_id = e.id
                group by e.day, e.author, e.id, e.body, u.position
            ) s order by day desc, position, author, id
        """)
        rows = cur.fetchall()
    days: dict[str, dict] = {}
    for day, author, eid, body, _pos, fids in rows:
        d = day.isoformat()
        bucket = days.setdefault(d, {"date": d, "weekday": weekday_cn(d), "people": {}})
        bucket["people"].setdefault(author, []).append(
            {"id": eid, "text": body, "files": list(fids), "comments": []})
    ids = [e["id"] for b in days.values() for es in b["people"].values() for e in es]
    if ids:
        with db() as conn, conn.cursor() as cur:
            cur.execute("select id, entry_id, author, body from comments where entry_id = any(%s) order by id",
                        (ids,))
            by_entry: dict[int, list] = {}
            for cid, eid, author, body in cur.fetchall():
                by_entry.setdefault(eid, []).append({"id": cid, "user": author, "text": body})
        for b in days.values():
            for es in b["people"].values():
                for e in es:
                    e["comments"] = by_entry.get(e["id"], [])
    out = []
    for d, bucket in days.items():
        out.append({"date": d, "weekday": bucket["weekday"],
                    "people": [{"user": u, "entries": es} for u, es in bucket["people"].items()]})
    return out


def missing(start: str, end: str) -> list:
    with db() as conn, conn.cursor() as cur:
        cur.execute("select name from users order by position, name")
        names = [r[0] for r in cur.fetchall()]
        cur.execute("select distinct day, author from entries where day between %s and %s",
                    (start, end))
        wrote: dict[str, set] = {}
        for day, author in cur.fetchall():
            wrote.setdefault(day.isoformat(), set()).add(author)
    out = []
    cur_day = date.fromisoformat(start)
    last = date.fromisoformat(end)
    while cur_day <= last:
        if cur_day.weekday() < 5:
            d = cur_day.isoformat()
            absent = [n for n in names if n not in wrote.get(d, set())]
            if absent:
                out.append({"date": d, "weekday": weekday_cn(d), "absent": absent})
        cur_day += timedelta(days=1)
    return out


# ---- matters and reports ------------------------------------------------------
def matters() -> list:
    with db() as conn, conn.cursor() as cur:
        cur.execute("select name, keywords from matters order by position, name")
        return [{"name": n, "keywords": [k for k in ks.split("、") if k]} for n, ks in cur.fetchall()]


def entry_matters(text: str, items: list) -> list:
    low = text.lower()
    hit = []
    for m in items:
        keys = m["keywords"] or [m["name"]]
        if any(k and k.lower() in low for k in keys):
            hit.append(m["name"])
    return list(dict.fromkeys(hit))


def key_lines(text: str) -> list:
    sentences = [s.strip() for s in re.split(r"[。；\n]", " ".join(text.split())) if s.strip()]
    return [s for s in sentences if any(m in s for m in KEY_MARKERS) or NUM_RE.search(s)][:3]


def build_report(start: str, end: str) -> str:
    items = matters()
    rows = []
    for day in list_days():
        if not start <= day["date"] <= end:
            continue
        for person in day["people"]:
            for e in person["entries"]:
                rows.append({"date": day["date"], "user": person["user"], "text": e["text"],
                             "matters": entry_matters(e["text"], items)})
    lines = [f"# 团队周报 {start} ~ {end}", ""]
    groups: dict[str, list] = {}
    ungrouped = []
    for r in rows:
        (groups.setdefault(r["matters"][0], []) if r["matters"] else ungrouped).append(r)
    for name, group in groups.items():
        lines += [f"## {name}", ""]
        by_user: dict[str, list] = {}
        for r in group:
            by_user.setdefault(r["user"], []).append(r)
        for user, own in by_user.items():
            lines.append(f"- **{user}**")
            for r in own:
                lines.append(f"  - {r['date']} {' '.join(r['text'].split())}")
        lines.append("")
    if ungrouped:
        lines += ["## 其他", ""]
        for r in ungrouped:
            lines.append(f"- {r['date']} {r['user']} {' '.join(r['text'].split())}")
        lines.append("")
    gone = missing(start, end)
    if gone:
        lines += ["## 未写记录", ""]
        for g in gone:
            lines.append(f"- {g['date']} {g['weekday']}：{'、'.join(g['absent'])}")
        lines.append("")
    people = {r["user"] for r in rows}
    lines += [f"共 {len(people)} 人 / {len(rows)} 条记录。", ""]
    return "\n".join(lines)


def build_export(start: str, end: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for day in list_days():
            if not start <= day["date"] <= end:
                continue
            for person in day["people"]:
                text = [f"# {day['date']} {day['weekday']} {person['user']}", ""]
                for i, e in enumerate(person["entries"], 1):
                    text += [f"## {i}", "", e["text"], ""]
                    for fid in e.get("files", []):
                        with db() as conn, conn.cursor() as cur:
                            cur.execute("select mime, data from files where id = %s", (fid,))
                            row = cur.fetchone()
                        if not row:
                            continue
                        ext = {"image/png": "png", "image/jpeg": "jpg",
                               "image/gif": "gif", "image/webp": "webp"}.get(row[0], "img")
                        z.writestr(f"files/{fid}.{ext}", bytes(row[1]))
                        text.append(f"![图片](../../files/{fid}.{ext})")
                        text.append("")
                z.writestr(f"days/{day['date']}/{person['user']}.md",
                           "\n".join(text).rstrip() + "\n")
        z.writestr(f"reports/team-{start}.md", build_report(start, end))
    return buf.getvalue()


# ---- routes -------------------------------------------------------------------
class LoginIn(BaseModel):
    name: str
    password: str


class EntryIn(BaseModel):
    date: str
    text: str


class DeleteIn(BaseModel):
    id: int


class EditIn(BaseModel):
    id: int
    text: str


class CommentIn(BaseModel):
    entry_id: int
    text: str


class ReportIn(BaseModel):
    start: str
    end: str


class UserIn(BaseModel):
    name: str
    password: str
    role: str = "member"


class PasswordIn(BaseModel):
    name: str
    password: str


class OrderIn(BaseModel):
    names: list[str]


class MattersIn(BaseModel):
    matters: list[dict]


@app.get("/api/health")
def health():
    return {"app": "worklog-team", "ok": True}


@app.get("/api/me")
def me(request: Request):
    return who(request) or {"name": None}


@app.post("/api/login")
def login(body: LoginIn, request: Request, response: Response):
    ip = request.client.host if request.client else "?"
    if locked(ip):
        raise HTTPException(429, "尝试次数过多，请稍后再试")
    with db() as conn, conn.cursor() as cur:
        cur.execute("select name, password, role, active from users where name = %s", (body.name,))
        row = cur.fetchone()
    if not row or not row[3] or not check_password(body.password, row[1]):
        record_failure(ip)
        raise HTTPException(401, "用户名或密码错误")
    token = new_session(row[0], row[2])
    response.set_cookie("wlteam", token, **cookie_flags())
    return {"ok": True, "name": row[0], "role": row[2]}


@app.post("/api/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get("wlteam", "")
    if token:
        rds.delete(f"sess:{token}")
    response.delete_cookie("wlteam", path="/")
    return {"ok": True}


@app.get("/api/days")
def days(request: Request):
    require(request)
    return list_days()


@app.get("/api/users")
def users(request: Request):
    require(request)
    with db() as conn, conn.cursor() as cur:
        cur.execute("select name, role, position, active from users order by position, name")
        return [{"name": n, "role": r, "position": p, "active": a} for n, r, p, a in cur.fetchall()]


@app.get("/api/missing")
def missing_route(request: Request, start: str, end: str):
    require(request)
    if not (valid_date(start) and valid_date(end)):
        raise HTTPException(400, "日期范围无效")
    return missing(start, end)


@app.get("/api/stats")
def stats(request: Request):
    """Entries per person over the last 14 days, in person order. One series,
    so the chart needs no legend."""
    require(request)
    start = date.today() - timedelta(days=13)
    with db() as conn, conn.cursor() as cur:
        cur.execute("select name from users where active order by position, name")
        names = [r[0] for r in cur.fetchall()]
        cur.execute("""
            select author, day, count(*) from entries
            where day >= %s group by author, day
        """, (start,))
        counts = {(a, d.isoformat()): n for a, d, n in cur.fetchall()}
    days = [(start + timedelta(days=i)).isoformat() for i in range(14)]
    return {"days": days,
            "people": [{"name": n, "counts": [counts.get((n, d), 0) for d in days]} for n in names]}


@app.post("/api/comment")
def add_comment(body: CommentIn, request: Request):
    sess = require(request)
    text = body.text.strip()
    if not text:
        raise HTTPException(400, "评论不能为空")
    if len(text) > 2000:
        raise HTTPException(400, "评论过长")
    with db() as conn, conn.cursor() as cur:
        cur.execute("select id from entries where id = %s", (body.entry_id,))
        if not cur.fetchone():
            raise HTTPException(404, "记录不存在")
        cur.execute("insert into comments (entry_id, author, body) values (%s, %s, %s)",
                    (body.entry_id, sess["name"], text))
    return {"ok": True}


@app.post("/api/comment/delete")
def delete_comment(body: DeleteIn, request: Request):
    sess = require(request)
    with db() as conn, conn.cursor() as cur:
        cur.execute("select author from comments where id = %s", (body.id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "评论不存在")
        if row[0] != sess["name"] and sess.get("role") != "admin":
            raise HTTPException(403, "只能删除自己的评论")
        cur.execute("delete from comments where id = %s", (body.id,))
    return {"ok": True}


@app.get("/api/search")
def search(request: Request, q: str):
    require(request)
    q = q.strip()
    if not q:
        return []
    with db() as conn, conn.cursor() as cur:
        cur.execute("""
            select e.day, e.author, e.body from entries e
            where e.body ilike %s order by e.day desc limit 100
        """, (f"%{q}%",))
        return [{"date": d.isoformat(), "user": u, "text": t} for d, u, t in cur.fetchall()]


@app.get("/api/audit")
def audit_log(request: Request):
    require(request, admin=True)
    with db() as conn, conn.cursor() as cur:
        cur.execute("select at, who, action, detail from audit order by id desc limit 200")
        return [{"at": a.isoformat(timespec="minutes"), "who": w, "action": act, "detail": d}
                for a, w, act, d in cur.fetchall()]


@app.post("/api/entry")
def add_entry(body: EntryIn, request: Request):
    sess = require(request)
    if not valid_date(body.date):
        raise HTTPException(400, "日期格式应为 YYYY-MM-DD")
    text = body.text.strip()
    if not text:
        raise HTTPException(400, "内容不能为空")
    if len(text) > MAX_TEXT:
        raise HTTPException(400, "内容过长")
    with db() as conn, conn.cursor() as cur:
        cur.execute("insert into entries (day, author, body) values (%s, %s, %s)",
                    (body.date, sess["name"], text))
    return {"ok": True}


@app.post("/api/entry/edit")
def edit_entry(body: EditIn, request: Request):
    sess = require(request)
    text = body.text.strip()
    if not text:
        raise HTTPException(400, "内容不能为空")
    if len(text) > MAX_TEXT:
        raise HTTPException(400, "内容过长")
    with db() as conn, conn.cursor() as cur:
        cur.execute("select author from entries where id = %s", (body.id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "记录不存在")
        if row[0] != sess["name"] and sess.get("role") != "admin":
            raise HTTPException(403, "只能修改自己的记录")
        cur.execute("update entries set body = %s where id = %s", (text, body.id))
    return {"ok": True}


@app.post("/api/delete")
def delete_entry(body: DeleteIn, request: Request):
    sess = require(request)
    with db() as conn, conn.cursor() as cur:
        cur.execute("select author from entries where id = %s", (body.id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "记录不存在")
        if row[0] != sess["name"] and sess.get("role") != "admin":
            raise HTTPException(403, "只能删除自己的记录")
        cur.execute("delete from entries where id = %s", (body.id,))
    audit(sess["name"], "删除记录", f"#{body.id} 作者 {row[0]}")
    return {"ok": True}


@app.post("/api/upload")
async def upload(request: Request, entry_id: int = Form(...), file: UploadFile = File(...)):
    sess = require(request)
    if file.content_type not in IMAGE_MIME:
        raise HTTPException(400, "只接受 png、jpg、gif、webp")
    data = await file.read()
    if not data or len(data) > MAX_FILE:
        raise HTTPException(400, "图片为空或超过 8 MB")
    with db() as conn, conn.cursor() as cur:
        cur.execute("select author from entries where id = %s", (entry_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "记录不存在")
        if row[0] != sess["name"] and sess.get("role") != "admin":
            raise HTTPException(403, "只能给自己的记录加图片")
        cur.execute("insert into files (entry_id, name, mime, data, size) values (%s, %s, %s, %s, %s) returning id",
                    (entry_id, file.filename or "image", file.content_type, data, len(data)))
        fid = cur.fetchone()[0]
    return {"ok": True, "id": fid}


@app.get("/api/file/{fid}")
def get_file(fid: int, request: Request):
    require(request)
    with db() as conn, conn.cursor() as cur:
        cur.execute("select mime, data from files where id = %s", (fid,))
        row = cur.fetchone()
    if not row:
        raise HTTPException(404, "图片不存在")
    return Response(bytes(row[1]), media_type=row[0],
                    headers={"Cache-Control": "private, max-age=3600"})


@app.post("/api/report")
def report(body: ReportIn, request: Request):
    require(request)
    if not (valid_date(body.start) and valid_date(body.end)) or body.start > body.end:
        raise HTTPException(400, "日期范围无效")
    return {"content": build_report(body.start, body.end)}


@app.post("/api/export")
def export(body: ReportIn, request: Request):
    require(request, admin=True)
    if not (valid_date(body.start) and valid_date(body.end)):
        raise HTTPException(400, "日期范围无效")
    data = build_export(body.start, body.end)
    return StreamingResponse(io.BytesIO(data), media_type="application/zip",
                             headers={"Content-Disposition": "attachment; filename=team.zip"})


@app.get("/api/matters")
def matters_route(request: Request):
    require(request)
    return matters()


@app.post("/api/matters")
def save_matters(body: MattersIn, request: Request):
    require(request, admin=True)
    with db() as conn, conn.cursor() as cur:
        cur.execute("delete from matters")
        for i, m in enumerate(body.matters):
            name = str(m.get("name", "")).strip()
            if not name:
                continue
            keywords = "、".join(m.get("keywords") or [])
            cur.execute("insert into matters (name, keywords, position) values (%s, %s, %s)",
                        (name, keywords, i))
    return {"ok": True, "matters": matters()}


@app.post("/api/users")
def add_user(body: UserIn, request: Request):
    require(request, admin=True)
    if not USER_RE.match(body.name):
        raise HTTPException(400, "用户名只允许字母、数字、中文、下划线和横线")
    if len(body.password) < 8:
        raise HTTPException(400, "密码至少 8 位")
    if body.role not in ("admin", "member"):
        raise HTTPException(400, "角色只能是 admin 或 member")
    with db() as conn, conn.cursor() as cur:
        cur.execute("select coalesce(max(position), -1) + 1 from users")
        pos = cur.fetchone()[0]
        try:
            cur.execute(
                "insert into users (name, password, role, position) values (%s, %s, %s, %s)",
                (body.name, hash_password(body.password), body.role, pos))
        except psycopg.errors.UniqueViolation:
            raise HTTPException(400, "用户名已存在")
    return {"ok": True}


@app.post("/api/users/password")
def reset_password(body: PasswordIn, request: Request):
    sess = require(request)
    if body.name != sess["name"] and sess.get("role") != "admin":
        raise HTTPException(403, "只能改自己的密码")
    if len(body.password) < 8:
        raise HTTPException(400, "密码至少 8 位")
    with db() as conn, conn.cursor() as cur:
        cur.execute("update users set password = %s where name = %s",
                    (hash_password(body.password), body.name))
        if cur.rowcount == 0:
            raise HTTPException(404, "用户不存在")
    if body.name != sess["name"]:
        audit(sess["name"], "重置密码", body.name)
    return {"ok": True}


@app.post("/api/users/active")
def set_active(body: PasswordIn, request: Request):
    require(request, admin=True)
    active = body.password != "off"
    with db() as conn, conn.cursor() as cur:
        cur.execute("select count(*) from users where role = 'admin' and active")
        admins = cur.fetchone()[0]
        cur.execute("select role from users where name = %s", (body.name,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "用户不存在")
        if not active and row[0] == "admin" and admins <= 1:
            raise HTTPException(400, "不能停用唯一的管理员")
        cur.execute("update users set active = %s where name = %s", (active, body.name))
    audit(sess["name"] if (sess := who(request)) else "", "停用" if not active else "启用", body.name)
    return {"ok": True}


@app.post("/api/users/order")
def order_users(body: OrderIn, request: Request):
    require(request, admin=True)
    with db() as conn, conn.cursor() as cur:
        for i, name in enumerate(body.names):
            cur.execute("update users set position = %s where name = %s", (i, name))
    return {"ok": True}


@app.get("/", response_class=HTMLResponse)
def index():
    page = os.path.join(os.path.dirname(__file__), "index.html")
    with open(page, encoding="utf-8") as f:
        return f.read()
