# -*- coding: utf-8 -*-
"""NetTree 웹 서버 — 현장(코드)별 스캔 결과 수집·병합 트리 보기·스캐너 배포 (Railway용)"""
import datetime
import functools
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.request

from flask import Flask, Response, abort, g, redirect, request, send_file, session, url_for

import nettree

DATA_DIR = os.environ.get("DATA_DIR", os.path.join(os.path.dirname(__file__), "data"))
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "nettree.db")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
GITHUB_REPO = os.environ.get("GITHUB_REPO", "kepler8350/nettree")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
app.secret_key = os.environ.get("SECRET_KEY") or hashlib.sha256(("nettree" + ADMIN_PASSWORD + DB_PATH).encode()).hexdigest()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


# ───────────── DB ─────────────
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.executescript("""
        CREATE TABLE IF NOT EXISTS sites(code TEXT PRIMARY KEY, name TEXT NOT NULL, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT NOT NULL,
            created TEXT NOT NULL, label TEXT, host TEXT, subnet TEXT, gateway TEXT, gw_mac TEXT,
            n_hosts INTEGER, data TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS ix_scans_code ON scans(code);
        """)
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


def get_site(code):
    code = (code or "").upper()
    if not re.fullmatch(r"[A-Z0-9]{6,16}", code):
        return None
    return db().execute("SELECT * FROM sites WHERE code=?", (code,)).fetchone()


def site_or_404(code):
    s = get_site(code)
    if not s:
        time.sleep(0.5)  # 코드 무작위 대입 지연
        abort(404)
    return s


def public_host():
    return request.headers.get("X-Forwarded-Host", request.host).split(",")[0].strip()


# ───────────── 공통 레이아웃 ─────────────
CSS = """
:root{--bg:#f6f6f3;--fg:#1c1c1a;--mut:#6b6a64;--line:#dcdad2;--card:#fff;--acc:#2f6fdb;--bad:#c4452f}
@media(prefers-color-scheme:dark){:root{--bg:#191918;--fg:#ecebe6;--mut:#9a988f;--line:#3a3935;--card:#232321;--acc:#7aa7ff;--bad:#ff8a73}}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 -apple-system,"Segoe UI","Malgun Gothic",sans-serif;background:var(--bg);color:var(--fg)}
.wrap{max-width:1040px;margin:0 auto;padding:28px 20px 60px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}
.mut{color:var(--mut);font-size:13px}a{color:var(--acc)}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:10px 0}
input,button,select{font:inherit;border:1px solid var(--line);border-radius:7px;padding:7px 11px;background:var(--card);color:var(--fg)}
button,.btn{cursor:pointer;background:var(--acc);color:#fff;border-color:var(--acc);text-decoration:none;display:inline-block;border-radius:7px;padding:7px 13px}
.btn.sec,button.sec{background:var(--card);color:var(--fg);border:1px solid var(--line)}button.del{background:transparent;color:var(--bad);border:0;padding:2px 6px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mut);font-weight:500;font-size:13px}
code{font-size:13px}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}ol{padding-left:20px;margin:6px 0}li{margin:3px 0}
iframe{width:100%;height:78vh;border:1px solid var(--line);border-radius:10px;background:var(--card)}.err{color:var(--bad)}
.big{font-size:20px;font-family:monospace;letter-spacing:2px}
"""


def page(title, body):
    return f"""<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)} · NetTree</title><style>{CSS}</style></head><body><div class="wrap">{body}</div></body></html>"""


e = html.escape


# ───────────── 공개 페이지 ─────────────
@app.get("/")
def index():
    err = "<p class='err'>현장 코드를 찾을 수 없습니다.</p>" if request.args.get("bad") else ""
    return page("NetTree", f"""
<h1>🏢 NetTree — 건물 네트워크 구조 탐색</h1>
<p class="mut">건물 안 PC에서 스캐너를 실행하면 인터넷 → 통신사 → 공유기 → 장비 구조가 트리로 정리되고, 층별 결과가 자동으로 합쳐집니다.</p>
<div class="card"><form method="post" action="/go" class="row">
<label>현장 코드</label><input name="code" placeholder="예: K7M2Q9XA" autocomplete="off" style="text-transform:uppercase" required>
<button>열기</button></form>{err}</div>
<p class="mut">현장 코드는 관리자가 발급합니다. · <a href="/admin">관리자</a></p>""")


@app.post("/go")
def go():
    code = request.form.get("code", "").strip().upper()
    if get_site(code):
        return redirect(url_for("site_page", code=code))
    time.sleep(0.5)
    return redirect("/?bad=1")


@app.get("/s/<code>")
def site_page(code):
    s = site_or_404(code)
    rows = db().execute("SELECT id,created,label,host,subnet,gateway,gw_mac,n_hosts FROM scans WHERE code=? ORDER BY id DESC",
                        (s["code"],)).fetchall()
    # 기본 선택: (게이트웨이, 대역)별 최신 스캔
    latest, seen = [], set()
    for r in rows:
        k = (r["gateway"], r["gw_mac"], r["subnet"])
        if k not in seen:
            seen.add(k)
            latest.append(r["id"])
    trs = "".join(f"""<tr><td><input type="checkbox" name="ids" value="{r['id']}" {'checked' if r['id'] in latest else ''}></td>
<td>{e(r['created'][:16].replace('T', ' '))}</td><td>{e(r['label'] or '-')}</td><td>{e(r['host'] or '')}</td>
<td><code>{e(r['subnet'] or '')}</code></td><td><code>{e(r['gateway'] or '')}</code></td><td>{r['n_hosts']}</td>
<td><a href="/s/{s['code']}/scan/{r['id']}.json">JSON</a></td>
<td><button class="del" formaction="/s/{s['code']}/delete/{r['id']}" formmethod="post" onclick="return confirm('이 스캔을 삭제할까요?')">삭제</button></td></tr>"""
                  for r in rows)
    ids = ",".join(map(str, latest))
    tree = (f"<h2>네트워크 트리</h2><p class='mut'>위 표에서 고른 스캔들을 합친 결과입니다. 같은 구간은 가장 최근 것만 기본 선택됩니다.</p>"
            f"<iframe id='tv' src='/s/{s['code']}/tree?ids={ids}'></iframe>") if rows else \
        "<div class='card mut'>아직 올라온 스캔이 없습니다. 위 순서대로 스캐너를 실행해 보세요.</div>"
    host = public_host()
    return page(s["name"], f"""
<h1>🏢 {e(s['name'])}</h1><p class="mut">현장 코드 <b>{s['code']}</b> · 이 주소를 아는 사람만 볼 수 있습니다.</p>
<div class="card"><b>스캔하는 법</b><ol>
<li>스캔할 구간의 공유기/단말기 <b>LAN 포트</b>에 PC를 연결합니다. (맨 위부터: 통신사 단말기 → 각 층 공유기 순서)</li>
<li>아래에서 스캐너를 내려받아 실행합니다. 서버 주소와 현장 코드가 이미 들어 있어 입력할 필요가 없습니다.</li>
<li>위치 메모(예: 2층 사무실)를 입력하면 1분 안에 스캔이 끝나고 결과가 이 페이지에 자동으로 올라옵니다.</li>
<li>다른 공유기 아래도 같은 방식으로 실행하면 트리가 자동으로 이어 붙습니다.</li></ol>
<div class="row" style="margin-top:10px">
<a class="btn" href="/s/{s['code']}/download/exe">⬇ Windows 스캐너 (.exe)</a>
<a class="btn sec" href="/s/{s['code']}/download/py">⬇ Mac/Linux (Python 스크립트)</a></div>
<p class="mut" style="margin-top:10px">Windows에서 "PC 보호" 창이 뜨면 <b>추가 정보 → 실행</b>을 누르세요(서명되지 않은 프로그램이라 뜨는 경고).
파일 이름에 서버 정보가 들어 있으니 이름을 바꾸지 마세요. Mac: <code>python3 nettree.py</code></p></div>
<h2>올라온 스캔 ({len(rows)})</h2>
<form id="f" onsubmit="document.getElementById('tv').src='/s/{s['code']}/tree?ids='+[...this.querySelectorAll('input[name=ids]:checked')].map(x=>x.value).join(',');return false">
<table><tr><th></th><th>시각</th><th>위치 메모</th><th>스캔 PC</th><th>대역</th><th>게이트웨이</th><th>장비 수</th><th></th><th></th></tr>{trs}</table>
{"<div class='row' style='margin-top:10px'><button>선택한 스캔으로 트리 다시 그리기</button><a class='btn sec' href='/s/" + s['code'] + "/tree?ids=" + ids + "' target='_blank'>새 창에서 보기</a></div>" if rows else ""}
</form>{tree}""")


@app.get("/s/<code>/tree")
def site_tree(code):
    s = site_or_404(code)
    ids = [int(x) for x in request.args.get("ids", "").split(",") if x.isdigit()]
    if not ids:
        return page("트리", "<p class='mut'>선택된 스캔이 없습니다.</p>")
    q = f"SELECT data FROM scans WHERE code=? AND id IN ({','.join('?' * len(ids))})"
    scans = [json.loads(r["data"]) for r in db().execute(q, (s["code"], *ids)).fetchall()]
    if not scans:
        abort(404)
    seen, uniq = set(), []
    for sc in scans:  # 같은 id 중복 방지
        if sc["id"] not in seen:
            seen.add(sc["id"])
            uniq.append(sc)
    tree = nettree.merge_scans(uniq) if len(uniq) > 1 else nettree.build_single(uniq[0])
    meta = {"title": f"{s['name']} — 스캔 {len(uniq)}개 병합", "time": datetime.datetime.now().isoformat(timespec="seconds"),
            "warnings": [w for sc in uniq for w in sc.get("warnings", [])]}
    return Response(nettree.render_html(tree, meta), mimetype="text/html")


@app.get("/s/<code>/scan/<int:sid>.json")
def scan_json(code, sid):
    s = site_or_404(code)
    r = db().execute("SELECT data FROM scans WHERE code=? AND id=?", (s["code"], sid)).fetchone()
    if not r:
        abort(404)
    return Response(r["data"], mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=nettree_scan_{sid}.json"})


@app.post("/s/<code>/delete/<int:sid>")
def scan_delete(code, sid):
    s = site_or_404(code)
    db().execute("DELETE FROM scans WHERE code=? AND id=?", (s["code"], sid))
    db().commit()
    return redirect(url_for("site_page", code=s["code"]))


# ───────────── 다운로드 ─────────────
EXE_CACHE = os.path.join(DATA_DIR, "nettree.exe")


def fetch_exe(force=False):
    if not force and os.path.exists(EXE_CACHE) and time.time() - os.path.getmtime(EXE_CACHE) < 3600:
        return EXE_CACHE
    try:
        if GITHUB_TOKEN:
            req = urllib.request.Request(f"https://api.github.com/repos/{GITHUB_REPO}/releases/tags/latest",
                                         headers={"Authorization": f"Bearer {GITHUB_TOKEN}", "Accept": "application/vnd.github+json"})
            rel = json.load(urllib.request.urlopen(req, timeout=20))
            asset = next(a for a in rel["assets"] if a["name"] == "nettree.exe")
            req = urllib.request.Request(asset["url"], headers={"Authorization": f"Bearer {GITHUB_TOKEN}", "Accept": "application/octet-stream"})
        else:
            req = urllib.request.Request(f"https://github.com/{GITHUB_REPO}/releases/download/latest/nettree.exe",
                                         headers={"User-Agent": "NetTree-Server"})
        data = urllib.request.urlopen(req, timeout=120).read()
        if len(data) < 100_000 or data[:2] != b"MZ":
            raise ValueError("올바른 exe가 아님")
        tmp = EXE_CACHE + ".tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, EXE_CACHE)
    except Exception as ex:
        app.logger.warning("exe 다운로드 실패: %s", ex)
        if not os.path.exists(EXE_CACHE):
            return None
    return EXE_CACHE


@app.get("/s/<code>/download/exe")
def download_exe(code):
    s = site_or_404(code)
    path = fetch_exe()
    if not path:
        return page("준비 중", "<h1>스캐너 빌드 준비 중</h1><p>GitHub에서 Windows 실행 파일을 만드는 중입니다(약 3분). 잠시 후 다시 시도하세요.</p>"
                               f"<p><a href='/s/{s['code']}'>← 돌아가기</a></p>"), 503
    return send_file(path, as_attachment=True, download_name=f"NetTree_{s['code']}_{public_host()}.exe",
                     mimetype="application/vnd.microsoft.portable-executable")


@app.get("/s/<code>/download/py")
def download_py(code):
    s = site_or_404(code)
    src = open(os.path.join(os.path.dirname(__file__), "nettree.py"), encoding="utf-8").read()
    src = src.replace('DEFAULT_SERVER = ""', f'DEFAULT_SERVER = "https://{public_host()}"', 1)
    src = src.replace('DEFAULT_CODE = ""', f'DEFAULT_CODE = "{s["code"]}"', 1)
    return Response(src, mimetype="text/x-python", headers={"Content-Disposition": "attachment; filename=nettree.py"})


# ───────────── 업로드 API ─────────────
@app.post("/api/upload")
def api_upload():
    s = get_site(request.headers.get("X-Site-Code", ""))
    if not s:
        time.sleep(0.5)
        return {"ok": False, "error": "현장 코드가 올바르지 않습니다"}, 403
    d = request.get_json(silent=True)
    if not isinstance(d, dict) or d.get("tool") != "NetTree" or not isinstance(d.get("hosts"), list) \
            or not isinstance(d.get("gateway"), dict) or not isinstance(d.get("local"), dict):
        return {"ok": False, "error": "NetTree 스캔 데이터가 아닙니다"}, 400
    try:
        nettree.build_single(d)  # 렌더 가능한지 검증
    except Exception as ex:
        return {"ok": False, "error": f"데이터 형식 오류: {ex}"}, 400
    gw = d["gateway"]
    db().execute("INSERT INTO scans(code,created,label,host,subnet,gateway,gw_mac,n_hosts,data) VALUES(?,?,?,?,?,?,?,?,?)",
                 (s["code"], datetime.datetime.now().isoformat(timespec="seconds"), (d.get("location_note") or "")[:100],
                  str(d["local"].get("hostname", ""))[:100], str(d.get("subnet", ""))[:50], str(gw.get("ip") or "")[:50],
                  str(gw.get("mac") or "")[:20], len(d["hosts"]), json.dumps(d, ensure_ascii=False)))
    db().commit()
    return {"ok": True, "url": f"https://{public_host()}/s/{s['code']}"}


# ───────────── 관리자 ─────────────
def admin_required(f):
    @functools.wraps(f)
    def w(*a, **k):
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return f(*a, **k)
    return w


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    err = ""
    if not ADMIN_PASSWORD:
        return page("관리자", "<h1>관리자 비밀번호가 설정되지 않았습니다</h1><p>Railway 환경변수 <code>ADMIN_PASSWORD</code>를 설정하세요.</p>")
    if request.method == "POST":
        if hmac.compare_digest(request.form.get("pw", ""), ADMIN_PASSWORD):
            session["admin"] = True
            return redirect(url_for("admin"))
        time.sleep(1)
        err = "<p class='err'>비밀번호가 틀렸습니다.</p>"
    return page("관리자 로그인", f"""<h1>관리자 로그인</h1><div class="card"><form method="post" class="row">
<input type="password" name="pw" placeholder="관리자 비밀번호" required autofocus><button>로그인</button></form>{err}</div>""")


@app.get("/admin/logout")
def admin_logout():
    session.clear()
    return redirect("/")


@app.get("/admin")
@admin_required
def admin():
    rows = db().execute("""SELECT s.code,s.name,s.created,COUNT(c.id) n,MAX(c.created) last FROM sites s
                           LEFT JOIN scans c ON c.code=s.code GROUP BY s.code ORDER BY s.created DESC""").fetchall()
    trs = "".join(f"""<tr><td>{e(r['name'])}</td><td class="big"><a href="/s/{r['code']}">{r['code']}</a></td><td>{r['n']}</td>
<td>{e((r['last'] or '-')[:16].replace('T', ' '))}</td><td>{e(r['created'][:10])}</td>
<td><form method="post" action="/admin/delete/{r['code']}" onsubmit="return confirm('현장 [{e(r['name'])}]과 모든 스캔을 삭제할까요? 되돌릴 수 없습니다.')"><button class="del">삭제</button></form></td></tr>"""
                  for r in rows)
    exe = "있음" if os.path.exists(EXE_CACHE) else "아직 없음"
    return page("관리자", f"""<div class="row" style="justify-content:space-between"><h1>현장 관리</h1><a href="/admin/logout">로그아웃</a></div>
<div class="card"><form method="post" action="/admin/create" class="row"><input name="name" placeholder="현장 이름 (예: 강남 OO빌딩)" required style="min-width:280px">
<button>새 현장 코드 발급</button></form></div>
<table><tr><th>현장</th><th>코드 (클릭 = 현장 페이지)</th><th>스캔</th><th>최근 업로드</th><th>생성일</th><th></th></tr>{trs}</table>
<p class="mut" style="margin-top:20px">스캐너 exe 캐시: {exe} · <form method="post" action="/admin/refresh-exe" style="display:inline"><button class="sec">GitHub에서 최신 exe 다시 받기</button></form></p>""")


@app.post("/admin/create")
@admin_required
def admin_create():
    name = request.form.get("name", "").strip()[:80] or "이름 없음"
    code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(10))
    db().execute("INSERT INTO sites(code,name,created) VALUES(?,?,?)", (code, name, datetime.datetime.now().isoformat(timespec="seconds")))
    db().commit()
    return redirect(url_for("admin"))


@app.post("/admin/delete/<code>")
@admin_required
def admin_delete(code):
    db().execute("DELETE FROM scans WHERE code=?", (code,))
    db().execute("DELETE FROM sites WHERE code=?", (code,))
    db().commit()
    return redirect(url_for("admin"))


@app.post("/admin/refresh-exe")
@admin_required
def admin_refresh():
    fetch_exe(force=True)
    return redirect(url_for("admin"))


@app.get("/healthz")
def healthz():
    return {"ok": True}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)), debug=False)
