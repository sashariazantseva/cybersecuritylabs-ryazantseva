"""
ЛР6 "Етичний хакінг власного застосунку" - веб-застосунок «Студентська база».
Автор: Рязанцева О.С., гр. 6.04.122.010.23.3

Одна база, дві версії того самого функціоналу:
  /vuln/...  - вразлива (рядок запиту складається з введення користувача)
  /safe/...  - захищена (параметризовані запити, перевірка введення, хеші паролів)

Запуск:  python app.py   ->  http://127.0.0.1:5000
"""
import sqlite3
from html import escape

from flask import Flask, request, redirect

import database
import detector
import secure
import vulnerable

app = Flask(__name__)
VERSIONS = {"vuln": ("Вразлива версія", vulnerable, "#B03A2E"),
            "safe": ("Захищена версія", secure, "#1E8A4C")}

PAYLOADS = [
    ("login", "звичайний вхід", "student", "qwerty123"),
    ("login", "неправильний пароль", "admin", "admin"),
    ("login", "admin' -- (коментар)", "admin' --", "будь-що"),
    ("login", "' OR '1'='1", "' OR '1'='1", "' OR '1'='1"),
    ("login", "admin'; DROP TABLE users; --", "admin'; DROP TABLE users; --", "x"),
    ("search", "звичайний пошук", "Мельник", ""),
    ("search", "' OR 1=1 --", "' OR 1=1 --", ""),
    ("search", "UNION: витяг паролів", "' UNION SELECT username, password, role, id FROM users --", ""),
    ("search", "UNION: список таблиць", "' UNION SELECT name, sql, type, 1 FROM sqlite_master --", ""),
    ("student", "звичайний id", "3", ""),
    ("student", "1 OR 1=1", "1 OR 1=1", ""),
    ("student", "сліпа: 1-ша літера пароля admin = 'A'?",
     "1 AND substr((SELECT password FROM users WHERE username='admin'),1,1)='A'", ""),
]


def db():
    con = sqlite3.connect(database.DB)
    return con


CSS = """
:root{--navy:#2E4057;--beige:#F4F1EA;--line:#DDD6C8}
*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:var(--beige);color:#222}
header{background:var(--navy);color:#fff;padding:14px 28px;display:flex;gap:24px;align-items:center}
header b{font-size:19px}header a{color:#ECE2D0;text-decoration:none;font-size:14px}
header a:hover{text-decoration:underline}
main{max-width:1100px;margin:22px auto;padding:0 20px}
.card{background:#fff;border:1px solid var(--line);border-radius:10px;padding:18px 22px;margin-bottom:16px}
h1{font-size:22px;color:var(--navy);margin:0 0 4px}h2{font-size:17px;color:var(--navy);margin:0 0 10px}
.tag{display:inline-block;padding:3px 10px;border-radius:12px;color:#fff;font-size:13px;font-weight:600}
input{padding:7px 10px;border:1px solid #bbb;border-radius:6px;font-size:14px;width:330px}
button{padding:8px 16px;border:0;border-radius:6px;background:var(--navy);color:#fff;font-weight:600;cursor:pointer}
label{display:inline-block;width:80px}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{border:1px solid var(--line);padding:6px 9px;text-align:left;vertical-align:top}th{background:var(--beige)}
code,.sql{font-family:Consolas,monospace;font-size:13px}
.sql{background:#1f2b3a;color:#e8e2d4;padding:10px 12px;border-radius:6px;white-space:pre-wrap;word-break:break-all}
.ok{color:#1E8A4C;font-weight:600}.bad{color:#B03A2E;font-weight:600}.muted{color:#777;font-size:13px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
"""


def page(title, body):
    return f"""<!DOCTYPE html><html lang="uk"><head><meta charset="utf-8">
<title>{title} · Студентська база</title><style>{CSS}</style></head><body>
<header><b>Студентська база</b>
<a href="/">Головна</a><a href="/vuln/login">Вразлива</a><a href="/safe/login">Захищена</a>
<a href="/compare">Порівняння</a><a href="/log">Журнал атак</a>
<span class="muted" style="margin-left:auto;color:#cfc6b4">ЛР6 · навчальний застосунок, дані вигадані</span></header>
<main>{body}</main></body></html>"""


def table(rows, headers):
    if not rows:
        return '<p class="muted">Нічого не знайдено</p>'
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def run(ver, form, *args):
    """Виконує функцію потрібної версії, логує підозріле введення."""
    name, module, _ = VERSIONS[ver]
    value = " | ".join(a for a in args if a)
    found = detector.detect(value)
    con = db()
    try:
        rows, query = getattr(module, form)(con, *args)
        error = None
    except secure.InputError as e:
        rows, query, error = [], "запит не виконувався", str(e)
    except sqlite3.Error as e:
        rows, query = [], getattr(e, "query", "")
        error = f"Помилка SQL: {e}" if ver == "vuln" else "Помилка запиту"
    if found:
        detector.log(con, name, form, value, "; ".join(found), request.remote_addr or "-")
    con.close()
    return rows, query, error, found


def header(ver, what):
    name, _, color = VERSIONS[ver]
    other = "safe" if ver == "vuln" else "vuln"
    return (f'<div class="card"><span class="tag" style="background:{color}">{name}</span> '
            f'<h1 style="display:inline;margin-left:8px">{what}</h1>'
            f'<p class="muted">Розділи: <a href="/{ver}/login">вхід</a> · <a href="/{ver}/search">пошук</a> · '
            f'<a href="/{ver}/student">картка студента</a> · спробувати те саме у '
            f'<a href="/{other}/{request.path.split("/")[-1]}">{VERSIONS[other][0].lower()}</a></p></div>')


def result_block(ver, rows, query, error, found, headers, success_note=None):
    out = '<div class="card"><h2>SQL-запит, який виконала програма</h2>'
    out += f'<div class="sql">{escape(query or "-")}</div>'
    if error:
        out += f'<p class="bad">{escape(error)}</p>'
    if success_note:
        out += success_note
    out += table(rows, headers)
    if found:
        out += f'<p class="muted">Детектор: {escape("; ".join(found))} (записано в журнал)</p>'
    return out + "</div>"


@app.route("/")
def index():
    body = """<div class="card"><h1>Етичний хакінг власного застосунку</h1>
<p>Застосунок зберігає дані студентів (ПІБ, група, пошта, телефон, дата народження, бал) і облікові записи.
Той самий функціонал зроблено двічі: <b class="bad">вразлива версія</b> складає SQL-запит з введення користувача,
<b class="ok">захищена версія</b> використовує параметризовані запити.</p></div>
<div class="grid"><div class="card"><h2 class="bad">Вразлива версія</h2>
<p><a href="/vuln/login">Вхід</a> · <a href="/vuln/search">Пошук студентів</a> · <a href="/vuln/student">Картка за id</a></p></div>
<div class="card"><h2 class="ok">Захищена версія</h2>
<p><a href="/safe/login">Вхід</a> · <a href="/safe/search">Пошук студентів</a> · <a href="/safe/student">Картка за id</a></p></div></div>
<div class="card"><h2>Інше</h2><p><a href="/compare">Порівняння атак на обидві версії</a> ·
<a href="/log">Журнал спроб атак</a> · <a href="/reset">Скинути базу</a></p></div>"""
    return page("Головна", body)


@app.route("/<ver>/login", methods=["GET", "POST"])
def login(ver):
    if ver not in VERSIONS:
        return redirect("/")
    u = request.form.get("username", "")
    p = request.form.get("password", "")
    body = header(ver, "Вхід до системи")
    body += f"""<div class="card"><form method="post">
<p><label>Логін</label> <input name="username" value="{escape(u)}"></p>
<p><label>Пароль</label> <input name="password" value="{escape(p)}"></p>
<button>Увійти</button></form></div>"""
    if request.method == "POST":
        rows, query, error, found = run(ver, "login", u, p)
        note = (f'<p class="ok">Вхід виконано як {escape(rows[0][1])} ({escape(rows[0][2])})</p>' if rows
                else ("" if error else '<p class="bad">Невірний логін або пароль</p>'))
        body += result_block(ver, rows, query, error, found, ["id", "логін", "роль"], note)
    return page("Вхід", body)


@app.route("/<ver>/search")
def search(ver):
    if ver not in VERSIONS:
        return redirect("/")
    q = request.args.get("q")
    body = header(ver, "Пошук студентів за ПІБ")
    body += f"""<div class="card"><form><input name="q" value="{escape(q or '')}" style="width:600px"
 placeholder="Наприклад: Мельник"> <button>Знайти</button></form></div>"""
    if q is not None:
        rows, query, error, found = run(ver, "search", q)
        body += result_block(ver, rows, query, error, found, ["ПІБ", "група", "пошта", "телефон"],
                             f'<p class="muted">Знайдено рядків: {len(rows)}</p>')
    return page("Пошук", body)


@app.route("/<ver>/student")
def student(ver):
    if ver not in VERSIONS:
        return redirect("/")
    sid = request.args.get("id")
    body = header(ver, "Картка студента за номером")
    body += f"""<div class="card"><form><label>id</label> <input name="id" value="{escape(sid or '')}"
 style="width:600px"> <button>Показати</button></form></div>"""
    if sid is not None:
        rows, query, error, found = run(ver, "student", sid)
        body += result_block(ver, rows, query, error, found, ["ПІБ", "група", "середній бал"])
    return page("Картка", body)


def try_payload(ver, form, a, b):
    _, module, _ = VERSIONS[ver]
    con = db()
    try:
        args = (a, b) if form == "login" else (a,)
        rows, _q = getattr(module, form)(con, *args)
        res = f"{len(rows)} ряд." if rows else "0 рядків"
        if form == "login" and rows:
            res = f"вхід як {rows[0][1]}"
    except secure.InputError as e:
        res = f"відхилено: {e}"
    except sqlite3.Error as e:
        res = f"помилка SQL: {e}"
    con.close()
    return res


@app.route("/compare")
def compare():
    secure.reset_lockouts()
    rows = []
    for form, title, a, b in PAYLOADS:
        rows.append((form, title, a, try_payload("vuln", form, a, b), try_payload("safe", form, a, b)))
    secure.reset_lockouts()
    trs = "".join(
        f"<tr><td>{escape(f)}</td><td>{escape(t)}</td><td><code>{escape(a)}</code></td>"
        f"<td class='{'bad' if v != s else ''}'>{escape(v)}</td><td class='{'ok' if v != s else ''}'>{escape(s)}</td></tr>"
        for f, t, a, v, s in rows)
    body = f"""<div class="card"><h1>Порівняння: ті самі атаки на обидві версії</h1>
<p class="muted">Червоним позначено, де вразлива версія поводиться інакше, ніж захищена.</p>
<table><tr><th>Форма</th><th>Атака</th><th>Введення</th><th>Вразлива версія</th><th>Захищена версія</th></tr>{trs}</table></div>"""
    return page("Порівняння", body)


@app.route("/log")
def log():
    con = db()
    rows = con.execute("SELECT time, version, form, input, verdict FROM attack_log ORDER BY id DESC LIMIT 100").fetchall()
    con.close()
    body = f"""<div class="card"><h1>Журнал спроб атак</h1>
<p class="muted">Детектор перевіряє кожне введення на типові ознаки SQL-ін'єкцій і записує підозрілі спроби
для обох версій. Записів: {len(rows)}.</p>{table(rows, ["час", "версія", "форма", "введення", "ознаки"])}</div>"""
    return page("Журнал", body)


@app.route("/reset")
def reset():
    database.create()
    secure.reset_lockouts()
    return redirect("/")


if __name__ == "__main__":
    if not database.DB.exists():
        database.create()
    app.run(host="127.0.0.1", port=5000, debug=False)
