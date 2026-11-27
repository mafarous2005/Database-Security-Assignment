"""
BIT3360 Database Security - web front end for the student_security database.

Each person logs in with a real MySQL account (demo_admin, demo_lecturer,
demo_student, student_app). Every action runs under THAT account, so MySQL
itself decides what is allowed. Denied actions show MySQL's error message.

Security features shown:
  * authentication  - MySQL account login
  * access control  - MySQL GRANTs enforced for every button
  * parameterised queries - all SQL uses %s placeholders
  * audit log       - triggers record changes; page shows them if permitted
Run:  pip install -r requirements.txt   then   python app.py
Open: http://127.0.0.1:5000
For this assignment demo only (sample data, local machine).
"""
import secrets
import mysql.connector
from mysql.connector import Error
from flask import (Flask, request, redirect, url_for, session, flash,
                   render_template_string)

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

DB = dict(host="127.0.0.1", port=3306, database="student_security")
ACCOUNTS = ["demo_admin", "demo_lecturer", "demo_student", "student_app"]
CREDS = {}   # kept on the server only: session id -> (username, password)


def connect():
    sid = session.get("sid")
    if sid not in CREDS:
        return None
    user, pw = CREDS[sid]
    return mysql.connector.connect(user=user, password=pw, **DB)


def run(sql, params=(), fetch=False):
    """Run one parameterised statement as the logged-in MySQL user."""
    conn = connect()
    if conn is None:
        raise PermissionError("not logged in")
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(sql, params)          # params are sent separately from the SQL
        if fetch:
            return cur.fetchall()
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def need_login():
    return session.get("sid") not in CREDS


BASE = """
<!doctype html><title>Student Records Security Demo</title>
<style>
 body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f3f6fa;color:#222}
 header{background:#12284c;color:#fff;padding:14px 24px;display:flex;justify-content:space-between;align-items:center}
 header a{color:#9fd6d6;margin-left:16px;text-decoration:none}
 main{max-width:1000px;margin:24px auto;padding:0 16px}
 .card{background:#fff;border:1px solid #d5dce6;border-radius:6px;padding:16px;margin-bottom:18px}
 table{border-collapse:collapse;width:100%} th,td{border-bottom:1px solid #e3e8ef;padding:8px;text-align:left;font-size:14px}
 th{background:#12284c;color:#fff}
 input,select,button{padding:7px 10px;margin:3px 4px 3px 0;font-size:14px}
 button{background:#1f8a8a;color:#fff;border:0;border-radius:4px;cursor:pointer}
 button.danger{background:#c0392b}
 .ok{background:#e8f5ee;border-left:4px solid #2e8b57;padding:8px 12px;margin-bottom:8px}
 .err{background:#fbeceb;border-left:4px solid #c0392b;padding:8px 12px;margin-bottom:8px}
 .tag{background:#1f8a8a;color:#fff;border-radius:10px;padding:2px 10px;font-size:13px}
</style>
<header><b>Student Records Security Demo</b>
 <span>{% if user %}<span class="tag">{{ user }}</span>
 <a href="{{ url_for('students') }}">Students</a>
 <a href="{{ url_for('audit') }}">Audit log</a>
 <a href="{{ url_for('logout') }}">Log out</a>{% endif %}</span></header>
<main>
{% for cat, msg in get_flashed_messages(with_categories=true) %}
 <div class="{{ cat }}">{{ msg }}</div>{% endfor %}
{{ body|safe }}
</main>
"""

LOGIN = """
<div class="card"><h2>Log in with a MySQL account</h2>
<form method="post">
 <select name="username">{% for a in accounts %}<option>{{ a }}</option>{% endfor %}</select>
 <input type="password" name="password" placeholder="MySQL password" required>
 <button>Log in</button></form>
<p>Every action afterwards runs under this account, so MySQL decides what is allowed.</p></div>
"""

STUDENTS = """
<div class="card"><h2>Students</h2>
<form method="get"><input name="q" value="{{ q }}" placeholder="Search by name or student number">
 <button>Search</button></form>
<table><tr><th>ID</th><th>Student no.</th><th>Name</th><th>Programme</th><th>Year</th><th>Email</th></tr>
{% for s in rows %}<tr><td>{{ s.student_id }}</td><td>{{ s.student_number }}</td><td>{{ s.full_name }}</td>
<td>{{ s.programme }}</td><td>{{ s.year_of_study }}</td><td>{{ s.email }}</td></tr>
{% else %}<tr><td colspan="6">No rows.</td></tr>{% endfor %}</table></div>

<div class="card"><h3>Update year of study</h3>
<form method="post" action="{{ url_for('update') }}">
 <input name="student_id" type="number" placeholder="Student ID" required>
 <input name="year" type="number" min="1" max="6" placeholder="New year" required>
 <button>Update</button></form></div>

<div class="card"><h3>Add student</h3>
<form method="post" action="{{ url_for('add') }}">
 <input name="student_number" placeholder="Student number" required>
 <input name="full_name" placeholder="Full name" required>
 <input name="programme" placeholder="Programme" required>
 <input name="year" type="number" min="1" max="6" placeholder="Year" required>
 <input name="email" type="email" placeholder="Email" required>
 <button>Add</button></form></div>

<div class="card"><h3>Delete student</h3>
<form method="post" action="{{ url_for('delete') }}">
 <input name="student_id" type="number" placeholder="Student ID" required>
 <button class="danger">Delete</button></form></div>
"""

AUDIT = """
<div class="card"><h2>Audit log</h2>
<table><tr><th>ID</th><th>Time</th><th>Actor</th><th>Action</th><th>Record</th><th>Details</th></tr>
{% for r in rows %}<tr><td>{{ r.log_id }}</td><td>{{ r.event_time }}</td><td>{{ r.actor }}</td>
<td>{{ r.action }}</td><td>{{ r.record_id }}</td><td>{{ r.details }}</td></tr>
{% else %}<tr><td colspan="6">No entries.</td></tr>{% endfor %}</table></div>
"""


def page(template, **ctx):
    sid = session.get("sid")
    user = CREDS[sid][0] if sid in CREDS else None
    body = render_template_string(template, **ctx)
    return render_template_string(BASE, body=body, user=user)


def attempt(label, sql, params):
    """Run a change; show success or MySQL's own refusal message."""
    try:
        n = run(sql, params)
        flash(f"{label}: allowed ({n} row(s) affected).", "ok")
    except Error as e:
        flash(f"{label}: DENIED or failed. MySQL says: {e}", "err")
    except PermissionError:
        return redirect(url_for("login"))
    return redirect(url_for("students"))


@app.route("/")
def home():
    return redirect(url_for("students" if not need_login() else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form["username"]
        pw = request.form["password"]
        if user not in ACCOUNTS:
            flash("Unknown account.", "err")
        else:
            try:                                   # test the real MySQL login
                mysql.connector.connect(user=user, password=pw, **DB).close()
                sid = secrets.token_hex(16)
                CREDS[sid] = (user, pw)
                session["sid"] = sid
                return redirect(url_for("students"))
            except Error as e:
                flash(f"Login failed. MySQL says: {e}", "err")
    return page(LOGIN, accounts=ACCOUNTS)


@app.route("/logout")
def logout():
    CREDS.pop(session.pop("sid", None), None)
    return redirect(url_for("login"))


@app.route("/students")
def students():
    if need_login():
        return redirect(url_for("login"))
    q = request.args.get("q", "").strip()
    try:
        if q:
            like = f"%{q}%"
            rows = run("SELECT * FROM students WHERE full_name LIKE %s "
                       "OR student_number LIKE %s ORDER BY student_id",
                       (like, like), fetch=True)
        else:
            rows = run("SELECT * FROM students ORDER BY student_id", fetch=True)
    except Error as e:
        flash(f"Could not read students. MySQL says: {e}", "err")
        rows = []
    return page(STUDENTS, rows=rows, q=q)


@app.route("/update", methods=["POST"])
def update():
    if need_login():
        return redirect(url_for("login"))
    return attempt("Update", "UPDATE students SET year_of_study = %s WHERE student_id = %s",
                   (request.form["year"], request.form["student_id"]))


@app.route("/add", methods=["POST"])
def add():
    if need_login():
        return redirect(url_for("login"))
    f = request.form
    return attempt("Add student",
                   "INSERT INTO students (student_number, full_name, programme, "
                   "year_of_study, email) VALUES (%s,%s,%s,%s,%s)",
                   (f["student_number"], f["full_name"], f["programme"],
                    f["year"], f["email"]))


@app.route("/delete", methods=["POST"])
def delete():
    if need_login():
        return redirect(url_for("login"))
    return attempt("Delete", "DELETE FROM students WHERE student_id = %s",
                   (request.form["student_id"],))


@app.route("/audit")
def audit():
    if need_login():
        return redirect(url_for("login"))
    try:
        rows = run("SELECT * FROM audit_logs ORDER BY log_id DESC", fetch=True)
    except Error as e:
        flash(f"Audit log: DENIED. MySQL says: {e}", "err")
        rows = []
    return page(AUDIT, rows=rows)


if __name__ == "__main__":
    app.run(debug=False)

