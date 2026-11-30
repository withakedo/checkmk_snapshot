#!/usr/bin/env python3
import base64
import csv
import getpass
import hmac
import html
import io
import json
import os
import re
import sqlite3
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ============================================================ KONFIGURATION
CONFIG = {
    "CMK_URL": "https://checkmk.example.com/mysite",
    "CMK_USER": "dein.benutzer",
    "CMK_PASSWORD": "",          # leer = Abfrage beim Start (wird dann nirgends gespeichert)
    "CMK_WEB_URL": "",

    # Verteiltes Monitoring: "siteid:probehost,siteid2:probehost2" (leer = ohne Site-Pruefung)
    "CMK_SITES": "",

    "SERVICE_STATES": "1,2,3",
    "HOST_REGEX": "",
    "K8S_REGEX": "^(pod|cronjob)_",

    "CMK_CA_FILE": "",
    "CMK_VERIFY_TLS": "1",
    "CMK_USE_PROXY": "0",
    "CMK_TIMEOUT": "110",
    "CMK_PARALLEL": "4",

    "BIND": "127.0.0.1",
    "PORT": "8080",
    "APP_USER": "snapshot",
    "APP_PASSWORD": "",
    "DB_PATH": "",
}
# ==========================================================================


def env(key):
    """Wert aus CONFIG; eine gleichnamige Umgebungsvariable hat Vorrang."""
    return os.environ.get(key, CONFIG.get(key, "")).strip()


CMK_URL = env("CMK_URL").rstrip("/")
CMK_USER = env("CMK_USER")
CMK_PASSWORD = os.environ.get("CMK_PASSWORD", CONFIG.get("CMK_PASSWORD", ""))
CMK_WEB_URL = env("CMK_WEB_URL").rstrip("/") or CMK_URL
CMK_CA_FILE = env("CMK_CA_FILE")
CMK_VERIFY_TLS = env("CMK_VERIFY_TLS") != "0"
CMK_TIMEOUT = int(env("CMK_TIMEOUT"))
CMK_PARALLEL = max(1, int(env("CMK_PARALLEL")))
HOST_REGEX = env("HOST_REGEX")
K8S_REGEX = os.environ.get("K8S_REGEX", CONFIG.get("K8S_REGEX", "^(pod|cronjob)_")).strip()
SERVICE_STATES = [int(s) for s in env("SERVICE_STATES").split(",") if s.strip()]
DB_PATH = env("DB_PATH") or os.path.join(BASE_DIR, "cmk_snapshot.db")
BIND = env("BIND")
PORT = int(env("PORT"))
APP_USER = env("APP_USER")
APP_PASSWORD = env("APP_PASSWORD")


def parse_sites(raw):
    """'siteA:probehost,siteB' -> {'siteA': 'probehost', 'siteB': ''}"""
    sites = {}
    for part in raw.split(","):
        part = part.strip()
        if part:
            site, _, probe = part.partition(":")
            sites[site.strip()] = probe.strip()
    return sites


SITES = parse_sites(env("CMK_SITES"))


# ---------------------------------------------------------------- Checkmk-API
class CmkError(Exception):
    def __init__(self, msg, status=None):
        super().__init__(msg)
        self.status = status


def build_opener():
    ctx = ssl.create_default_context(cafile=CMK_CA_FILE or None)
    if not CMK_VERIFY_TLS:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    if env("CMK_USE_PROXY") != "1":
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


OPENER = None
USE_GET = False  # Fallback fuer Checkmk-Versionen ohne POST-Endpunkt


def http_json(url, body=None):
    auth = ("Bearer %s %s" % (CMK_USER, CMK_PASSWORD)).encode("utf-8")
    headers = {"Authorization": auth, "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with OPENER.open(req, timeout=CMK_TIMEOUT) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        detail = exc.read(600).decode("utf-8", "replace")
        raise CmkError("HTTP %s: %s" % (exc.code, detail), exc.code)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise CmkError("Verbindung/Antwort fehlerhaft: %s" % exc)


def cmk_query(table, columns, query=None, site=None):
    global USE_GET
    url = "%s/check_mk/api/1.0/domain-types/%s/collections/all" % (CMK_URL, table)
    if not USE_GET:
        body = {"columns": columns}
        if query:
            body["query"] = query
        if site:
            body["sites"] = [site]
        try:
            return [v["extensions"] for v in http_json(url, body)["value"]]
        except CmkError as exc:
            if exc.status not in (404, 405):
                raise
            USE_GET = True
    params = [("columns", c) for c in columns]
    if query:
        params.append(("query", json.dumps(query)))
    if site:
        params.append(("sites", site))
    return [v["extensions"] for v in http_json(url + "?" + urllib.parse.urlencode(params))["value"]]


def check_login():
    """Genau eine Anfrage, damit ein falsches Passwort nicht je Site einen Fehlversuch erzeugt."""
    http_json(CMK_URL + "/check_mk/api/1.0/version")


def expr(left, op, right):
    return {"op": op, "left": left, "right": str(right)}


def all_of(parts):
    return parts[0] if len(parts) == 1 else {"op": "and", "expr": parts}


HOST_COLS = ["name", "state", "state_type", "plugin_output", "last_state_change",
             "acknowledged", "scheduled_downtime_depth"]
SVC_COLS = ["host_name", "description", "state", "state_type", "plugin_output", "last_state_change",
            "acknowledged", "scheduled_downtime_depth", "host_scheduled_downtime_depth"]


def to_row(kind, site, e):
    host = e["name"] if kind == "host" else e["host_name"]
    return (kind, host, "" if kind == "host" else e["description"], site or "",
            int(e["state"]), int(e.get("state_type", 1)), int(bool(e.get("acknowledged"))),
            int(bool(e.get("scheduled_downtime_depth") or e.get("host_scheduled_downtime_depth"))),
            int(e.get("last_state_change") or 0), (e.get("plugin_output") or "")[:300])


def fetch_problems(site):
    """Nur Probleme: Hosts != UP, Services != OK auf Hosts, die UP sind."""
    host_q = [expr("state", "!=", 0)]
    if HOST_REGEX:
        host_q.append(expr("name", "~~", HOST_REGEX))
    rows = [to_row("host", site, e) for e in cmk_query("host", HOST_COLS, all_of(host_q), site)]
    for state in SERVICE_STATES:  # je Status eine Abfrage -> kleinere Antworten
        svc_q = [expr("state", "=", state), expr("host_state", "=", 0)]
        if HOST_REGEX:
            svc_q.append(expr("host_name", "~~", HOST_REGEX))
        rows += [to_row("svc", site, e) for e in cmk_query("service", SVC_COLS, all_of(svc_q), site)]
    return rows


def probe_ok(site, host):
    return bool(cmk_query("host", ["name"], expr("name", "=", host), site))


def fetch_site(site, probe):
    """Liefert (rows, fehlertext). Ein totes Site liefert in Checkmk schlicht keine Daten."""
    try:
        if probe and not probe_ok(site, probe):
            return [], "nicht erreichbar (Probe-Host %s unsichtbar)" % probe
        rows = fetch_problems(site)
        if probe and not probe_ok(site, probe):
            return [], "waehrend der Abfrage weggebrochen"
        if not probe and not rows:
            return [], "keine Daten und kein Probe-Host bekannt"
        return rows, ""
    except CmkError as exc:
        if exc.status in (401, 403):
            raise
        return [], str(exc)[:300]


# ---------------------------------------------------------------- Datenbank
def db():
    con = sqlite3.connect(DB_PATH, timeout=60)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with db() as con:
        con.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS snap(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, label TEXT,
                                        duration REAL, counts TEXT, dead TEXT);
        CREATE TABLE IF NOT EXISTS item(snap INTEGER, kind TEXT, host TEXT, svc TEXT, site TEXT,
                                        state INTEGER, hard INTEGER, ack INTEGER, dt INTEGER,
                                        since INTEGER, output TEXT);
        CREATE INDEX IF NOT EXISTS item_key ON item(snap, kind, host, svc);
        CREATE TABLE IF NOT EXISTS probe(site TEXT PRIMARY KEY, host TEXT);
        CREATE TABLE IF NOT EXISTS event(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, text TEXT);
        CREATE TABLE IF NOT EXISTS k8s_host(host TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS snap_x(snap INTEGER PRIMARY KEY, counts TEXT, hidden INTEGER);
        """)
    rebuild_k8s(con)
    con.close()


def is_k8s(host):
    return bool(K8S_REGEX) and re.search(K8S_REGEX, host, re.IGNORECASE) is not None


def mark_k8s(con, hosts):
    con.executemany("INSERT OR IGNORE INTO k8s_host VALUES(?)", [(h,) for h in hosts if is_k8s(h)])


def count_without_k8s(con, sid):
    """Zaehlt die Probleme eines Snapshots ohne Kubernetes-Objekte."""
    counts = {"down": 0, "unreach": 0, "warn": 0, "crit": 0, "unkn": 0}
    for r in con.execute("SELECT kind, state, SUM(k) AS k, COUNT(*) AS n FROM "
                         "(SELECT kind, state, host IN (SELECT host FROM k8s_host) AS k FROM item WHERE snap = ?) "
                         "GROUP BY kind, state", (sid,)).fetchall():
        key = STATE_NAMES.get((r["kind"], r["state"]))
        if key:
            counts[key] = r["n"] - r["k"]
    hidden = con.execute("SELECT COUNT(*) FROM item WHERE snap = ? AND host IN (SELECT host FROM k8s_host)",
                         (sid,)).fetchone()[0]
    con.execute("INSERT OR REPLACE INTO snap_x VALUES(?,?,?)", (sid, json.dumps(counts), hidden))


def rebuild_k8s(con):
    """Beim Start neu berechnen: gilt so auch fuer alte Snapshots und eine geaenderte K8S_REGEX."""
    with con:
        con.execute("DELETE FROM k8s_host")
        con.execute("DELETE FROM snap_x")
        mark_k8s(con, [r[0] for r in con.execute("SELECT DISTINCT host FROM item")])
        for r in con.execute("SELECT id FROM snap").fetchall():
            count_without_k8s(con, r[0])


# ---------------------------------------------------------------- Snapshots
LOCK = threading.Lock()
STATUS = {"running": False, "progress": "", "error": "", "auto_min": 0, "auto_next": 0,
          "rev": time.time()}


STATE_NAMES = {("host", 1): "down", ("host", 2): "unreach",
               ("svc", 1): "warn", ("svc", 2): "crit", ("svc", 3): "unkn"}


def bump():
    """Neue Revision: die Oberflaeche laedt Verlauf und Vergleich neu."""
    STATUS["rev"] = time.time()


def take_snapshot(label):
    start = time.time()
    rows, dead = [], {}
    check_login()
    if SITES:
        con = db()
        learned = dict(con.execute("SELECT site, host FROM probe").fetchall())
        con.close()
        probes = {s: p or learned.get(s, "") for s, p in SITES.items()}
        with ThreadPoolExecutor(CMK_PARALLEL) as pool:
            jobs = {pool.submit(fetch_site, s, p): s for s, p in probes.items()}
            for done, job in enumerate(as_completed(jobs), 1):
                site = jobs[job]
                site_rows, error = job.result()
                rows += site_rows
                if error:
                    dead[site] = error
                elif not probes[site] and site_rows:
                    with db() as con:  # Probe-Host fuer spaetere Snapshots merken
                        con.execute("INSERT OR REPLACE INTO probe VALUES(?,?)", (site, site_rows[0][1]))
                    con.close()
                STATUS["progress"] = "%d/%d Sites" % (done, len(jobs))
        if len(dead) == len(SITES):
            raise CmkError("Keine Site lieferte Daten: " + "; ".join("%s: %s" % d for d in dead.items()))
    else:
        STATUS["progress"] = "Abfrage laeuft"
        rows = fetch_problems(None)

    counts = {"down": 0, "unreach": 0, "warn": 0, "crit": 0, "unkn": 0}
    for r in rows:
        key = STATE_NAMES.get((r[0], r[4]))
        if key:
            counts[key] += 1

    con = db()
    with con:
        sid = con.execute("INSERT INTO snap(ts,label,duration,counts,dead) VALUES(?,?,?,?,?)",
                          (int(start), label, round(time.time() - start, 1),
                           json.dumps(counts), json.dumps(dead))).lastrowid
        con.executemany("INSERT INTO item VALUES(%d,?,?,?,?,?,?,?,?,?,?)" % sid, rows)
        mark_k8s(con, {r[1] for r in rows})
        count_without_k8s(con, sid)
    con.close()
    bump()
    return sid


def delete_snapshot(sid):
    con = db()
    with con:
        con.execute("DELETE FROM item WHERE snap = ?", (sid,))
        con.execute("DELETE FROM snap WHERE id = ?", (sid,))
        con.execute("DELETE FROM snap_x WHERE snap = ?", (sid,))
    con.close()
    bump()


def add_event(ts, text):
    con = db()
    with con:
        con.execute("INSERT INTO event(ts, text) VALUES(?, ?)", (ts, text))
    con.close()
    bump()


def delete_event(eid):
    con = db()
    with con:
        con.execute("DELETE FROM event WHERE id = ?", (eid,))
    con.close()
    bump()


def list_events():
    con = db()
    out = [dict(r) for r in con.execute("SELECT * FROM event ORDER BY ts DESC, id DESC")]
    con.close()
    return out


def start_snapshot(label):
    if not LOCK.acquire(blocking=False):
        return False
    STATUS.update(running=True, progress="Start", error="")

    def run():
        try:
            take_snapshot(label)
        except Exception as exc:  # Fehler in der Oberflaeche anzeigen
            STATUS["error"] = "%s: %s" % (time.strftime("%H:%M:%S"), exc)
            if getattr(exc, "status", None) in (401, 403):  # Konto nicht durch Wiederholungen sperren
                STATUS["auto_min"] = 0
                STATUS["error"] += " | Login abgelehnt: Auto gestoppt, Passwort pruefen und Tool neu starten"
            print("Snapshot fehlgeschlagen:", exc, file=sys.stderr)
        finally:
            STATUS.update(running=False, progress="")
            LOCK.release()

    threading.Thread(target=run, daemon=True).start()
    return True


def auto_loop():
    while True:
        time.sleep(1)
        if STATUS["auto_min"] and time.time() >= STATUS["auto_next"]:
            if start_snapshot("Auto"):
                STATUS["auto_next"] = time.time() + STATUS["auto_min"] * 60


# ---------------------------------------------------------------- Vergleich
DIFF_SQL = """
WITH diff AS (
  SELECT b.kind, b.host, b.svc, b.site, a.state AS old, b.state AS new, b.hard, b.ack, b.dt,
         b.since, b.output,
         CASE WHEN :a = 0 THEN 'aktuell' WHEN a.state IS NULL THEN 'neu'
              WHEN a.state <> b.state THEN 'geaendert' ELSE 'gleich' END AS cat
  FROM item b LEFT JOIN item a
       ON a.snap = :a AND a.kind = b.kind AND a.host = b.host AND a.svc = b.svc
  WHERE b.snap = :b __HIDE_B__
  UNION ALL
  SELECT a.kind, a.host, a.svc, a.site, a.state, NULL, a.hard, a.ack, a.dt, a.since, a.output,
         CASE WHEN a.site IN (__DEAD__) THEN 'unsichtbar'
              WHEN a.kind = 'svc' AND EXISTS (SELECT 1 FROM item h WHERE h.snap = :b AND h.kind = 'host'
                                              AND h.host = a.host AND h.svc = '') THEN 'hostdown'
              ELSE 'behoben' END
  FROM item a
  WHERE a.snap = :a AND NOT EXISTS (SELECT 1 FROM item b WHERE b.snap = :b AND b.kind = a.kind
                                    AND b.host = a.host AND b.svc = a.svc) __HIDE_A__
)
"""


def diff_sql(args, no_k8s=False):
    """Setzt die in Snapshot B toten Sites als Parameter ein (ohne SQLite-JSON-Erweiterung)."""
    con = db()
    row = con.execute("SELECT dead FROM snap WHERE id = ?", (args["b"],)).fetchone()
    con.close()
    dead = list(json.loads(row["dead"])) if row else []
    args.update({"dead%d" % i: site for i, site in enumerate(dead)})
    sql = DIFF_SQL.replace("__DEAD__", ",".join(":dead%d" % i for i in range(len(dead))) or "NULL")
    for alias in ("a", "b"):
        cond = "AND %s.host NOT IN (SELECT host FROM k8s_host)" % alias if no_k8s else ""
        sql = sql.replace("__HIDE_%s__" % alias.upper(), cond)
    return sql


def diff_filter(q):
    args = {"a": int(q.get("a") or 0), "b": int(q.get("b") or 0)}
    where = []
    if q.get("kind") in ("host", "svc"):
        where.append("kind = :kind")
        args["kind"] = q["kind"]
    state = q.get("state", "")
    if state:
        kind, _, num = state.partition(":")
        where.append("kind = :skind AND COALESCE(new, old) = :snum")
        args.update(skind=kind, snum=int(num))
    if q.get("search"):
        where.append("(host LIKE :s ESCAPE '\\' OR svc LIKE :s ESCAPE '\\' OR output LIKE :s ESCAPE '\\' "
                     "OR site LIKE :s ESCAPE '\\')")
        term = q["search"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        args["s"] = "%" + term + "%"
    flags = {"open": "ack = 0 AND dt = 0", "dt": "dt = 1", "ack": "ack = 1"}
    if q.get("flag") in flags:
        where.append(flags[q["flag"]])
    if q.get("inb") == "1":  # nur was in Snapshot B ein Problem ist (passend zu den Karten)
        where.append("new IS NOT NULL")
    # exakte Filter nach Klick auf eine Gruppe
    if "fsvc" in q:
        where.append("svc = :fsvc AND kind = :fkind")
        args.update(fsvc=q["fsvc"], fkind=q.get("fkind", "svc"))
    if "fsite" in q:
        where.append("site = :fsite")
        args["fsite"] = q["fsite"]
    return args, where


ORDER = """ ORDER BY CASE cat WHEN 'neu' THEN 0 WHEN 'geaendert' THEN 1 WHEN 'unsichtbar' THEN 2
            WHEN 'hostdown' THEN 3 WHEN 'behoben' THEN 4 ELSE 5 END,
            kind, CASE COALESCE(new, old) WHEN 2 THEN 0 WHEN 1 THEN 1 ELSE 2 END, host, svc"""


GROUPS = {"svc": "kind, svc", "site": "site", "svcsite": "kind, svc, site"}
CAT_KEYS = ["neu", "geaendert", "unsichtbar", "hostdown", "behoben", "gleich", "aktuell"]
STATE_KEYS = [("down", "host", 1), ("unreach", "host", 2), ("crit", "svc", 2),
              ("warn", "svc", 1), ("unkn", "svc", 3)]
SUMS = ", ".join(["COUNT(*) AS total"]
                 + ["SUM(cat = '%s') AS %s" % (c, c) for c in CAT_KEYS]
                 + ["SUM(kind = '%s' AND new IS %d) AS %s" % (kind, num, key) for key, kind, num in STATE_KEYS])


def query_diff(q, page_size=200):
    args, where = diff_filter(q)
    cte = diff_sql(args, q.get("nok8s") == "1")
    base = " WHERE " + " AND ".join(where) if where else ""
    con = db()
    cats = dict(con.execute(cte + "SELECT cat, COUNT(*) FROM diff" + base + " GROUP BY cat", args).fetchall())
    if q.get("cat"):
        where.append("cat = :cat")
        args["cat"] = q["cat"]
    cond = " WHERE " + " AND ".join(where) if where else ""
    paging = ""
    if page_size:
        paging = " LIMIT :limit OFFSET :offset"
        args.update(limit=page_size, offset=max(0, int(q.get("page") or 0)) * page_size)
    cols = GROUPS.get(q.get("group"))
    if cols:
        body = " FROM diff" + cond + " GROUP BY " + cols
        total = con.execute(cte + "SELECT COUNT(*) FROM (SELECT 1" + body + ")", args).fetchone()[0]
        sql = cte + "SELECT %s, %s%s ORDER BY total DESC, %s%s" % (cols, SUMS, body, cols, paging)
    else:
        total = cats.get(q["cat"], 0) if q.get("cat") else sum(cats.values())
        sql = cte + "SELECT * FROM diff" + cond + ORDER + paging
    rows = [dict(r) for r in con.execute(sql, args)]
    con.close()
    return {"cats": cats, "rows": rows, "total": total, "page_size": page_size,
            "group": q.get("group") if cols else ""}


def kpi_counts(sid, no_k8s):
    """Je Status: offen (weder Downtime noch Ack), in Downtime, bestaetigt, beides, gesamt."""
    out = {key: {"open": 0, "dt": 0, "ack": 0, "both": 0, "total": 0} for key in STATE_NAMES.values()}
    cond = " AND host NOT IN (SELECT host FROM k8s_host)" if no_k8s else ""
    con = db()
    for r in con.execute("SELECT kind, state, SUM(ack = 0 AND dt = 0) AS open, SUM(dt) AS dt, SUM(ack) AS ack, "
                         "SUM(ack AND dt) AS both, COUNT(*) AS total FROM item WHERE snap = ?" + cond
                         + " GROUP BY kind, state", (sid,)):
        key = STATE_NAMES.get((r["kind"], r["state"]))
        if key:
            out[key] = {name: r[name] for name in out[key]}
    con.close()
    return out


def list_snapshots():
    con = db()
    out = [dict(r, counts=json.loads(r["counts"]), dead=json.loads(r["dead"]),
                counts_x=json.loads(r["counts_x"] or r["counts"]), hidden=r["hidden"] or 0)
           for r in con.execute("SELECT snap.*, snap_x.counts AS counts_x, snap_x.hidden FROM snap "
                                "LEFT JOIN snap_x ON snap_x.snap = snap.id ORDER BY snap.id DESC")]
    con.close()
    return out


def state_name(kind, state):
    if state is None:
        return ""
    return (["UP", "DOWN", "UNREACH"] if kind == "host" else ["OK", "WARN", "CRIT", "UNKNOWN"])[state]


def csv_safe(value):
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def export_csv(q):
    buf = io.StringIO()
    out = csv.writer(buf, delimiter=";")
    if q.get("group") in GROUPS:
        data = query_diff(q, page_size=0)
        names = [c.strip() for c in GROUPS[q["group"]].split(",")]
        keys = names + ["total"] + CAT_KEYS + [k for k, _, _ in STATE_KEYS]
        out.writerow(keys)
        for r in data["rows"]:
            out.writerow([csv_safe(r[k]) for k in keys])
        return ("\ufeff" + buf.getvalue()).encode("utf-8")
    out.writerow(["Kategorie", "Typ", "Host", "Service", "Site", "Vorher", "Nachher",
                  "Bestaetigt", "Downtime", "Seit", "Ausgabe"])
    for r in query_diff(q, page_size=0)["rows"]:
        since = time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(r["since"])) if r["since"] else ""
        out.writerow([csv_safe(v) for v in (
            r["cat"], r["kind"], r["host"], r["svc"], r["site"], state_name(r["kind"], r["old"]),
            state_name(r["kind"], r["new"]), r["ack"], r["dt"], since, r["output"])])
    return ("﻿" + buf.getvalue()).encode("utf-8")


# ---------------------------------------------------------------- Abschlussbericht
CAT_NAMES = {"neu": "Neu", "geaendert": "Geändert", "unsichtbar": "Unsichtbar", "hostdown": "Host down",
             "behoben": "Behoben", "gleich": "Unverändert"}
REPORT_LIMIT = 500


def when(ts):
    return time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(ts)) if ts else ""


def num(value):
    return "{:,}".format(value or 0).replace(",", ".")


def table(head, rows, empty="Keine Einträge"):
    """Alle Zellen werden escaped; Zahlen rechtsbuendig."""
    if not rows:
        return "<p class='mut'>%s</p>" % html.escape(empty)
    numeric = {i for row in rows for i, cell in enumerate(row) if isinstance(cell, int)}
    out = ["<table><thead><tr>"]
    out += ["<th%s>%s</th>" % (" class='num'" if i in numeric else "", html.escape(h)) for i, h in enumerate(head)]
    out.append("</tr></thead><tbody>")
    for row in rows:
        out.append("<tr>")
        for cell in row:
            if isinstance(cell, int):
                out.append("<td class='num'>%s</td>" % num(cell))
            else:
                out.append("<td>%s</td>" % html.escape(str(cell)))
        out.append("</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def build_report(a, b, no_k8s=False):
    snaps = list_snapshots()
    if no_k8s:
        snaps = [dict(x, counts=x["counts_x"]) for x in snaps]
    by_id = {s["id"]: s for s in snaps}
    if a not in by_id or b not in by_id:
        raise ValueError("Snapshot A und B waehlen")
    sa, sb = by_id[a], by_id[b]
    args = {"a": a, "b": b}
    cte = diff_sql(args, no_k8s)
    con = db()
    con.execute("CREATE TEMP TABLE d AS " + cte + "SELECT * FROM diff", args)

    counts = {(r[0], r[1]): r[2] for r in con.execute("SELECT cat, kind, COUNT(*) FROM d GROUP BY cat, kind")}
    summary = [[name, counts.get((c, "host"), 0), counts.get((c, "svc"), 0)] for c, name in CAT_NAMES.items()]

    timeline = [(s["ts"], [when(s["ts"]), "Snapshot #%d %s" % (s["id"], s["label"]),
                           s["counts"]["down"], s["counts"]["unreach"], s["counts"]["crit"],
                           s["counts"]["warn"], s["counts"]["unkn"], ", ".join(s["dead"]) or "–"]) for s in snaps]
    timeline += [(e["ts"], [when(e["ts"]), "▶ " + e["text"], "", "", "", "", "", ""]) for e in list_events()]
    timeline = [row for _, row in sorted(timeline, key=lambda t: t[0])]

    cats = "SUM(cat='neu'), SUM(cat='geaendert'), SUM(cat='unsichtbar'), SUM(cat='hostdown'), " \
           "SUM(cat='behoben'), SUM(cat='gleich')"
    sites = [[r[0] or "(ohne Site)"] + list(r[1:]) for r in
             con.execute("SELECT site, %s FROM d GROUP BY site ORDER BY site" % cats)]
    top = [list(r) for r in con.execute(
        "SELECT svc, site, COUNT(*) AS n, SUM(new IS 2), SUM(new IS 1), SUM(new IS 3) FROM d "
        "WHERE kind = 'svc' AND cat IN ('neu', 'geaendert') GROUP BY svc, site ORDER BY n DESC, svc LIMIT 25")]

    def detail(kind, cat_list):
        marks = ",".join("'%s'" % c for c in cat_list)
        cond = "FROM d WHERE kind = ? AND cat IN (%s)" % marks
        total = con.execute("SELECT COUNT(*) " + cond, (kind,)).fetchone()[0]
        rows = con.execute("SELECT * " + cond + ORDER + " LIMIT %d" % REPORT_LIMIT, (kind,)).fetchall()
        data = []
        for r in rows:
            row = [CAT_NAMES[r["cat"]], state_name(kind, r["old"]) or "–", state_name(kind, r["new"]) or "–",
                   r["host"]]
            if kind == "svc":
                row.append(r["svc"])
            data.append(row + [r["site"], when(r["since"]), r["output"]])
        head = ["Kategorie", "A", "B", "Host"] + (["Service"] if kind == "svc" else []) + ["Site", "Seit", "Ausgabe"]
        note = ""
        if total > REPORT_LIMIT:
            note = "<p class='mut'>%s von %s angezeigt, vollständig im CSV-Export.</p>" % (num(REPORT_LIMIT), num(total))
        return "<h3>%s (%s)</h3>%s%s" % ("Hosts" if kind == "host" else "Services", num(total), note, table(head, data))

    warnings = "".join("<p class='warn'>%s: Site %s ohne Daten – %s</p>" % (n, html.escape(site), html.escape(why))
                       for n, s in (("A", sa), ("B", sb)) for site, why in s["dead"].items())
    scope = "Sites: %s · Host-Filter: %s · Service-Status: %s" % (
        ", ".join(SITES) or "ohne Site-Prüfung", HOST_REGEX or "keiner",
        ", ".join(state_name("svc", x) for x in SERVICE_STATES))
    if no_k8s:
        scope += " · Kubernetes ausgeblendet (%s): %s Einträge in A, %s in B" % (
            K8S_REGEX, num(sa["hidden"]), num(sb["hidden"]))

    parts = [
        "<!doctype html><html lang='de'><head><meta charset='utf-8'><title>Checkmk Snapshot-Bericht</title><style>",
        "body{font:13px/1.45 system-ui,Segoe UI,sans-serif;color:#17202b;max-width:1200px;margin:24px auto;padding:0 16px}",
        "h1{font-size:22px}h2{font-size:16px;margin-top:28px;border-bottom:2px solid #17202b;padding-bottom:3px}",
        "table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:4px 6px;border-bottom:1px solid #d5dbe3;",
        "vertical-align:top;overflow-wrap:anywhere}th{background:#eef1f5}th.num,td.num{text-align:right}td.num+td:not(.num),th.num+th:not(.num){padding-left:18px}.mut{color:#667}",
        ".warn{border:1px solid #c62f35;background:#fdecec;padding:7px 10px;border-radius:6px}",
        "@media print{body{margin:0;font-size:10px}tr{break-inside:avoid}}</style></head><body>",
        "<h1>Checkmk Snapshot-Bericht</h1>",
        "<p><b>A:</b> #%d %s, %s<br><b>B:</b> #%d %s, %s<br>%s<br><span class='mut'>Erstellt: %s</span></p>" % (
            a, html.escape(sa["label"]), when(sa["ts"]), b, html.escape(sb["label"]), when(sb["ts"]),
            html.escape(scope), when(time.time())),
        warnings,
        "<p class='mut'>Erfasst werden nur Probleme: Hosts DOWN/UNREACH und Services auf Hosts im Status UP. "
        "„Behoben“ heißt: in B nicht mehr in der Problemliste.</p>",
        "<h2>Zusammenfassung A → B</h2>", table(["Kategorie", "Hosts", "Services"], summary),
        "<h2>Ablauf</h2>", table(["Zeit", "Ereignis / Snapshot", "DOWN", "UNREACH", "CRIT", "WARN", "UNKNOWN",
                                  "Sites ohne Daten"], timeline),
        "<h2>Sites</h2>", table(["Site"] + list(CAT_NAMES.values()), sites),
        "<h2>Top 25 Services mit neuen oder geänderten Problemen</h2>",
        table(["Service", "Site", "Anzahl", "CRIT", "WARN", "UNKNOWN"], top),
        "<h2>Neue oder geänderte Probleme</h2>", detail("host", ["neu", "geaendert"]),
        detail("svc", ["neu", "geaendert"]),
        "<h2>Unsichtbar (Site ohne Daten)</h2>", detail("host", ["unsichtbar"]), detail("svc", ["unsichtbar"]),
        "</body></html>"]
    con.close()
    return "".join(parts).encode("utf-8")


# ---------------------------------------------------------------- Weboberflaeche
PAGE = r"""<!doctype html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Checkmk Snapshot Tool</title>
<style>
:root{--bg:#0b0f16;--card:#131a24;--card2:#0f151e;--line:#232d3b;--fg:#e8edf4;--mut:#8b98a9;--ok:#34c77b;--warn:#f2bd2c;--crit:#f2555a;--unk:#f5843a;--acc:#5b9bff;--vio:#a78bfa;--hh:64px}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,"Segoe UI",sans-serif;color-scheme:dark}
header{position:sticky;top:0;z-index:20;height:var(--hh);background:rgba(15,21,30,.94);backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
.bar{max-width:1900px;height:100%;margin:0 auto;padding:0 22px;display:flex;align-items:center;gap:14px}
.logo{width:34px;height:34px;border-radius:10px;background:linear-gradient(135deg,var(--acc),var(--vio));display:grid;place-items:center;font-weight:800;color:#0b0f16}
h1{font-size:17px;margin:0;line-height:1.2}#scope{color:var(--mut);font-size:12px}
.pill{border:1px solid var(--line);border-radius:99px;padding:4px 12px;font-size:12.5px;white-space:nowrap}
.pill::before{content:"";display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--ok);margin-right:7px}
.pill.run::before{background:var(--acc);animation:blink 1s infinite alternate}.pill.off::before{background:var(--crit)}@keyframes blink{to{opacity:.2}}
.grow{flex:1}main{max-width:1900px;margin:0 auto;padding:18px 22px 40px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 16px;margin-bottom:14px}
.title{font-size:11.5px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:var(--mut);margin-bottom:9px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.two{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(0,1fr);gap:14px;margin-bottom:14px}.two .card{margin:0}
button,input,select{font:inherit;color:var(--fg);background:var(--card2);border:1px solid var(--line);border-radius:9px;padding:7px 12px;transition:border-color .12s,background .12s}
button{cursor:pointer}button:hover:not(:disabled),select:hover,input:hover{border-color:var(--acc)}button:disabled{opacity:.4;cursor:default}
:focus-visible{outline:2px solid var(--acc);outline-offset:1px}
button.p{background:var(--acc);border-color:var(--acc);color:#08101f;font-weight:600}
button.x{padding:1px 9px;color:var(--mut);background:transparent;border-color:transparent}button.x:hover{color:var(--crit);border-color:var(--crit)!important}
.switch{display:inline-flex;align-items:center;gap:9px;cursor:pointer;user-select:none;white-space:nowrap}
.switch input{appearance:none;width:38px;height:22px;border-radius:99px;padding:0;margin:0;position:relative;background:#2a3445;cursor:pointer;border:0}
.switch input::after{content:"";position:absolute;top:3px;left:3px;width:16px;height:16px;border-radius:50%;background:#fff;transition:transform .15s}
.switch input:checked{background:var(--acc)}.switch input:checked::after{transform:translateX(16px)}.switch small{color:var(--mut)}
.k8s{border:1px solid var(--line);border-radius:99px;padding:6px 14px 6px 9px}.k8s:has(input:checked){border-color:var(--acc);background:rgba(91,155,255,.1)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:12px;margin-bottom:14px}
.kpi{--c:var(--mut);background:linear-gradient(180deg,color-mix(in srgb,var(--c) 13%,var(--card)),var(--card));border:1px solid var(--line);border-top:3px solid var(--c);border-radius:14px;padding:5px;display:flex;flex-direction:column}
.kpi button{background:transparent;border:1px solid transparent;text-align:left}.kpi button:hover{border-color:var(--c)!important}
.kpi button.on{border-color:var(--c);background:color-mix(in srgb,var(--c) 18%,transparent)}
.kpi .main{padding:6px 10px}.kpi span{display:block;color:var(--mut);font-size:12px}.kpi .main b{display:block;font-size:32px;line-height:1.25;font-variant-numeric:tabular-nums}
.parts{display:grid;grid-template-columns:repeat(3,1fr);gap:3px;border-top:1px solid var(--line);margin-top:4px;padding-top:4px}
.parts button{padding:4px 10px}.parts b{display:block;font-size:17px;font-variant-numeric:tabular-nums}.both{padding:2px 10px 3px}
.up{color:var(--crit)!important}.dn{color:var(--ok)!important}
a{color:#a9c9ff;text-decoration:none}a:hover{color:var(--acc);text-decoration:underline;text-underline-offset:3px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600;font-size:12px;white-space:nowrap}.num{text-align:right;font-variant-numeric:tabular-nums}
tbody tr:hover td{background:#18212e}
summary{cursor:pointer;list-style:none}summary::-webkit-details-marker{display:none}summary.title{margin:0}summary.title::after{content:" ▾"}details:not([open]) summary.title::after{content:" ▸"}
.snaps{max-height:300px;overflow:auto;margin-top:9px}.snaps th{position:sticky;top:0;background:var(--card);z-index:1}
tr.ev td{background:rgba(91,155,255,.12)}tr.grp{cursor:pointer}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:14px}
.tile{--c:var(--mut);background:var(--card);border-left:4px solid var(--c);border-radius:12px;padding:9px 13px;text-align:left}
.tile.on{border-color:var(--c);background:color-mix(in srgb,var(--c) 16%,var(--card))}.tile b{display:block;font-size:23px;font-variant-numeric:tabular-nums}.tile span{color:var(--mut);font-size:12px}
.tile.on span{color:var(--fg)}
.tablecard{padding:4px 8px 12px}#maintable thead th{position:sticky;top:var(--hh);background:var(--card);z-index:5;box-shadow:0 1px 0 var(--line)}
#maintable.list{table-layout:fixed}#maintable.list td{overflow-wrap:anywhere}
#maintable.list th:nth-child(1){width:140px}#maintable.list th:nth-child(2){width:27%}#maintable.list th:nth-child(3){width:19%}#maintable.list th:nth-child(4){width:185px}#maintable.list td:nth-child(4){white-space:nowrap}
#maintable.list td:first-child{box-shadow:inset 3px 0 0 var(--c,transparent)}
.sub{display:block;color:var(--mut);font-size:12px;margin-top:3px}.chip{display:inline-block;border:1px solid var(--line);border-radius:6px;padding:0 7px;font-size:11.5px}
.out{color:var(--mut);display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;cursor:pointer}.out.open{display:block;color:var(--fg)}
.b{display:inline-block;padding:1px 8px;border-radius:6px;font-size:11.5px;font-weight:700;color:#0b0e12;background:var(--mut)}
.s-UP,.s-OK{background:var(--ok)}.s-WARN{background:var(--warn)}.s-DOWN,.s-CRIT{background:var(--crit)}.s-UNKNOWN,.s-UNREACH{background:var(--unk)}
.alert{border-color:var(--crit);background:rgba(242,85,90,.1);color:#ffc1c3;white-space:pre-wrap}.mut{color:var(--mut)}[hidden]{display:none!important}
@media(max-width:1250px){.two{grid-template-columns:1fr}}@media(max-width:1100px){.two{grid-template-columns:1fr}.tablecard{overflow-x:auto}#maintable thead th{position:static}#maintable.list{min-width:900px}header .scopebox{display:none}}
</style></head><body>
<header><div class="bar"><div class="logo">CS</div><div class="scopebox"><h1>Checkmk Snapshot Tool</h1><div id="scope">Checkmk</div></div>
<span id="status" class="pill">Verbinde …</span><span class="grow"></span>
<label class="switch k8s" id="k8sbox" hidden><input type="checkbox" id="nok8s"><span>Kubernetes ausblenden <small id="k8scount"></small></span></label></div></header>
<main>
<div id="error" class="card alert" hidden></div>
<div class="title" id="kpititle"></div><div class="kpis" id="kpis"></div>
<div class="two">
<div class="card"><div class="title">Snapshot</div><div class="row">
<input id="label" placeholder="Bezeichnung" value="Vorher" maxlength="60" style="width:150px">
<button data-l="Vorher">Vorher</button><button data-l="Während">Während</button><button data-l="Nachher">Nachher</button>
<button class="p" id="take">Snapshot ziehen</button><span class="grow"></span>
<label class="mut">alle <input id="mins" type="number" min="1" value="5" style="width:66px"> Min.</label><button id="auto">Auto starten</button></div></div>
<div class="card"><div class="title">Ereignis-Marker</div><div class="row">
<input id="evtext" placeholder="z. B. Wartung gestartet" maxlength="200" style="flex:1;min-width:200px">
<input id="evtime" type="datetime-local" step="1" title="leer = jetzt"><button id="evadd">Marker setzen</button></div></div></div>
<details class="card" open><summary class="title">Verlauf</summary><div class="snaps"><table><thead><tr><th>#</th><th>Zeit</th><th>Bezeichnung / Ereignis</th>
<th class="num">Host DOWN</th><th class="num">UNREACH</th><th class="num">CRIT</th><th class="num">WARN</th><th class="num">UNKNOWN</th>
<th class="num">Dauer</th><th>Sites ohne Daten</th><th></th></tr></thead><tbody id="snaps"></tbody></table></div></details>
<div class="card"><div class="title">Vergleich</div><div class="row"><select id="a"></select><span class="mut">→</span><select id="b"></select>
<span class="grow"></span><button id="csv">CSV</button><button id="report" title="Bericht A → B als HTML-Datei">HTML-Bericht</button></div>
<div class="row" style="margin-top:9px">
<input id="search" type="search" placeholder="Suche Host / Service / Site / Ausgabe" style="flex:1;min-width:240px">
<select id="kind"><option value="">Hosts + Services</option><option value="host">nur Hosts</option><option value="svc">nur Services</option></select>
<select id="state"><option value="">alle Status</option><option value="host:1">DOWN</option><option value="host:2">UNREACH</option>
<option value="svc:2">CRIT</option><option value="svc:1">WARN</option><option value="svc:3">UNKNOWN</option></select>
<select id="group"><option value="">Einzelliste</option><option value="svc">Gruppiert: Service</option>
<option value="site">Gruppiert: Site</option><option value="svcsite">Gruppiert: Service + Site</option></select>
<select id="flag"><option value="">Gesamt (mit Ack/Downtime)</option><option value="open">nur offen</option>
<option value="dt">nur Downtime</option><option value="ack">nur Ack</option></select></div>
<div id="drill" class="row" style="margin-top:9px" hidden><span id="drilltext" class="chip"></span><button id="drillclear">Filter aufheben ✕</button></div></div>
<div id="dead" class="card alert" hidden></div>
<div class="tiles" id="tiles"></div>
<div class="card tablecard"><table id="maintable"><thead id="head"></thead><tbody id="rows"></tbody></table>
<div class="row" style="margin-top:12px;padding:0 8px"><button id="prev">‹ Zurück</button><button id="next">Weiter ›</button><span id="pager" class="mut"></span></div></div>
</main><script>
const $=i=>document.getElementById(i);
const CATS={neu:["Neu","seit A dazugekommen","--crit"],geaendert:["Geändert","anderer Status","--warn"],unsichtbar:["Unsichtbar","Site liefert nichts","--vio"],
hostdown:["Host down","Service verdeckt","--unk"],behoben:["Behoben","in B kein Problem","--ok"],gleich:["Unverändert","in A und B","--mut"],aktuell:["Aktuell","Probleme in B","--acc"]};
const KPIS=[["down","Host DOWN","--crit","host:1"],["unreach","Host UNREACH","--unk","host:2"],["crit","Service CRIT","--crit","svc:2"],["warn","Service WARN","--warn","svc:1"],["unkn","Service UNKNOWN","--unk","svc:3"]];
let snaps=[],events=[],cat="",page=0,follow=true,rev=null,auto=0,seq=0,webUrl="",drill=null,k8sOn=false;
try{$("nok8s").checked=localStorage.getItem("cmksnapshot.nok8s")==="1"}catch(e){}
const hideK8s=()=>k8sOn&&$("nok8s").checked;
const counts=s=>hideK8s()?s.counts_x:s.counts;
function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e}
const fmt=t=>t?new Date(t*1000).toLocaleString("de-DE"):"";
const nf=v=>Number(v||0).toLocaleString("de-DE");
function ago(t){if(!t)return"";let m=Math.max(0,Math.floor((Date.now()/1000-t)/60));if(m<60)return`vor ${m} Min.`;const h=Math.floor(m/60);if(h<48)return`vor ${h} Std.`;return`vor ${Math.floor(h/24)} Tagen`}
const sname=(k,s)=>s===null?null:(k==="host"?["UP","DOWN","UNREACH"]:["OK","WARN","CRIT","UNKNOWN"])[s];
async function api(url,body){const o=body?{method:"POST",headers:{"Content-Type":"application/json","X-Requested-With":"cmk-snapshot"},body:JSON.stringify(body)}:{};
const r=await fetch(url,o);if(!r.ok)throw new Error(await r.text());return r.json()}
function showError(m){$("error").hidden=!m;$("error").textContent=m||""}
function params(){const p=new URLSearchParams({a:$("a").value||0,b:$("b").value||0,kind:$("kind").value,state:$("state").value,
search:$("search").value,flag:$("flag").value,inb:drill&&drill.inb?1:0,nok8s:hideK8s()?1:0,group:$("group").value,cat,page});
if(drill){if(drill.svc!==undefined){p.set("fsvc",drill.svc);p.set("fkind",drill.kind)}if(drill.site!==undefined)p.set("fsite",drill.site)}return p}
function cmkLink(text,host,site,svc){if(!/^https?:\/\//i.test(webUrl))return document.createTextNode(text);
const q=new URLSearchParams({view_name:svc?"service":"host",host});if(svc)q.set("service",svc);if(site)q.set("site",site);
const a=el("a",text);a.href=webUrl+"/check_mk/view.py?"+q.toString().replace(/\+/g,"%20");a.target="_blank";a.rel="noopener noreferrer";
a.title="In Checkmk öffnen";return a}
function cell(content,cls){const td=el("td",undefined,cls);td.append(content);return td}
function delButton(title,question,url,id){const b=el("button","✕","x");b.title=title;
b.onclick=async()=>{if(!confirm(question))return;try{await api(url,{id});await poll()}catch(e){showError(e.message)}};return b}
const snapBy=i=>snaps.find(s=>String(s.id)===$(i).value);
let kpiSeq=0;
function pickKpi(state,flag){const active=drill&&drill.inb&&$("state").value===state&&$("flag").value===flag;
$("state").value=active?"":state;$("flag").value=active?"":flag;$("kind").value="";cat="";drill=active?null:{inb:true};page=0;showDrill();refresh()}
async function renderKpis(){const box=$("kpis"),b=snapBy("b"),a=snapBy("a"),mine=++kpiSeq;
$("kpititle").textContent=b?`Stand B · #${b.id} ${b.label} · ${fmt(b.ts)}${hideK8s()?" · ohne Kubernetes":""}`:"";
$("k8scount").textContent=b&&b.hidden?`· ${nf(b.hidden)} ${hideK8s()?"ausgeblendet":"in B"}`:"";
if(!b){box.replaceChildren();return}
const d=await api(`/api/kpi?a=${a?a.id:0}&b=${b.id}&nok8s=${hideK8s()?1:0}`);if(mine!==kpiSeq)return;box.replaceChildren();
for(const [key,name,color,state] of KPIS){const v=d.b[key],c=el("div",undefined,"kpi");c.style.setProperty("--c",`var(${color})`);
const on=f=>drill&&drill.inb&&$("state").value===state&&$("flag").value===f?" on":"";
const main=el("button",undefined,"main"+on("open"));main.title="Offen = ohne Downtime und ohne Ack. Klick zeigt diese Einträge.";
const diff=d.a&&a.id!==b.id?v.open-d.a[key].open:null;
main.append(el("span",name+" · offen"),el("b",nf(v.open)),el("span",diff===null?"\u00a0":(diff>0?"+":diff<0?"−":"±")+nf(Math.abs(diff))+" ggü. A",diff>0?"up":diff<0?"dn":""));
main.onclick=()=>pickKpi(state,"open");const parts=el("div",undefined,"parts");
for(const [flag,text,num] of [["dt","Downtime",v.dt],["ack","Ack",v.ack],["","Gesamt",v.total]]){const p=el("button",undefined,on(flag).trim());
p.append(el("span",text),el("b",nf(num)));p.onclick=()=>pickKpi(state,flag);parts.append(p)}
c.append(main,parts);if(v.both)c.append(el("span",`${nf(v.both)} in Downtime und Ack`,"both"));box.append(c)}}
function renderTimeline(){const t=$("snaps");t.replaceChildren();
const all=[...snaps.map(s=>({ts:s.ts,s})),...events.map(e=>({ts:e.ts,e}))].sort((x,y)=>y.ts-x.ts);
for(const {s,e} of all){const tr=el("tr",undefined,e?"ev":"");
if(e){tr.append(el("td","▶"),el("td",fmt(e.ts)));const td=el("td",e.text);td.colSpan=8;tr.append(td,
cell(delButton("Marker löschen",`Marker „${e.text}“ löschen?`,"/api/event/delete",e.id)))}
else{[s.id,fmt(s.ts),s.label].forEach(v=>tr.append(el("td",v)));
["down","unreach","crit","warn","unkn"].forEach(k=>tr.append(el("td",nf(counts(s)[k]),"num")));
tr.append(el("td",s.duration+" s","num"),el("td",Object.keys(s.dead).join(", ")||"–"),
cell(delButton("Snapshot löschen",`Snapshot #${s.id} „${s.label}“ endgültig löschen?`,"/api/delete",s.id)))}
t.append(tr)}}
function fillSelects(){const a=$("a"),b=$("b"),oa=a.value,ob=b.value,has=v=>snaps.some(s=>String(s.id)===v);
a.replaceChildren(new Option("A: – (nur B anzeigen)",0));b.replaceChildren();
for(const s of snaps){const n=`#${s.id} ${s.label} · ${new Date(s.ts*1000).toLocaleTimeString("de-DE")}`;a.add(new Option("A: "+n,s.id));b.add(new Option("B: "+n,s.id))}
if(snaps.length){const base=[...snaps].reverse().find(s=>s.label.startsWith("Vorher"))||snaps[snaps.length-1];
a.value=has(oa)?oa:(snaps.length>1?base.id:0);b.value=(!follow&&has(ob))?ob:snaps[0].id;
if(oa!==a.value)cat="";if(oa!==a.value||ob!==b.value)page=0}}
function badge(state){return el("span",state,"b s-"+state)}
function setHead(cols){const tr=el("tr");for(const [text,cls] of cols)tr.append(el("th",text,cls));$("head").replaceChildren(tr)}
function renderList(rows){$("maintable").className="list";setHead(["Status","Host","Service","Seit","Ausgabe"].map(t=>[t]));
for(const r of rows){const tr=el("tr"),st=el("td"),o=sname(r.kind,r.old),n=sname(r.kind,r.new);
const now=n||o;st.style.setProperty("--c",r.cat==="behoben"?"var(--ok)":`var(${{WARN:"--warn",CRIT:"--crit",DOWN:"--crit",UNREACH:"--unk",UNKNOWN:"--unk"}[now]||"--mut"})`);
if(o&&n&&o!==n)st.append(badge(o),document.createTextNode(" → "),badge(n));
else if(n)st.append(badge(n));else st.append(badge(o),document.createTextNode(r.cat==="behoben"?" → weg":" → ?"));
st.append(el("span",[CATS[r.cat][0],r.hard?"":"soft",r.ack?"ack":"",r.dt?"DT":""].filter(Boolean).join(" · "),"sub"));
const host=cell(cmkLink(r.host,r.host,r.site));if(r.site){const s=el("span",undefined,"sub");s.append(el("span",r.site,"chip"));host.append(s)}
const since=el("td",fmt(r.since));since.append(el("span",ago(r.since),"sub"));
const out=el("div",r.output,"out");out.title="Anklicken zum Auf-/Zuklappen";out.onclick=()=>out.classList.toggle("open");
tr.append(st,host,cell(r.svc?cmkLink(r.svc,r.host,r.site,r.svc):el("span","(Host)","mut")),since,cell(out));$("rows").append(tr)}}
function renderGroups(rows,group){$("maintable").className="";const bySvc=group!=="site",bySite=group!=="svc";
const keys=$("a").value==="0"?[]:["neu","geaendert","unsichtbar","hostdown","behoben","gleich"];
const states=[["down","DOWN"],["unreach","UNREACH"],["crit","CRIT"],["warn","WARN"],["unkn","UNKNOWN"]];
setHead([...(bySvc?[["Service"]]:[]),...(bySite?[["Site"]]:[]),["Anzahl","num"],...keys.map(k=>[CATS[k][0],"num"]),...states.map(s=>["B: "+s[1],"num"])]);
for(const r of rows){const tr=el("tr",undefined,"grp");tr.title="Anklicken für die Einzelliste";
if(bySvc)tr.append(el("td",r.svc||"(Host)"));if(bySite)tr.append(el("td",r.site||"–"));
tr.append(el("td",nf(r.total),"num"),...keys.map(k=>el("td",nf(r[k]),"num"+(r[k]?"":" mut"))),
...states.map(s=>el("td",nf(r[s[0]]),"num"+(r[s[0]]?"":" mut"))));
tr.onclick=()=>{drill={inb:drill?drill.inb:false};if(bySvc){drill.svc=r.svc;drill.kind=r.kind}if(bySite)drill.site=r.site;$("group").value="";page=0;showDrill();refresh()};
$("rows").append(tr)}}
function showDrill(){$("drill").hidden=!drill;if(!drill)return;const parts=[];if(drill.inb)parts.push("nur Stand B");
if(drill.svc!==undefined)parts.push("Service: "+(drill.svc||"(Host)"));if(drill.site!==undefined)parts.push("Site: "+(drill.site||"–"));
$("drilltext").textContent="Filter · "+parts.join(" · ")}
async function loadDiff(){$("report").disabled=!snaps.length||$("a").value==="0";renderKpis().catch(e=>showError(e.message));
if(!snaps.length){seq++;for(const i of ["tiles","head","rows"])$(i).replaceChildren();$("dead").hidden=true;$("pager").textContent="Noch keine Snapshots";
$("prev").disabled=$("next").disabled=true;return}
const mine=++seq;const d=await api("/api/diff?"+params());if(mine!==seq)return;
const msgs=[];for(const [n,s] of [["A",snapBy("a")],["B",snapBy("b")]])if(s)for(const [site,why] of Object.entries(s.dead))msgs.push(`${n}: Site ${site} – ${why}`);
$("dead").hidden=!msgs.length;$("dead").textContent=msgs.join("\n");
const t=$("tiles");t.replaceChildren();const keys=$("a").value==="0"?["aktuell"]:["neu","geaendert","unsichtbar","hostdown","behoben","gleich"];
for(const k of keys){const b=el("button",undefined,"tile"+(cat===k?" on":""));b.style.setProperty("--c",`var(${CATS[k][2]})`);b.append(el("span",CATS[k][0]),el("b",nf(d.cats[k])),el("span",CATS[k][1]));
b.onclick=()=>{cat=cat===k?"":k;page=0;refresh()};t.append(b)}
$("rows").replaceChildren();if(d.group)renderGroups(d.rows,d.group);else renderList(d.rows);
if(!d.rows.length){const td=el("td","Keine Einträge","mut");td.colSpan=15;const tr=el("tr");tr.append(td);$("rows").append(tr)}
const pages=Math.max(1,Math.ceil(d.total/d.page_size));$("pager").textContent=`Seite ${page+1} / ${pages} · ${nf(d.total)} ${d.group?"Gruppen":"Einträge"}`;
$("prev").disabled=page<=0;$("next").disabled=page+1>=pages}
function refresh(){loadDiff().catch(e=>showError(e.message))}
async function poll(){try{const s=await api("/api/status");auto=s.auto_min;webUrl=s.web_url;k8sOn=s.k8s;$("k8sbox").hidden=!k8sOn;
$("take").disabled=s.running;$("auto").textContent=auto?"Auto stoppen":"Auto starten";
const next=auto?` · Auto ${new Date(s.auto_next*1000).toLocaleTimeString("de-DE")} (alle ${auto} Min.)`:"";
$("status").textContent=(s.running?"Snapshot läuft … "+s.progress:"Bereit")+next;$("status").className="pill"+(s.running?" run":"");$("scope").textContent=s.scope;showError(s.error);
if(s.rev!==rev){[snaps,events]=await Promise.all([api("/api/snapshots"),api("/api/events")]);fillSelects();renderTimeline();await loadDiff();rev=s.rev}}
catch(e){$("status").textContent="Keine Verbindung";$("status").className="pill off";showError("Tool nicht erreichbar: "+e.message)}}
document.querySelectorAll("[data-l]").forEach(b=>b.onclick=()=>$("label").value=b.dataset.l);
$("take").onclick=async()=>{try{follow=true;await api("/api/snapshot",{label:$("label").value});poll()}catch(e){showError(e.message)}};
$("auto").onclick=async()=>{try{await api("/api/auto",{minutes:auto?0:Number($("mins").value)});poll()}catch(e){showError(e.message)}};
async function addEvent(){const text=$("evtext").value.trim();if(!text){$("evtext").focus();return}
const t=$("evtime").value,ts=Math.floor((t?new Date(t).getTime():Date.now())/1000);
try{await api("/api/event",{text,ts});$("evtext").value="";$("evtime").value="";await poll()}catch(e){showError(e.message)}}
$("evadd").onclick=addEvent;$("evtext").onkeydown=e=>{if(e.key==="Enter")addEvent()};
for(const i of ["a","b","kind","state","flag","group"])$(i).onchange=()=>{if(i==="b")follow=snaps.length&&$("b").value==snaps[0].id;
if(i==="a")cat="";if(i==="group"&&$("group").value){drill=drill&&drill.inb?{inb:true}:null;showDrill()}page=0;refresh()};
$("nok8s").onchange=()=>{try{localStorage.setItem("cmksnapshot.nok8s",$("nok8s").checked?"1":"0")}catch(e){}page=0;renderTimeline();refresh()};
$("drillclear").onclick=()=>{if(drill&&drill.inb){$("state").value="";$("flag").value=""}drill=null;showDrill();page=0;refresh()};
let timer;$("search").oninput=()=>{clearTimeout(timer);timer=setTimeout(()=>{page=0;refresh()},400)};
$("prev").onclick=()=>{page--;refresh();scrollToTable()};$("next").onclick=()=>{page++;refresh();scrollToTable()};
function scrollToTable(){window.scrollTo({top:$("tiles").offsetTop-80})}
$("csv").onclick=()=>location.href="/export.csv?"+params();
$("report").onclick=()=>location.href=`/report.html?a=${$("a").value}&b=${$("b").value}&nok8s=${hideK8s()?1:0}`;
(async function loop(){await poll();setTimeout(loop,3000)})();
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "cmksnapshot"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def reply(self, code, body, ctype="application/json", extra=None):
        if not isinstance(body, bytes):
            body = (json.dumps(body) if ctype == "application/json" else body).encode()
        self.send_response(code)
        headers = {"Content-Type": ctype + "; charset=utf-8", "Content-Length": str(len(body)),
                   "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}
        headers.update(extra or {})
        for key, val in headers.items():
            self.send_header(key, val)
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        if not APP_PASSWORD:  # nur lokale Hostnamen zulassen (Schutz gegen DNS-Rebinding)
            if re.match(r"(127\.0\.0\.1|localhost)(:\d+)?$", self.headers.get("Host", ""), re.IGNORECASE):
                return True
            self.reply(403, "Zugriff nur ueber localhost oder mit APP_PASSWORD", "text/plain")
            return False
        expected = b"Basic " + base64.b64encode(("%s:%s" % (APP_USER, APP_PASSWORD)).encode())
        if hmac.compare_digest(self.headers.get("Authorization", "").encode(), expected):
            return True
        self.reply(401, "Login erforderlich", "text/plain", {"WWW-Authenticate": 'Basic realm="cmk-snapshot"'})
        return False

    def do_GET(self):
        if not self.authorized():
            return
        url = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True))
        try:
            if url.path == "/":
                self.reply(200, PAGE, "text/html")
            elif url.path == "/api/status":
                con = db()
                last = con.execute("SELECT COALESCE(MAX(id),0) FROM snap").fetchone()[0]
                con.close()
                scope = "%s · Filter: %s" % ("%d Sites" % len(SITES) if SITES else
                                             "ohne Site-Prüfung (CMK_SITES leer)", HOST_REGEX or "alle Hosts")
                self.reply(200, dict(STATUS, last_id=last, scope=scope, web_url=CMK_WEB_URL,
                                     k8s=bool(K8S_REGEX)))
            elif url.path == "/api/snapshots":
                self.reply(200, list_snapshots())
            elif url.path == "/api/kpi":
                no_k8s = q.get("nok8s") == "1" and bool(K8S_REGEX)
                a, b = int(q.get("a") or 0), int(q.get("b") or 0)
                self.reply(200, {"a": kpi_counts(a, no_k8s) if a else None, "b": kpi_counts(b, no_k8s)})
            elif url.path == "/api/events":
                self.reply(200, list_events())
            elif url.path == "/report.html":
                a, b = int(q.get("a") or 0), int(q.get("b") or 0)
                self.reply(200, build_report(a, b, q.get("nok8s") == "1" and bool(K8S_REGEX)), "text/html",
                           {"Content-Disposition": "attachment; filename=bericht_%d_%d.html" % (a, b)})
            elif url.path == "/api/diff":
                self.reply(200, query_diff(q))
            elif url.path == "/export.csv":
                name = "vergleich_%d_%d.csv" % (int(q.get("a") or 0), int(q.get("b") or 0))
                self.reply(200, export_csv(q), "text/csv",
                           {"Content-Disposition": "attachment; filename=" + name})
            else:
                self.reply(404, "Nicht gefunden", "text/plain")
        except ValueError:
            self.reply(400, "Ungueltige Parameter", "text/plain")

    def do_POST(self):
        if not self.authorized():
            return
        if self.headers.get("X-Requested-With") != "cmk-snapshot":  # CSRF-Schutz
            self.reply(403, "Verboten", "text/plain")
            return
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 4096)
            data = json.loads(self.rfile.read(length) or b"{}")
            if self.path == "/api/snapshot":
                label = str(data.get("label") or "Snapshot")[:60]
                if start_snapshot(label):
                    self.reply(202, {"ok": True})
                else:
                    self.reply(409, "Es laeuft bereits ein Snapshot", "text/plain")
            elif self.path == "/api/auto":
                minutes = max(0, min(int(data.get("minutes") or 0), 1440))
                STATUS.update(auto_min=minutes, auto_next=time.time() if minutes else 0)
                self.reply(200, {"ok": True})
            elif self.path == "/api/delete":
                delete_snapshot(int(data["id"]))
                self.reply(200, {"ok": True})
            elif self.path == "/api/event":
                text = str(data.get("text") or "").strip()[:200]
                ts = int(data.get("ts") or time.time())
                if not text or not 0 < ts < 4102444800:
                    raise ValueError("Marker")
                add_event(ts, text)
                self.reply(200, {"ok": True})
            elif self.path == "/api/event/delete":
                delete_event(int(data["id"]))
                self.reply(200, {"ok": True})
            else:
                self.reply(404, "Nicht gefunden", "text/plain")
        except (ValueError, TypeError, AttributeError, KeyError, OverflowError):
            self.reply(400, "Ungueltige Anfrage", "text/plain")


def main():
    global OPENER, CMK_PASSWORD
    if "checkmk.example.com" in CMK_URL or CMK_USER in ("", "dein.benutzer"):
        sys.exit("Bitte CMK_URL und CMK_USER im CONFIG-Block des Skripts eintragen")
    try:
        re.compile(K8S_REGEX)
    except re.error as exc:
        sys.exit("K8S_REGEX ist kein gueltiger Ausdruck: %s" % exc)
    if BIND not in ("127.0.0.1", "localhost") and not APP_PASSWORD:
        sys.exit("BIND ist nicht localhost: bitte APP_PASSWORD setzen")
    if not CMK_PASSWORD:
        if not sys.stdin.isatty():
            sys.exit("Kein Terminal fuer die Passwortabfrage: CMK_PASSWORD setzen")
        CMK_PASSWORD = getpass.getpass("Checkmk-Passwort fuer %s: " % CMK_USER)
    OPENER = build_opener()
    try:
        check_login()
        print("Checkmk-Login ok")
    except CmkError as exc:
        if exc.status in (401, 403):
            sys.exit("Checkmk-Login abgelehnt: %s" % exc)
        print("Warnung, Checkmk-Test fehlgeschlagen:", exc, file=sys.stderr)
    init_db()
    threading.Thread(target=auto_loop, daemon=True).start()
    print("Checkmk Snapshot Tool laeuft auf http://%s:%d  (DB: %s)" % (BIND, PORT, DB_PATH))
    try:
        ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
