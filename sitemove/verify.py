"""Step 3: prove the new server serves the same site before anyone touches DNS."""
import html
import http.client
import os
import re
import socket
import ssl

from .shell import CommandError, q

PASS, WARN, FAIL = "pass", "warn", "fail"
IGNORE_FILES = re.compile(r"^(wp-config\.php|wp-content/(cache|upgrade)/|.*\.log$|error_log$)")
ERROR_MARKERS = ["Error establishing a database connection", "There has been a critical error",
                 "Fatal error:", "Parse error:", "Warning: ", "502 Bad Gateway", "504 Gateway"]


def check(name, status, detail, **data):
    return {"check": name, "status": status, "detail": detail, "data": data}


# ------------------------------------------------------------------ files
def file_list_local(root):
    out = {}
    for dirpath, _, files in os.walk(root):
        for f in files:
            p = os.path.join(dirpath, f)
            if os.path.islink(p):
                continue
            rel = os.path.relpath(p, root)
            try:
                out[rel] = os.path.getsize(p)
            except OSError:
                pass
    return out


def file_list_remote(source, root):
    text = source.run("find %s -type f -printf '%%P\\t%%s\\n'" % q(root.rstrip("/")), timeout=1800)
    out = {}
    for line in text.splitlines():
        rel, _, size = line.rpartition("\t")
        if size.isdigit():
            out[rel] = int(size)
    return out


def compare_files(old, new):
    old = {k: v for k, v in old.items() if not IGNORE_FILES.match(k)}
    new = {k: v for k, v in new.items() if not IGNORE_FILES.match(k)}
    missing = sorted(set(old) - set(new))
    different = sorted(k for k in set(old) & set(new) if old[k] != new[k])
    extra = sorted(set(new) - set(old))
    return missing, different, extra


def verify_files(source, src_root, dest_root):
    old = file_list_remote(source, src_root)
    new = file_list_local(dest_root)
    missing, different, extra = compare_files(old, new)
    total = sum(v for k, v in old.items())
    detail = "%d files (%.1f MB) on the old server" % (len(old), total / 1e6)
    if missing or different:
        return check("files", FAIL, "%s; %d missing, %d different on the new server: %s" % (
            detail, len(missing), len(different), ", ".join((missing + different)[:8])), files=len(old), bytes=total), \
            (missing, different, extra)
    return check("files", PASS, detail + "; all present with the same size on the new server", files=len(old), bytes=total), \
        (missing, different, extra)


# ------------------------------------------------------------------ database
COUNT_SQL = ("SELECT CONCAT('SELECT ''', table_name, ''', COUNT(*) FROM `', table_name, '`') FROM information_schema.tables "
             "WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE' ORDER BY table_name")


def parse_counts(text):
    out = {}
    for line in text.splitlines():
        cols = line.split("\t")
        if len(cols) == 2 and cols[1].strip().isdigit():
            out[cols[0]] = int(cols[1])
    return out


def counts_remote(source, db, creds):
    from .copy import client_cnf
    cnf = client_cnf(creds["db_user"], creds["db_password"], creds["db_host"]) if creds else ""
    opt = "--defaults-extra-file=/dev/stdin " if creds else ""
    # first ask for the list of tables, then count rows in each
    queries = source.run("mysql %s-N %s -e %s" % (opt, q(db), q(COUNT_SQL)), input=cnf)
    union = " UNION ALL ".join(line.strip() for line in queries.splitlines() if line.strip())
    if not union:
        return {}
    return parse_counts(source.run("mysql %s-N %s -e %s" % (opt, q(db), q(union)), input=cnf, timeout=1800))


def counts_local(db):
    from .copy import local_mysql
    queries = local_mysql(COUNT_SQL, db=db)
    union = " UNION ALL ".join(line.strip() for line in queries.splitlines() if line.strip())
    return parse_counts(local_mysql(union, db=db)) if union else {}


def compare_counts(old, new):
    missing = sorted(set(old) - set(new))
    diff = sorted(t for t in set(old) & set(new) if old[t] != new[t])
    return missing, diff


def verify_db(source, src_db, creds, target_db):
    old = counts_remote(source, src_db, creds)
    new = counts_local(target_db)
    missing, diff = compare_counts(old, new)
    detail = "%d tables, %d rows on the old server" % (len(old), sum(old.values()))
    if missing or diff:
        changes = ", ".join(["%s (old %d / new %d)" % (t, old[t], new.get(t, 0)) for t in (missing + diff)[:6]])
        # live sites keep writing temporary data: sessions, logs, caches, and WordPress transients in *_options
        def harmless(t):
            if re.search(r"(session|_log|cache|transient|actionscheduler|wc_admin)", t):
                return True
            return t.endswith("options") and abs(old[t] - new.get(t, 0)) <= max(10, old[t] // 20)
        volatile = all(harmless(t) for t in diff)
        if volatile and not missing:
            return check("database", WARN, detail + "; small differences in temporary data only (WordPress writes "
                         "cache/transients on every visit): " + changes)
        return check("database", FAIL, detail + "; differences: " + changes)
    return check("database", PASS, detail + "; every table has the same number of rows")


# ------------------------------------------------------------------ HTTP
def fetch(ip, host, path="/", https=True, timeout=20, port=None):
    """GET a page from a given IP with the right Host header / SNI, without touching DNS."""
    port = port or (443 if https else 80)
    try:
        if https:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE          # the new server may not have its certificate yet
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
            conn.sock = None
            raw = socket.create_connection((ip, port), timeout=timeout)
            conn.sock = ctx.wrap_socket(raw, server_hostname=host)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", path, headers={"Host": host, "User-Agent": "sitemove-verify/0.1"})
        r = conn.getresponse()
        body = r.read(2_000_000).decode("utf-8", "replace")
        loc = r.getheader("Location", "")
        conn.close()
        return {"status": r.status, "body": body, "location": loc}
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return {"status": None, "body": "", "location": "", "error": str(exc)}


def title(body):
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
    return html.unescape(re.sub(r"\s+", " ", m.group(1)).strip()) if m else ""


def compare_pages(path, old, new):
    name = "page " + path
    if new.get("error") or new["status"] is None:
        return check(name, FAIL, "new server did not answer: %s" % new.get("error", ""))
    errors = [m for m in ERROR_MARKERS if m in new["body"] and m not in old["body"]]
    if errors:
        return check(name, FAIL, "new server shows an error: %s" % errors[0])
    if old["status"] is not None and old["status"] != new["status"]:
        if not (300 <= old["status"] < 400 and 300 <= new["status"] < 400):
            return check(name, FAIL, "status differs: old %s, new %s" % (old["status"], new["status"]))
    t_old, t_new = title(old["body"]), title(new["body"])
    if t_old and t_old != t_new:
        return check(name, WARN, "title differs: old %r, new %r" % (t_old, t_new))
    lo, ln = len(old["body"]), len(new["body"])
    if lo > 500 and abs(lo - ln) > 0.3 * lo:
        return check(name, WARN, "page size differs a lot: old %d bytes, new %d bytes" % (lo, ln))
    return check(name, PASS, "status %s%s" % (new["status"], ", title \"%s\"" % t_new[:60] if t_new else ""))


def verify_http(host, old_ip, new_ip, paths, https=True):
    out = []
    for path in paths:
        old = fetch(old_ip, host, path, https) if old_ip else {"status": None, "body": "", "location": ""}
        new = fetch(new_ip, host, path, https)
        if https and new["status"] is None and not old_ip:
            new = fetch(new_ip, host, path, https=False)
        out.append(compare_pages(path, old, new))
    return out


def resolve(host):
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


def summarize(checks):
    statuses = [c["status"] for c in checks]
    return FAIL if FAIL in statuses else WARN if WARN in statuses else PASS


__all__ = ["CommandError", "verify_files", "verify_db", "verify_http", "summarize", "resolve"]
