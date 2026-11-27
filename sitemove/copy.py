"""Step 2: copy files and database from the old server to this (new) server.

The old server is only read: rsync pulls files, mysqldump streams the database.
A dump of the database is kept on the new server, so nothing depends on the old one afterwards.
"""
import datetime
import gzip
import os
import re
import secrets
import shutil
import subprocess
import tempfile

from .inventory import parse_wpconfig
from .shell import CommandError, q, run

NOT_COPIED = ["wp-content/cache/", "wp-content/upgrade/", "*.log", "error_log", ".DS_Store"]


def rsync_pull(source, src_root, dest_root, delete=False, dry_run=False, exclude=()):
    os.makedirs(dest_root, exist_ok=True)
    cmd = ["rsync", "-rlptDz", "--info=stats2", "--partial", "-e", source.ssh_option()]
    if source.sudo:
        cmd += ["--rsync-path", "sudo -n rsync"]
    if delete:
        cmd += ["--delete"]
    if dry_run:
        cmd += ["--dry-run"]
    for pattern in list(NOT_COPIED) + list(exclude):
        cmd += ["--exclude", pattern]
    cmd += ["%s:%s/" % (source.target, src_root.rstrip("/")), dest_root.rstrip("/") + "/"]
    out = run(cmd, timeout=6 * 3600)
    stats = {}
    for key, label in (("files", "Number of regular files transferred"), ("total_files", "Number of files"),
                       ("bytes", "Total transferred file size")):
        m = re.search(label + r":\s*([\d,.]+)", out)
        if m:
            stats[key] = int(m.group(1).replace(",", "").split(".")[0])
    return stats


def _cnf_value(v):
    """Option-file value: quoted, so '#' or ';' in a password is not read as a comment."""
    return '"%s"' % v.replace("\\", "\\\\").replace('"', '\\"')


def client_cnf(user, password, host):
    lines = ["[client]", "user=%s" % _cnf_value(user), "password=%s" % _cnf_value(password)]
    if host and host not in ("localhost", ""):
        h, _, port = host.partition(":")
        lines.append("host=%s" % h)
        if port.isdigit():
            lines.append("port=%s" % port)
    return "\n".join(lines) + "\n"


def dump_source_db(source, db, creds, out_path):
    """Stream mysqldump from the old server into a gzip file here. Password goes through stdin, never argv."""
    dump = ("mysqldump --defaults-extra-file=/dev/stdin --single-transaction --quick --routines --triggers "
            "--no-tablespaces --default-character-set=utf8mb4 %s" % q(db))
    if creds is None:                      # use the old server's root socket (needs --sudo or root)
        dump = dump.replace("--defaults-extra-file=/dev/stdin ", "")
    p = source.popen(dump)
    if creds is not None:
        p.stdin.write(client_cnf(creds["db_user"], creds["db_password"], creds["db_host"]).encode())
    p.stdin.close()
    size = 0
    with gzip.open(out_path, "wb") as gz:
        for chunk in iter(lambda: p.stdout.read(1 << 20), b""):
            gz.write(chunk)
            size += len(chunk)
    err = p.stderr.read().decode("utf-8", "replace")
    if p.wait() != 0 or size == 0:
        raise CommandError("mysqldump on the old server failed: %s" % err.strip()[-400:])
    return size


def local_mysql(sql=None, db=None, stdin_file=None, cnf=None):
    """Run mysql on this server (root via unix socket unless cnf is given)."""
    cmd = ["mysql"]
    tmp = None
    if cnf:
        fd, tmp = tempfile.mkstemp(prefix="sitemove-", suffix=".cnf")
        with os.fdopen(fd, "w") as fh:
            fh.write(cnf)
        os.chmod(tmp, 0o600)
        cmd = ["mysql", "--defaults-extra-file=" + tmp]
    if db:
        cmd.append(db)
    try:
        if stdin_file:
            with gzip.open(stdin_file, "rb") as src:
                p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
                shutil.copyfileobj(src, p.stdin, 1 << 20)
                p.stdin.close()
                err = p.stderr.read().decode("utf-8", "replace")
                if p.wait() != 0:
                    raise CommandError("import failed: %s" % err.strip()[-400:])
            return ""
        return run(cmd + ["-N", "-e", sql])
    finally:
        if tmp:
            os.unlink(tmp)


IDENT = re.compile(r"^[A-Za-z0-9_]{1,64}$")


def create_target_db(name, user, password):
    for v in (name, user):
        if not IDENT.match(v):
            raise ValueError("unsafe database or user name: %r" % v)
    pw = password.replace("\\", "\\\\").replace("'", "\\'")
    local_mysql("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; "
                "CREATE USER IF NOT EXISTS '%s'@'localhost' IDENTIFIED BY '%s'; "
                "ALTER USER '%s'@'localhost' IDENTIFIED BY '%s'; "
                "GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost'; FLUSH PRIVILEGES;"
                % (name, user, pw, user, pw, name, user))


def rewrite_wpconfig(path, db_name, db_user, db_password, db_host="localhost"):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    for key, val in (("DB_NAME", db_name), ("DB_USER", db_user), ("DB_PASSWORD", db_password), ("DB_HOST", db_host)):
        safe = val.replace("\\", "\\\\").replace("'", "\\'")
        text, n = re.subn(r"""define\(\s*(['"])%s\1\s*,\s*(['"])(?:\\.|(?!\2).)*\2\s*\)""" % key,
                          lambda m, k=key, v=safe: "define( '%s', '%s' )" % (k, v), text)
        if n == 0:
            raise ValueError("%s not found in wp-config.php" % key)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def fix_permissions(root, owner):
    run(["chown", "-R", owner, root])
    for dirpath, _dirs, files in os.walk(root):
        os.chmod(dirpath, 0o755)
        for f in files:
            p = os.path.join(dirpath, f)
            if not os.path.islink(p):
                os.chmod(p, 0o644)
    wpc = os.path.join(root, "wp-config.php")
    if os.path.exists(wpc):
        os.chmod(wpc, 0o640)


POOL_FILES = ["/etc/php-fpm.d/www.conf", "/etc/opt/remi/php*/php-fpm.d/www.conf", "/etc/php/*/fpm/pool.d/www.conf"]


def pool_user(text):
    """The user PHP-FPM runs as, from a pool file (RHEL: apache, Debian: www-data)."""
    user = group = None
    for line in text.splitlines():
        m = re.match(r"\s*(user|group)\s*=\s*(\S+)", line)
        if m:
            if m.group(1) == "user":
                user = m.group(2)
            else:
                group = m.group(2)
    return "%s:%s" % (user, group or user) if user else None


def web_owner():
    """Files must belong to the user PHP runs as, or WordPress cannot write uploads."""
    import glob
    for pattern in POOL_FILES:
        for path in sorted(glob.glob(pattern), reverse=True):
            try:
                with open(path) as fh:
                    owner = pool_user(fh.read())
            except OSError:
                continue
            if owner:
                return owner
    for user in ("www-data", "apache", "nginx"):
        try:
            run(["id", user])
            return "%s:%s" % (user, user)
        except CommandError:
            continue
    return "root:root"


def selinux_labels(root, wordpress, log=print):
    """On RHEL with SELinux: correct labels, and let PHP write to uploads only."""
    if not shutil.which("selinuxenabled") or subprocess.run(["selinuxenabled"]).returncode != 0:
        return None
    rw = os.path.join(root, "wp-content", "uploads")
    if wordpress and os.path.isdir(rw):
        if shutil.which("semanage"):
            run(["semanage", "fcontext", "-a", "-t", "httpd_sys_rw_content_t", rw + "(/.*)?"], check=False)
        else:
            run(["chcon", "-R", "-t", "httpd_sys_rw_content_t", rw], check=False)
    run(["restorecon", "-R", root], check=False)
    log("    SELinux labels set (uploads folder writable by the web server)")
    return True


def stable_password(workdir, db_user):
    """Same password on every run: changing it during a final sync would break the live new site."""
    path = os.path.join(workdir, "db-password-%s" % db_user)
    try:
        with open(path) as fh:
            pw = fh.read().strip()
        if pw:
            return pw
    except OSError:
        pass
    pw = secrets.token_urlsafe(24)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(pw + "\n")
    return pw


def copy_site(source, site_name, src_root, dest_root, workdir, wordpress=True, target_db=None,
              target_db_user=None, final=False, owner=None, new_url=None, source_db=None, log=print):
    """Copy one site. Returns a dict that is saved in the migration state."""
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    state = {"site": site_name, "source": source.target, "src_root": src_root, "dest_root": dest_root,
             "time": stamp, "final_sync": final}

    log("1/4 Copying files from %s:%s ..." % (source.target, src_root))
    # after the first run, keep the new wp-config.php: overwriting it, even for a second, would break the new site
    keep = ["/wp-config.php"] if wordpress and os.path.exists(os.path.join(dest_root, "wp-config.php")) else []
    state["files"] = rsync_pull(source, src_root, dest_root, delete=final, exclude=keep)
    log("    %s files copied, %s bytes" % (state["files"].get("files", "?"), state["files"].get("bytes", "?")))

    creds = None
    if wordpress:
        text = source.run("cat %s" % q(src_root.rstrip("/") + "/wp-config.php"))
        creds = parse_wpconfig(text, secrets=True)
        state["source_db"] = creds["db_name"]
        state["table_prefix"] = creds["prefix"]
    if wordpress or target_db or source_db:
        db_name = target_db or source_db or re.sub(r"[^A-Za-z0-9_]", "_", site_name)[:48]
        db_user = target_db_user or db_name[:32]
        src_db = creds["db_name"] if creds else (source_db or target_db)
        os.makedirs(workdir, exist_ok=True)
        dump_path = os.path.join(workdir, "db-%s.sql.gz" % stamp)
        log("2/4 Dumping database %s from the old server ..." % src_db)
        size = dump_source_db(source, src_db, creds, dump_path)
        os.chmod(dump_path, 0o600)
        state["db_dump"] = dump_path
        state["db_dump_bytes"] = size
        log("    %.1f MB, saved in %s" % (size / 1e6, dump_path))

        log("3/4 Importing into %s on this server ..." % db_name)
        password = stable_password(workdir, db_user)
        create_target_db(db_name, db_user, password)
        local_mysql(db=db_name, stdin_file=dump_path)
        state["target_db"] = db_name
        state["target_db_user"] = db_user
        if wordpress:
            rewrite_wpconfig(os.path.join(dest_root, "wp-config.php"), db_name, db_user, password)
            log("    wp-config.php points to the new database (its own random password, kept for later runs)")
        else:
            cred_file = os.path.join(workdir, "db-credentials.txt")
            with open(cred_file, "w") as fh:
                fh.write("database=%s\nuser=%s\npassword=%s\n" % (db_name, db_user, password))
            os.chmod(cred_file, 0o600)
            log("    database credentials saved in %s (update your app config)" % cred_file)
    else:
        log("2/4 No database for this site (static or no WordPress found).")
        log("3/4 skipped")

    if new_url and wordpress:
        wp = shutil.which("wp")
        if wp:
            old = run([wp, "option", "get", "siteurl", "--path=" + dest_root, "--allow-root"]).strip()
            run([wp, "search-replace", old, new_url, "--all-tables-with-prefix", "--skip-columns=guid",
                 "--path=" + dest_root, "--allow-root"])
            state["url_changed"] = [old, new_url]
            log("    URLs changed: %s -> %s" % (old, new_url))
        else:
            log("    WARNING: wp-cli not found, URLs were NOT changed (install wp-cli or change them by hand)")

    log("4/4 Setting owner and permissions ...")
    owner = owner or web_owner()
    fix_permissions(dest_root, owner)
    state["owner"] = owner
    state["selinux"] = selinux_labels(dest_root, wordpress, log)
    return state
