"""sitemove: inventory -> copy -> verify -> dns -> report."""
import argparse
import json
import os
import sys

from . import __version__, dnscheck, report, verify
from .copy import copy_site
from .inventory import find_site, inventory, parse_wpconfig
from .shell import CommandError, Source, q

STATE_DIR = os.environ.get("SITEMOVE_DIR", "/var/lib/sitemove")


def site_dir(site):
    d = os.path.join(STATE_DIR, site)
    os.makedirs(d, exist_ok=True)
    try:
        os.chmod(STATE_DIR, 0o700)
    except OSError:
        pass
    return d


def load(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def save(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    os.replace(tmp, path)


def source_from(args):
    return Source(args.source, args.port, args.sudo, args.identity)


def get_inventory(args, refresh=False):
    path = os.path.join(STATE_DIR, "inventory-%s.json" % args.source.replace("@", "_at_"))
    inv = None if refresh else load(path)
    if inv is None:
        os.makedirs(STATE_DIR, exist_ok=True)
        inv = inventory(source_from(args))
        save(path, inv)
    return inv


# ------------------------------------------------------------------ commands
def cmd_inventory(args):
    inv = get_inventory(args, refresh=True)
    if args.json:
        print(json.dumps(inv, indent=1))
        return 0
    print("Old server: %s (%s)  %s" % (inv["source"], inv["os"], inv["php"]))
    print("\nWebsites:")
    for s in inv["sites"]:
        wp = " WordPress (db %s)" % s["wordpress"]["db_name"] if s.get("wordpress") else ""
        size = " %s MB" % s["size_mb"] if s.get("size_mb") is not None else ""
        print("  - %-35s %-8s %s%s%s%s" % (", ".join(s["names"][:2]) or "(no name)", s["server"], s["root"], size, wp,
                                          "  HTTPS" if s.get("ssl_cert") else ""))
    for root in inv["wordpress_without_vhost"]:
        print("  - WordPress in %s (no web server config found for it)" % root)
    print("\nDatabases: %s" % (", ".join("%s (%.1f MB)" % (k, v["size_mb"]) for k, v in inv["databases"].items())
                                or inv.get("database_error") or "none found (try --sudo)"))
    print("Scheduled tasks: %d" % len(inv["cron"]))
    for j in inv["cron"][:10]:
        print("  - %s%s: %s" % ("SUSPICIOUS (downloads and runs code, possible malware) " if j.get("suspicious") else "",
                                j["owner"], j["job"]))
    print("HTTPS certificates: %s" % (", ".join("%s (until %s)" % (c["domain"], c["expires"]) for c in inv["certs"]) or "none"))
    if inv["mail_services"]:
        print("WARNING: this server also runs email (%s). Plan the mailboxes separately." % ", ".join(inv["mail_services"]))
    print("\nSaved. Next: sitemove copy SITE --from %s" % inv["source"])
    return 0


def cmd_copy(args):
    src = source_from(args)
    inv = get_inventory(args)
    s = find_site(inv, args.site)
    src_root = args.source_root or (s["root"] if s else None)
    if not src_root:
        print("I could not find %s on the old server. Give its folder with --source-root." % args.site, file=sys.stderr)
        return 2
    wordpress = not args.no_wordpress and (bool(s and s.get("wordpress")) or args.source_root is not None and _has_wp(src, src_root))
    dest = args.to or os.path.join("/var/www", args.site)
    d = site_dir(args.site)
    state = copy_site(src, args.site, src_root, dest, d, wordpress=wordpress, target_db=args.db, target_db_user=args.db_user,
                      final=args.final, owner=args.owner, new_url=args.new_url, source_db=args.source_db)
    save(os.path.join(d, "state.json"), state)
    print("\nDone. Next: sitemove verify %s --from %s" % (args.site, args.source))
    return 0


def _has_wp(src, root):
    return src.run("test -f %s && echo yes || true" % q(root.rstrip("/") + "/wp-config.php")).strip() == "yes"


def cmd_verify(args):
    src = source_from(args)
    d = site_dir(args.site)
    state = load(os.path.join(d, "state.json"))
    if not state:
        print("Run `sitemove copy %s` first." % args.site, file=sys.stderr)
        return 2
    checks = []
    if not args.http_only:
        c, _ = verify.verify_files(src, state["src_root"], state["dest_root"])
        checks.append(c)
        if state.get("target_db"):
            creds = None
            if state.get("source_db"):
                creds = parse_wpconfig(src.run("cat %s" % q(state["src_root"].rstrip("/") + "/wp-config.php")), secrets=True)
            checks.append(verify.verify_db(src, creds["db_name"] if creds else state["target_db"], creds, state["target_db"]))
    old_ip = args.old_ip or verify.resolve(args.site) or verify.resolve(src.host)
    paths = args.path or (["/", "/wp-login.php", "/robots.txt"] if state.get("source_db") else ["/"])
    checks += verify.verify_http(args.site, old_ip, args.new_ip, paths, https=not args.http)
    result = {"overall": verify.summarize(checks), "checks": checks, "old_ip": old_ip, "new_ip": args.new_ip}
    save(os.path.join(d, "verify.json"), result)
    for c in checks:
        print("%-5s %-22s %s" % (c["status"].upper(), c["check"], c["detail"]))
    print("\nResult: %s" % {"pass": "READY to switch DNS", "warn": "ready, read the warnings",
                             "fail": "NOT ready - fix the failures first"}[result["overall"]])
    return 1 if result["overall"] == "fail" else 0


def cmd_dns(args):
    recs = dnscheck.records(args.domain)
    for rtype in ("A", "AAAA", "www", "MX", "NS"):
        v = recs.get(rtype)
        if isinstance(v, dict):
            print("%-4s error: %s" % (rtype, v["error"]))
        elif v:
            print("%-4s %s" % (rtype, ", ".join("%s (TTL %ss)" % (x if not isinstance(x, tuple) else "%s %s" % x, t) for x, t in v)))
    print()
    for level, text in dnscheck.advice(args.domain, recs, args.old_ip, args.new_ip):
        print("%s %s" % ({"ok": "OK  ", "warn": "WARN", "action": "TODO", "info": "INFO"}[level], text))
    if args.propagation and args.new_ip:
        print("\nWhere the big public resolvers send visitors now:")
        for name, r in dnscheck.propagation(args.domain, args.new_ip).items():
            print("  %-10s %s" % (name, r.get("error") or ("NEW server" if r["switched"] else "old: %s" % ", ".join(r["ips"]))))
    if args.site_dir_save:
        save(os.path.join(site_dir(args.domain), "dns.json"), {"records": recs,
                                                             "notes": dnscheck.advice(args.domain, recs, args.old_ip, args.new_ip)})
    return 0


def cmd_report(args):
    d = site_dir(args.site)
    state = load(os.path.join(d, "state.json"), {})
    verify_res = load(os.path.join(d, "verify.json"))
    dns = load(os.path.join(d, "dns.json"), {})
    inv = load(os.path.join(STATE_DIR, "inventory-%s.json" % state.get("source", "").replace("@", "_at_")), {})
    page = report.build(args.site, inv, state, verify_res, dns.get("notes"), args.client, args.provider)
    out = args.out or os.path.join(d, "migration-report.html")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(page)
    print("Report: %s" % out)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sitemove", description="Move a website to a new server: inventory, copy, verify, switch.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd")

    def src_args(p):
        p.add_argument("--from", dest="source", required=True, help="old server, user@host")
        p.add_argument("--port", default=22, type=int)
        p.add_argument("--sudo", action="store_true", help="use sudo on the old server (read-only commands)")
        p.add_argument("-i", "--identity", help="SSH key for the old server")

    p = sub.add_parser("inventory", help="list sites, databases, cron jobs, certificates and email on the old server")
    src_args(p)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("copy", help="copy one site (files + database) to this server")
    p.add_argument("site")
    src_args(p)
    p.add_argument("--to", help="folder on this server (default /var/www/SITE)")
    p.add_argument("--source-root", help="folder on the old server, if not found automatically")
    p.add_argument("--db", help="database name on this server")
    p.add_argument("--db-user", help="database user on this server")
    p.add_argument("--source-db", help="database to copy for a non-WordPress site")
    p.add_argument("--no-wordpress", action="store_true")
    p.add_argument("--final", action="store_true", help="final sync: also delete files removed on the old server")
    p.add_argument("--new-url", help="change the WordPress address (needs wp-cli)")
    p.add_argument("--owner", help="owner of the files, e.g. www-data:www-data")

    p = sub.add_parser("verify", help="compare files, database and pages between old and new server")
    p.add_argument("site")
    src_args(p)
    p.add_argument("--new-ip", default="127.0.0.1")
    p.add_argument("--old-ip")
    p.add_argument("--path", action="append", help="extra page to compare (repeatable)")
    p.add_argument("--http", action="store_true", help="test over plain HTTP instead of HTTPS")
    p.add_argument("--http-only", action="store_true", help="only compare pages")

    p = sub.add_parser("dns", help="DNS records, TTL advice, email warning, propagation check")
    p.add_argument("domain")
    p.add_argument("--old-ip")
    p.add_argument("--new-ip")
    p.add_argument("--propagation", action="store_true")
    p.add_argument("--no-save", dest="site_dir_save", action="store_false")

    p = sub.add_parser("report", help="write the client migration report (HTML)")
    p.add_argument("site")
    p.add_argument("--client", default="")
    p.add_argument("--provider", default="")
    p.add_argument("--out")

    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return 2
    try:
        return {"inventory": cmd_inventory, "copy": cmd_copy, "verify": cmd_verify, "dns": cmd_dns,
                "report": cmd_report}[args.cmd](args)
    except CommandError as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1
    except PermissionError as exc:
        print("Permission denied (%s): run sitemove as root on the new server." % exc, file=sys.stderr)
        return 1
