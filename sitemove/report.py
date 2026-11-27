"""The migration report: what was moved, the proof it works, and how to switch and roll back."""
import html
import time

COLOR = {"pass": "#1a7f37", "ok": "#1a7f37", "warn": "#b35900", "action": "#1f5a96", "info": "#555", "fail": "#c62828"}
ICON = {"pass": "✅", "ok": "✅", "warn": "⚠️", "action": "\U0001F449", "info": "ℹ️", "fail": "❌"}
FONT = "-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif"


def e(s):
    return html.escape(str(s if s is not None else ""))


def build(site, inv, state, verify, dns_notes, client="", provider=""):
    """Returns the report as HTML."""
    s = inv_site(inv, site) or {}
    overall = verify.get("overall", "unknown") if verify else "not verified"
    word = {"pass": "Ready to switch", "warn": "Ready to switch, with notes", "fail": "NOT ready: problems found"}.get(
        overall, "Not verified yet")
    p = []
    w = p.append
    w('<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
      '<title>Migration report - %s</title></head>' % e(site))
    w('<body style="margin:0;background:#f3f4f6;font-family:%s;color:#111827">' % FONT)
    w('<div style="max-width:760px;margin:24px auto;background:#fff;border-radius:12px;padding:28px 32px">')
    w('<div style="font:600 12px %s;letter-spacing:1px;color:#6b7280;text-transform:uppercase">Website migration report · %s</div>'
      % (FONT, e(time.strftime("%d %B %Y"))))
    w('<h1 style="margin:6px 0 2px;font-size:24px">%s</h1>' % e(site))
    if client:
        w('<div style="color:#6b7280">%s</div>' % e(client))
    color = COLOR.get(overall, "#555")
    w('<div style="margin:18px 0;padding:16px 18px;border-left:6px solid %s;background:#f9fafb;border-radius:8px">' % color)
    w('<div style="font-weight:700;font-size:19px;color:%s">%s %s</div>' % (color, ICON.get(overall, ""), e(word)))
    w('<div style="margin-top:6px;color:#374151">From <b>%s</b> (%s) to the new server. The old server was only read, '
      'never changed: your site keeps running there until DNS is switched.</div>' % (e(inv.get("source", "")), e(inv.get("os", ""))))
    w('</div>')

    # what was moved
    w(h2("What was moved"))
    fc = next((c.get("data", {}) for c in (verify or {}).get("checks", []) if c["check"] == "files"), {})
    rows = [("Website files", "%s files, %s" % (_n(fc.get("files")), _mb(fc.get("bytes"))) if fc else "copied"),
            ("Folder on the new server", state.get("dest_root", "")),
            ("Web server (old)", "%s, %s" % (s.get("server", "?"), inv.get("php", "") or "PHP unknown"))]
    if state.get("target_db"):
        rows.append(("Database", "%s → %s (%s, dump kept on the new server)" % (
            state.get("source_db", "") or "", state["target_db"], _mb(state.get("db_dump_bytes")))))
    if s.get("wordpress"):
        rows.append(("WordPress", "yes, wp-config.php updated with a new database password"))
    if state.get("url_changed"):
        rows.append(("Address changed", "%s → %s" % tuple(state["url_changed"])))
    w(table(rows))

    # proof
    if verify:
        w(h2("Proof it works on the new server"))
        w('<table style="width:100%;border-collapse:collapse;font-size:14px">')
        for c in verify.get("checks", []):
            w('<tr><td style="padding:6px 8px;border-bottom:1px solid #eee;width:28px">%s</td>'
              '<td style="padding:6px 8px;border-bottom:1px solid #eee;font-weight:600;width:140px">%s</td>'
              '<td style="padding:6px 8px;border-bottom:1px solid #eee;color:#374151">%s</td></tr>'
              % (ICON.get(c["status"], ""), e(c["check"]), e(c["detail"])))
        w('</table>')

    # before switching: dns and leftovers
    w(h2("Before the switch"))
    items = list(dns_notes or [])
    bad = [j for j in inv.get("cron", []) if j.get("suspicious")]
    if bad:
        items.append(("warn", "Suspicious scheduled task on the old server (downloads and runs code): %s. "
                      "It was NOT copied. Check whether the old server was hacked." % "; ".join(j["job"] for j in bad[:3])))
    jobs = [j for j in inv.get("cron", []) if not j.get("suspicious") and (not s.get("root") or s["root"] in j["job"])]
    if jobs:
        items.append(("action", "Recreate %d scheduled task(s) from the old server on the new one: %s" % (
            len(jobs), "; ".join("%s: %s" % (j["owner"], j["job"]) for j in jobs[:5]))))
    if inv.get("mail_services"):
        items.append(("warn", "The old server also runs email services (%s). Keep it running until mailboxes are moved."
                      % ", ".join(inv["mail_services"])))
    if s.get("ssl_cert"):
        items.append(("action", "Issue the HTTPS certificate on the new server right after the switch "
                      "(for example: certbot --nginx -d %s)." % " -d ".join(s.get("names", [site])[:2])))
    if not items:
        items.append(("ok", "Nothing to do: no scheduled tasks, email services or certificates to move for this site."))
    w(notes(items))

    w(h2("How to switch"))
    w(ol(["Do a final sync just before the switch (sitemove copy %s --final), during a quiet hour." % e(site),
          "Change the A record of %s (and www) to the new server's IP address." % e(site),
          "Check from outside: sitemove dns %s --new-ip NEW_IP --propagation" % e(site),
          "Keep the old server untouched for at least 7 days."]))
    w(h2("If anything goes wrong (rollback)"))
    w(ol(["Point the A record back to the old server's IP. Nothing was changed there, so it works immediately.",
          "Orders or comments made on the new server since the switch are in its database: copy them back if needed.",
          "The database dump from the migration is kept on the new server: %s" % e(state.get("db_dump", "-"))]))

    w('<div style="margin-top:28px;padding-top:12px;border-top:1px solid #e5e7eb;color:#6b7280;font-size:12px">')
    if provider:
        w('Migration done by <b style="color:#374151">%s</b>. ' % e(provider))
    w('Generated by <a style="color:#6b7280" href="https://github.com/ahmedbmohamed/website-migration-kit">website-migration-kit</a>.</div>')
    w('</div></body></html>')
    return "".join(p)


def inv_site(inv, name):
    for s in inv.get("sites", []):
        if name in s.get("names", []):
            return s
    return None


def h2(text):
    return '<h2 style="font-size:16px;margin:26px 0 8px;color:#1f5a96">%s</h2>' % e(text)


def table(rows):
    out = ['<table style="width:100%;border-collapse:collapse;font-size:14px">']
    for k, v in rows:
        out.append('<tr><td style="padding:6px 8px;border-bottom:1px solid #eee;color:#6b7280;width:210px">%s</td>'
                   '<td style="padding:6px 8px;border-bottom:1px solid #eee">%s</td></tr>' % (e(k), e(v)))
    out.append("</table>")
    return "".join(out)


def notes(items):
    out = ['<div style="font-size:14px">']
    for level, text in items:
        out.append('<div style="padding:5px 0">%s %s</div>' % (ICON.get(level, ""), e(text)))
    out.append("</div>")
    return "".join(out)


def ol(items):
    return '<ol style="font-size:14px;line-height:1.6;padding-left:20px">%s</ol>' % "".join("<li>%s</li>" % i for i in items)


def _n(v):
    return "{:,}".format(v) if isinstance(v, int) else "?"


def _mb(v):
    return "%.1f MB" % (v / 1e6) if isinstance(v, (int, float)) and v else "?"
