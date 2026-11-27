"""DNS before and after the switch: TTL advice, mail records, and where the domain points now."""
from . import dnsmini

PUBLIC_RESOLVERS = {"Google": "8.8.8.8", "Cloudflare": "1.1.1.1", "Quad9": "9.9.9.9"}


def records(domain):
    out = {}
    for rtype in ("A", "AAAA", "MX", "NS"):
        try:
            out[rtype] = dnsmini.query(domain, rtype, with_ttl=True)
        except dnsmini.DNSError as exc:
            out[rtype] = {"error": str(exc)}
    try:
        out["www"] = dnsmini.query("www." + domain, "A", with_ttl=True)
    except dnsmini.DNSError:
        out["www"] = []
    return out


def advice(domain, recs, old_ip=None, new_ip=None):
    """Plain-English list of what to do and what to watch, from the DNS records."""
    notes = []
    a = recs.get("A") if isinstance(recs.get("A"), list) else []
    ttl = max([t for _, t in a] or [0])
    if not a:
        notes.append(("warn", "No A record found for %s: check the domain name." % domain))
    elif ttl > 600:
        notes.append(("action", "TTL is %d seconds (%s). Lower it to 300 at least %s before switching, "
                      "so the switch spreads in minutes instead of hours." % (ttl, _dur(ttl), _dur(ttl))))
    else:
        notes.append(("ok", "TTL is %d seconds: the switch will spread in about %s." % (ttl, _dur(ttl))))
    ips = [ip for ip, _ in a]
    if new_ip and new_ip in ips:
        notes.append(("ok", "%s already points to the new server (%s)." % (domain, new_ip)))
    elif old_ip and old_ip in ips:
        notes.append(("info", "%s still points to the old server (%s)." % (domain, old_ip)))
    mx = recs.get("MX") if isinstance(recs.get("MX"), list) else []
    mx_hosts = [h for (_, h), _ in mx] if mx and isinstance(mx[0][0], tuple) else []
    if mx_hosts:
        same = [h for h in mx_hosts if h.rstrip(".") in (domain, "mail." + domain)]
        if same:
            notes.append(("warn", "Email (MX %s) is handled by your own domain. If email runs on the OLD server, "
                          "do not delete it: point only the website (A record) to the new server, "
                          "or migrate the mailboxes separately." % ", ".join(same)))
        else:
            notes.append(("ok", "Email is hosted elsewhere (%s): switching the website does not touch email." % ", ".join(mx_hosts[:3])))
    else:
        notes.append(("info", "No MX record: this domain does not receive email."))
    return notes


def propagation(domain, new_ip):
    """Ask big public resolvers where the domain points now."""
    out = {}
    for name, server in PUBLIC_RESOLVERS.items():
        try:
            ips = [v for v, _ in dnsmini.query(domain, "A", servers=[server], with_ttl=True, tries=1)]
            out[name] = {"ips": ips, "switched": new_ip in ips}
        except dnsmini.DNSError as exc:
            out[name] = {"error": str(exc)}
    return out


def _dur(seconds):
    if seconds < 120:
        return "%d seconds" % seconds
    if seconds < 7200:
        return "%d minutes" % (seconds // 60)
    if seconds < 172800:
        return "%d hours" % (seconds // 3600)
    return "%d days" % (seconds // 86400)
