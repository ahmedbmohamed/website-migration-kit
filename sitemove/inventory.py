"""Step 1: list everything on the old server that a migration must not forget."""
import re

PROBE = r'''
sec() { printf '\n### %s\n' "$1"; }
sec os; . /etc/os-release 2>/dev/null; echo "$PRETTY_NAME"; uname -r
sec hostname; hostname -f 2>/dev/null || hostname
sec php; php -v 2>/dev/null | head -1
sec nginx; command -v nginx >/dev/null && nginx -T 2>/dev/null
sec apache
for f in /etc/apache2/sites-enabled/* /etc/httpd/conf.d/*.conf /etc/httpd/conf/httpd.conf /usr/local/apache/conf/httpd.conf; do
  [ -f "$f" ] && { echo "# file: $f"; cat "$f"; }
done
sec wordpress
for f in $(find /var/www /srv /home /usr/share/nginx -maxdepth 5 -name wp-config.php -not -path '*/node_modules/*' 2>/dev/null); do
  echo "#### $f"; grep -E "^\s*(define|\\\$table_prefix)" "$f"
done
sec databases
mysql -N -e "SELECT table_schema, ROUND(SUM(data_length+index_length)/1048576,1), COUNT(*) FROM information_schema.tables WHERE table_schema NOT IN ('mysql','information_schema','performance_schema','sys') GROUP BY table_schema" 2>&1
sec cron
for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u" 2>/dev/null | grep -vE '^\s*(#|$)' | sed "s|^|$u\t|"; done
for f in /etc/cron.d/*; do [ -f "$f" ] && grep -vE '^\s*(#|$|SHELL|PATH|MAILTO)' "$f" | sed "s|^|$f\t|"; done
sec certs
for c in /etc/letsencrypt/live/*/cert.pem; do [ -f "$c" ] && echo "$c	$(openssl x509 -enddate -noout -in "$c" 2>/dev/null | cut -d= -f2)"; done
sec ports
ss -Htln 2>/dev/null || netstat -tln 2>/dev/null
sec sizes
'''

SECTION = re.compile(r"^### (\w+)\s*$", re.M)


def split_sections(text):
    parts = SECTION.split(text)
    out = {}
    for i in range(1, len(parts) - 1, 2):
        out[parts[i]] = parts[i + 1].strip("\n")
    return out


# ------------------------------------------------------------------ nginx
def _tokens(conf):
    conf = re.sub(r"(?m)^\s*#.*$", "", conf)
    conf = re.sub(r"(?<![\w'\"])#[^\n]*", "", conf)
    buf = ""
    quote = None
    for ch in conf:
        if quote:
            buf += ch
            if ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
            buf += ch
        elif ch in "{};":
            if buf.strip():
                yield buf.strip()
            yield ch
            buf = ""
        else:
            buf += ch
    if buf.strip():
        yield buf.strip()


def parse_nginx(conf):
    """Server blocks from `nginx -T`: [{names, root, listen, ssl_cert, php}]."""
    toks = list(_tokens(conf))
    sites, stack, cur = [], [], None
    i = 0
    while i < len(toks):
        tok = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else ""
        i += 1
        if tok in (";", "{"):
            continue
        if tok == "}":
            if stack and stack.pop() == "server" and cur is not None:
                sites.append(cur)
                cur = None
            continue
        words = tok.split()
        if nxt == "{":                      # block opener
            i += 1
            if words[0] == "server" and cur is None and "server" not in stack:
                cur = {"names": [], "root": "", "listen": [], "ssl_cert": "", "php": False, "server": "nginx"}
                stack.append("server")
            else:
                stack.append(words[0])
            continue
        if cur is None:
            continue
        key, vals = words[0], [v.strip("'\"") for v in words[1:]]
        if key == "server_name":
            cur["names"] += [v for v in vals if v not in ("_", "")]
        elif key == "root" and vals and (stack[-1] == "server" or not cur["root"]):
            cur["root"] = vals[0]
        elif key == "listen":
            cur["listen"].append(" ".join(vals))
        elif key == "ssl_certificate" and vals:
            cur["ssl_cert"] = vals[0]
        elif key == "fastcgi_pass":
            cur["php"] = True
    return sites


# ------------------------------------------------------------------ apache
def parse_apache(conf):
    sites = []
    for m in re.finditer(r"<VirtualHost\s+([^>]*)>(.*?)</VirtualHost>", conf, re.S | re.I):
        body = m.group(2)
        site = {"names": [], "root": "", "listen": [m.group(1).strip()], "ssl_cert": "", "php": True, "server": "apache"}
        for line in body.splitlines():
            parts = line.strip().split()
            if not parts or parts[0].startswith("#"):
                continue
            key = parts[0].lower()
            vals = [p.strip("'\"") for p in parts[1:]]
            if key == "servername" and vals:
                site["names"].insert(0, vals[0])
            elif key == "serveralias":
                site["names"] += vals
            elif key == "documentroot" and vals:
                site["root"] = vals[0]
            elif key == "sslcertificatefile" and vals:
                site["ssl_cert"] = vals[0]
        sites.append(site)
    return sites


# ------------------------------------------------------------------ WordPress
DEFINE = re.compile(r"""define\(\s*(['"])(\w+)\1\s*,\s*(['"])((?:\\.|(?!\3).)*)\3\s*\)""")
PREFIX = re.compile(r"\$table_prefix\s*=\s*['\"]([^'\"]*)['\"]")


def _php_unescape(value, quote):
    if quote == "'":
        return re.sub(r"\\([\\'])", r"\1", value)
    return re.sub(r'\\(["\\$])', r"\1", value)


def parse_wpconfig(text, secrets=False):
    vals = {m.group(2): _php_unescape(m.group(4), m.group(3)) for m in DEFINE.finditer(text)}
    m = PREFIX.search(text)
    out = {"db_name": vals.get("DB_NAME", ""), "db_user": vals.get("DB_USER", ""),
           "db_host": vals.get("DB_HOST", "localhost"), "prefix": m.group(1) if m else "wp_"}
    if secrets:
        out["db_password"] = vals.get("DB_PASSWORD", "")
    return out


def parse_wordpress(section):
    installs = {}
    for block in re.split(r"^#### ", section, flags=re.M)[1:]:
        path, _, body = block.partition("\n")
        installs[path.rsplit("/", 1)[0]] = parse_wpconfig(body)
    return installs


# ------------------------------------------------------------------ the rest
def parse_databases(section):
    dbs = {}
    for line in section.splitlines():
        cols = line.split("\t")
        if len(cols) == 3 and cols[2].strip().isdigit():
            dbs[cols[0]] = {"size_mb": float(cols[1] or 0), "tables": int(cols[2])}
    return dbs


PACKAGE_CRON = ("e2scrub_all", "php", "sysstat", "popularity-contest", "anacron", "mdadm", "zfsutils-linux",
                "certbot", "raid-check", "0hourly", "atop", "logrotate", "sa-update", "ntpsec")
SUSPICIOUS = re.compile(r"(curl|wget)[^|;]*\|\s*(ba|z|da)?sh\b|base64\s+-d|/dev/tcp/|\bnc\s+-e|/tmp/\.\w+")


def parse_cron(section):
    """User crontabs and non-package /etc/cron.d jobs; jobs that download-and-run code are flagged."""
    jobs = []
    for line in section.splitlines():
        if "\t" not in line:
            continue
        who, job = line.split("\t", 1)
        if who.startswith("/etc/cron.d/") and who.rsplit("/", 1)[1] in PACKAGE_CRON:
            continue
        jobs.append({"owner": who, "job": job.strip(), "suspicious": bool(SUSPICIOUS.search(job))})
    return jobs


def parse_certs(section):
    certs = []
    for line in section.splitlines():
        if "\t" in line:
            path, end = line.split("\t", 1)
            certs.append({"domain": path.split("/")[-2], "expires": end.strip()})
    return certs


MAIL_PORTS = {"25": "SMTP", "465": "SMTPS", "587": "submission", "110": "POP3", "995": "POP3S", "143": "IMAP", "993": "IMAPS"}


def parse_ports(section):
    ports = set()
    for line in section.splitlines():
        cols = line.split()
        for c in cols:
            if ":" in c:
                p = c.rsplit(":", 1)[1]
                if p.isdigit():
                    ports.add(int(p))
                break
    return sorted(ports)


def inventory(source):
    text = source.run("bash -s", input=PROBE, timeout=300)
    s = split_sections(text)
    sites = parse_nginx(s.get("nginx", "")) + parse_apache(s.get("apache", ""))
    wp = parse_wordpress(s.get("wordpress", ""))
    for site in sites:
        root = site["root"].rstrip("/")
        site["wordpress"] = wp.get(root)
    roots = sorted({x["root"].rstrip("/") for x in sites if x["root"]})
    sizes = {}
    if roots:
        out = source.run("du -sm " + " ".join("'%s'" % r.replace("'", "") for r in roots) + " 2>/dev/null", check=False)
        for line in out.splitlines():
            cols = line.split("\t")
            if len(cols) == 2 and cols[0].isdigit():
                sizes[cols[1].rstrip("/")] = int(cols[0])
    for site in sites:
        site["size_mb"] = sizes.get(site["root"].rstrip("/"))
    ports = parse_ports(s.get("ports", ""))
    return {
        "source": source.target,
        "os": s.get("os", "").splitlines()[0] if s.get("os") else "",
        "hostname": s.get("hostname", ""),
        "php": " ".join(s.get("php", "").split()[:2]),
        "sites": [x for x in sites if x["names"] or x["root"]],
        "wordpress_without_vhost": sorted(set(wp) - {x["root"].rstrip("/") for x in sites}),
        "databases": parse_databases(s.get("databases", "")),
        "cron": parse_cron(s.get("cron", "")),
        "certs": parse_certs(s.get("certs", "")),
        "ports": ports,
        "mail_services": [MAIL_PORTS[str(p)] for p in ports if str(p) in MAIL_PORTS],
        "database_error": s.get("databases", "") if "ERROR" in s.get("databases", "") else "",
    }


def find_site(inv, name):
    for site in inv["sites"]:
        if name in site["names"]:
            return site
    return None
