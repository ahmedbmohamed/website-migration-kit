# website-migration-kit

**Move a website to a new server without downtime and without losing anything, and prove it before switching DNS.**

`sitemove` runs on the **new** server and only **reads** from the old one over SSH. The old site keeps working the whole time, so going back is always one DNS change away.

[![CI](https://github.com/ahmedbmohamed/website-migration-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/ahmedbmohamed/website-migration-kit/actions/workflows/ci.yml)
![Python 3.6+](https://img.shields.io/badge/python-3.6%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![WordPress](https://img.shields.io/badge/WordPress-aware-21759b)

<p align="center"><img src="docs/migration-report.png" width="600" alt="Migration report: ready to switch, what was moved, proof, how to switch, rollback"></p>
<p align="center"><sub>The report the client receives (<a href="docs/sample-migration-report.html">HTML</a>). Produced by the end-to-end test in CI.</sub></p>

## Why

The site owner's fear is always the same: *"Will my site go down? Will I lose orders, emails or data?"*
Most migrations are done by hand, from memory, and the problems show up after DNS is switched: a missing upload folder, a database copied an hour too early, a forgotten cron job, email that was running on the old server.

This kit turns it into five checked steps:

| Step | Command | What it does |
|---|---|---|
| 1. Inventory | `sitemove inventory --from root@OLD` | Lists every site (nginx and Apache), its folder and size, WordPress installs and their database, all databases, cron jobs, HTTPS certificates, and **email services running on the old server**. Flags cron jobs that download and run code (a sign the old server was hacked). |
| 2. Copy | `sitemove copy shop.example.com --from root@OLD` | Pulls the files with rsync and streams the database with `mysqldump --single-transaction` (the password goes through stdin, never the command line). Creates the database and user on the new server, points `wp-config.php` to it, keeps a dump, fixes owner and permissions. |
| 3. Verify | `sitemove verify shop.example.com --from root@OLD` | **Proof before DNS:** every file present with the same size, every table with the same row count, and the pages (`/`, `/wp-login.php`, …) served by the new server compared with the old one, using the right `Host` header. Catches database errors, PHP errors, wrong default pages. |
| 4. DNS | `sitemove dns shop.example.com --old-ip … --new-ip …` | Current records and TTL ("lower it to 300 at least 1 day before"), a warning when email is on the same domain, and after the switch, where Google, Cloudflare and Quad9 send visitors. |
| 5. Report | `sitemove report shop.example.com --client "…" --provider "…"` | One HTML page for the client: what was moved, the proof, how to switch, how to roll back. |

Just before switching, run `copy --final` (also removes files deleted on the old server and copies the latest database), then `verify` again.

## Install

On the new server (Ubuntu, Debian, RHEL/Rocky/Alma), as root:

```bash
git clone https://github.com/ahmedbmohamed/website-migration-kit.git
cd website-migration-kit
python3 -m sitemove --help
```

Needs: Python 3.6+, `rsync`, `ssh`, and `mysql`/`mariadb` client on both sides (`mysqldump` on the old one). No pip packages. `wp-cli` is used only to change a WordPress address (`--new-url`).

The new server needs the web stack ready (nginx or Apache, PHP, MariaDB/MySQL) and a virtual host pointing to `/var/www/SITE` (or the folder you pass with `--to`).

## Example

```text
$ sitemove inventory --from root@203.0.113.10
Old server: root@203.0.113.10 (CentOS Linux 7 (Core))  PHP 7.4.33

Websites:
  - shop.example.com, www.shop.example.com  apache   /var/www/shop  1450 MB  WordPress (db shop_wp)  HTTPS
Databases: shop_wp (212.4 MB)
Scheduled tasks: 1
  - apache: */5 * * * * php /var/www/shop/wp-cron.php
HTTPS certificates: shop.example.com (until Feb 12 2027)
WARNING: this server also runs email (SMTP, IMAPS). Plan the mailboxes separately.

$ sitemove copy shop.example.com --from root@203.0.113.10 --db shop
$ sitemove verify shop.example.com --from root@203.0.113.10
PASS  files                  18210 files (1450.2 MB) on the old server; all present with the same size on the new server
PASS  database               61 tables, 412339 rows on the old server; every table has the same number of rows
PASS  page /                 status 200, title "Example Shop"
PASS  page /wp-login.php     status 200, title "Log In ‹ Example Shop — WordPress"

Result: READY to switch DNS
```

(The numbers above are an illustration. The real run in the CI log uses a test WordPress site.)

## Safety

- **Read-only on the old server**: `find`, `cat`, `mysqldump`, `rsync` as a sender. Nothing is written or restarted there. Use `--sudo` if the SSH user needs it to read files.
- Database passwords are read from `wp-config.php`, passed to `mysqldump` through **stdin**, and are never stored in the saved inventory. The new database gets its **own random password** (kept, 0600, so later runs don't change it under the live site).
- After the first copy, the new `wp-config.php` is never overwritten by later syncs.
- A gzip dump of every database copy stays on the new server.
- Small differences in WordPress temporary data (transients in `wp_options`, sessions, logs) are reported as a warning, not a failure. A real difference (a new order or post) fails the check.

## Tests

- **Unit tests** (`pytest`): nginx and Apache parsing, `wp-config.php` with escaped quotes, option files with `#` in passwords, file/row comparisons, page checks, DNS advice, report escaping.
- **End-to-end test** (`sudo tests/e2e.sh`, runs in CI): builds a real WordPress site on an "old server" reached over SSH (with a password containing `#` and `'`), runs inventory → copy → verify, adds a post on the old site and checks that verify **fails**, runs the final sync and checks that verify passes, then writes the report and confirms the old server was not modified.

Writing the end-to-end test caught two real bugs before release: a `#` in a database password was read as a comment, and a re-run changed the database password under the live new site.

### Tested across distributions

A real WordPress site moved from **Ubuntu 22.04** (nginx, PHP 8.1) to **RHEL** (nginx, php-fpm, MariaDB, SELinux, firewalld) on two VMs. The old server was reached over SSH with a key and read-only sudo:

![verify output on RHEL after copying from Ubuntu](docs/vm-test-verify.png)

3,778 files (109.5 MB), 12 tables and the public pages matched on the first run. On RHEL the files are owned by the PHP-FPM pool user (`apache`), and the uploads folder gets the SELinux label `httpd_sys_rw_content_t`, so WordPress can still upload media.

The client report from that run: [docs/vm-migration-report.png](docs/vm-migration-report.png)

## Related

- [server-report-card](https://github.com/ahmedbmohamed/server-report-card): weekly health and security report after the migration
- [linux-hardening-ansible](https://github.com/ahmedbmohamed/linux-hardening-ansible): harden the new server
- [linux-server-setup-kit](https://github.com/ahmedbmohamed/linux-server-setup-kit): backups with automatic restore test
- [email-deliverability-kit](https://github.com/ahmedbmohamed/email-deliverability-kit): SPF, DKIM, DMARC after moving

## License

MIT © Ahmed Benmohamed
