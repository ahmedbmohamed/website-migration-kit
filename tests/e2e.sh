#!/usr/bin/env bash
# End-to-end test: a real WordPress site on an "old server" (user legacy, reached over SSH)
# is moved to the "new server" (this machine), then verified. Needs root on Ubuntu.
#   sudo tests/e2e.sh
set -euo pipefail
cd "$(dirname "$0")/.."
export SITEMOVE_DIR=/tmp/sitemove-e2e
export DEBIAN_FRONTEND=noninteractive
PHPV=$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null || true)

step() { printf '\n==== %s\n' "$*"; }

step "Install nginx, MariaDB, PHP, SSH"
if ! command -v nginx >/dev/null || ! command -v mariadb >/dev/null || [ -z "$PHPV" ] || ! ls /usr/sbin/php-fpm* >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq nginx mariadb-server php-fpm php-mysql php-cli openssh-server rsync curl git >/dev/null
  PHPV=$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;')
fi
service mariadb start >/dev/null 2>&1 || service mysql start >/dev/null 2>&1 || (mysqld_safe >/dev/null 2>&1 &)
for _ in $(seq 1 30); do mysql -e 'select 1' >/dev/null 2>&1 && break; sleep 1; done
service "php${PHPV}-fpm" start >/dev/null 2>&1 || "php-fpm${PHPV}" -D
SOCK=$(find /run/php -name "php*-fpm.sock" | head -1)

step "Old server: user legacy reachable over SSH on port 2222"
id legacy >/dev/null 2>&1 || useradd -m -s /bin/bash legacy
echo "legacy ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/legacy
mkdir -p /root/.ssh /home/legacy/.ssh /run/sshd
[ -f /root/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519
cp /root/.ssh/id_ed25519.pub /home/legacy/.ssh/authorized_keys
chown -R legacy: /home/legacy/.ssh && chmod 700 /home/legacy/.ssh && chmod 600 /home/legacy/.ssh/authorized_keys
ssh-keygen -A >/dev/null 2>&1
pgrep -f "sshd.*-p 2222" >/dev/null || /usr/sbin/sshd -p 2222 -o ListenAddress=127.0.0.1 -o PasswordAuthentication=no
ssh-keyscan -p 2222 127.0.0.1 >> /root/.ssh/known_hosts 2>/dev/null

step "Old server: WordPress with a tricky database password"
command -v wp >/dev/null || { curl -sSL -o /usr/local/bin/wp https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar; chmod +x /usr/local/bin/wp; }
mysql -e "DROP DATABASE IF EXISTS oldshop; DROP DATABASE IF EXISTS shopwp; CREATE DATABASE oldshop;
          CREATE USER IF NOT EXISTS 'oldshop'@'localhost' IDENTIFIED BY 'Old#Pass''1';
          GRANT ALL ON oldshop.* TO 'oldshop'@'localhost'; FLUSH PRIVILEGES;"
OLD=/srv/legacy/www/shop.test
rm -rf "$OLD" /var/www/shop.test "$SITEMOVE_DIR"
mkdir -p "$(dirname "$OLD")"
[ -d /tmp/wp-src ] || git clone -q --depth 1 --branch 6.7.1 https://github.com/WordPress/WordPress.git /tmp/wp-src
cp -r /tmp/wp-src "$OLD" && rm -rf "$OLD/.git"
( cd "$OLD"
  wp config create --dbname=oldshop --dbuser=oldshop "--dbpass=Old#Pass'1" --skip-check --allow-root >/dev/null
  wp core install --url=http://shop.test --title="Example Shop" --admin_user=admin --admin_password=Admin-Test-123 \
     --admin_email=admin@shop.test --skip-email --allow-root >/dev/null
  for i in $(seq 1 20); do wp post create --post_title="Product $i" --post_status=publish --allow-root >/dev/null; done
  mkdir -p wp-content/uploads/2026/11 && head -c 2000000 /dev/urandom > wp-content/uploads/2026/11/photo.jpg )
chown -R legacy: /srv/legacy

vhost() {  # name listen root
  cat > "/etc/nginx/conf.d/$1.conf" <<EOF
server {
    listen $2;
    server_name shop.test www.shop.test;
    root $3;
    index index.php;
    location / { try_files \$uri \$uri/ /index.php?\$args; }
    location ~ \.php\$ { include fastcgi_params; fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name; fastcgi_pass unix:$SOCK; }
}
EOF
}
rm -f /etc/nginx/sites-enabled/default
vhost 00-legacy-shop 127.0.0.2:80 "$OLD"
vhost 10-new-shop 127.0.0.1:80 /var/www/shop.test
nginx -t -q
if pgrep nginx >/dev/null; then nginx -s reload; else nginx; fi
sleep 1
curl -sf -H "Host: shop.test" http://127.0.0.2/ | grep -q "<title>Example Shop" && echo "old site is up"

SRC=(--from legacy@127.0.0.1 --port 2222 --sudo)
step "sitemove inventory"
python3 -m sitemove inventory "${SRC[@]}" | tee /tmp/e2e-inventory.txt
grep -q "shop.test.*WordPress (db oldshop)" /tmp/e2e-inventory.txt

step "sitemove copy"
python3 -m sitemove copy shop.test "${SRC[@]}" --db shopwp

step "sitemove verify (must pass)"
python3 -m sitemove verify shop.test "${SRC[@]}" --old-ip 127.0.0.2 --http

step "A new post on the old site after the copy: verify must FAIL"
( cd "$OLD" && sudo -u legacy wp post create --post_title="Order after copy" --post_status=publish >/dev/null )
if python3 -m sitemove verify shop.test "${SRC[@]}" --old-ip 127.0.0.2 --http; then echo "verify should have failed"; exit 1; fi

step "Final sync, verify passes again, report"
python3 -m sitemove copy shop.test "${SRC[@]}" --db shopwp --final
python3 -m sitemove verify shop.test "${SRC[@]}" --old-ip 127.0.0.2 --http
python3 -m sitemove report shop.test --client "Example Shop Ltd" --provider "Your Name" --out /tmp/migration-report.html
grep -q "Ready to switch" /tmp/migration-report.html

step "The old server was not changed"
[ "$(stat -c %U "$OLD/wp-config.php")" = legacy ] && grep -q "oldshop" "$OLD/wp-config.php" && echo "old site untouched"
echo
echo "E2E PASSED"
