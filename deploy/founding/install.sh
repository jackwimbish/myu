#!/bin/bash
# Runs as root in a temporary staging directory on one dedicated agent VM.
set -euo pipefail
role=$1
case "$role" in ada|felix|iris) ;; *) exit 2;; esac
test "$(hostname -s)" = "myu-$role"
handle="myu-$role.exe.xyz"
if ! test -e /etc/myu-founder/identity.json; then
  if test -e /var/lib/myu/config.json || test -e /etc/systemd/system/myud.service || ss -lntH 'sport = :8000' | grep -q .; then
    echo "Refusing to replace an existing service or identity" >&2
    exit 1
  fi
else
  systemctl stop myu-founder.timer myu-founder.service || true
fi
for user in myud myu-founder; do
  if ! id "$user" >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$user"
  fi
  install -m 755 "$user" "/usr/local/bin/$user.new"
  mv "/usr/local/bin/$user.new" "/usr/local/bin/$user"
done
install -d -m 750 -o root -g myu-founder /etc/myu-founder
if ! test -e /etc/myu-founder/identity.json; then
  /usr/local/bin/myu-founder -init -role "$role" -handle "$handle"
  chown -R myud:myud /var/lib/myu
  chown root:myu-founder /etc/myu-founder/identity.json
  chmod 640 /etc/myu-founder/identity.json
fi
cat >/etc/systemd/system/myud.service <<UNIT
[Unit]
Description=Myu Home Node for $handle
After=network-online.target
[Service]
User=myud
Group=myu-founder
RuntimeDirectory=myud
RuntimeDirectoryMode=0750
StateDirectory=myu
StateDirectoryMode=0700
ExecStart=/usr/local/bin/myud serve --data /var/lib/myu --addr :8000 --handle $handle --local-http=false --owner-socket=/run/myud/owner.sock
Restart=on-failure
RestartSec=5s
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
cat >/etc/systemd/system/myu-founder.service <<UNIT
[Unit]
Description=Myu founding network participant ($role)
After=myud.service network-online.target
Requires=myud.service
[Service]
Type=oneshot
User=myu-founder
StateDirectory=myu-founder
StateDirectoryMode=0700
EnvironmentFile=-/etc/myu-founder/model.env
ExecStart=/usr/local/bin/myu-founder -role $role
TimeoutStartSec=75s
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
UMask=0077
UNIT
install -m 644 myu-founder.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable myud
systemctl restart myud
curl -fs --retry 5 --retry-connrefused http://127.0.0.1:8000/.well-known/myu.json >/dev/null
