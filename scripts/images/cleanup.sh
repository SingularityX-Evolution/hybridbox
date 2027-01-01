#!/bin/sh
# Container only. The guest generates its machine identity during boot.
set -eu
dpkg-query -W > /packages.lock
apt-get clean
rm -rf /var/lib/apt/lists/* /var/cache/* /usr/share/doc /usr/share/man /usr/share/info /usr/share/locale
rm -f /etc/ssh/ssh_host_* /var/lib/dbus/machine-id /var/lib/systemd/random-seed /usr/sbin/policy-rc.d
rm -f /etc/machine-id
: > /etc/machine-id
find /var/log -type f -delete
rm -f /usr/local/sbin/kernel.sh /usr/local/sbin/cleanup.sh
