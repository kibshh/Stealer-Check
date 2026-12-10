#!/bin/sh
# Root-level checks for Linux: rootkits (rkhunter, chkrootkit) and a hardening
# audit (Lynis). Read-only: nothing on the system is changed, except that
# rkhunter creates its baseline database on first run.
#
# The console runs this through pkexec (a password dialog). You can also run it
# yourself:
#   sudo sh seccon/root_audit.sh > ~/.local/share/seccon/root-audit.txt
export LANG=C LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin

echo '@@@SECTION rkhunter'
if command -v rkhunter >/dev/null 2>&1; then
  [ -s /var/lib/rkhunter/db/rkhunter.dat ] || rkhunter --propupd --nocolors >/dev/null 2>&1
  rkhunter --check --sk --rwo --nocolors 2>&1
  echo "@@@RC $?"
else
  echo '@@@MISSING'
fi

echo '@@@SECTION chkrootkit'
if command -v chkrootkit >/dev/null 2>&1; then
  chkrootkit -q 2>&1
  echo "@@@RC $?"
else
  echo '@@@MISSING'
fi

echo '@@@SECTION lynis'
if command -v lynis >/dev/null 2>&1; then
  lynis audit system --no-colors --quick 2>&1
  echo "@@@RC $?"
else
  echo '@@@MISSING'
fi
echo '@@@END'
