#!/usr/bin/env bash
# Exclusive to an isolated disposable PID1-systemd guest in GitHub CI.
# Never run on an operator/Agent host. Files are task-owned fixtures.
set -Eeuo pipefail
[[ ${STL_E2E_DISPOSABLE_GUEST:-} == approved &&
   ${STL_IPSEC_MISSING_VENDOR_NEGATIVE:-} == approved &&
   $EUID == 0 && -f /.dockerenv &&
   $(cat /proc/1/comm) == systemd &&
   -z $(/usr/sbin/ip -4 route show default) ]] || {
  echo 'REFUSED_NON_DISPOSABLE_SYSTEMD_FIXTURE' >&2
  exit 2
}
prefix=/run/systemd/system/charon-.service.d
alias=/run/systemd/system/stl-disposable-charon-alias.service
legacy=/etc/init.d/charon-systemd
upholds=/run/systemd/system/stl-disposable.target.upholds
probe=/run/systemd/system/stl-disposable-vendor-reload-probe.service
[[ ! -e $prefix && ! -L $prefix && ! -e $alias && ! -L $alias &&
   ! -e $legacy && ! -L $legacy && ! -e $upholds && ! -L $upholds &&
   ! -e $probe && ! -L $probe ]] || {
  echo 'REFUSED_EXISTING_FIXTURE_IDENTITY' >&2
  exit 2
}
reload() { /usr/bin/systemctl --system --no-pager daemon-reload; }
verify() {
  STL_E2E_DISPOSABLE_HOST=approved STL_IPSEC_ISOLATED=approved \
  STL_IPSEC_SYSTEMD_FIXTURE=approved STL_IPSEC_VENDOR_MISSING_CASE="$1" \
    /usr/local/bin/stl-ipsec-provision-test \
      -test.run '^TestIsolatedNativeMissingVendorFixture$' -test.v
}
cleanup() {
  # Only these exact task-created fixtures, inside an ephemeral guest.
  if [[ -f $probe && ! -L $probe ]]; then
    /usr/bin/systemctl disable --runtime --no-reload stl-disposable-vendor-reload-probe.service || :
    /usr/bin/rm -f -- "$probe"
  fi
  /usr/bin/rm -f -- "$prefix/foreign.conf" "$alias" "$legacy" "$upholds/charon-systemd.service"
  /usr/bin/rmdir -- "$prefix" "$upholds" 2>/dev/null || :
  reload || :
}
trap cleanup EXIT

verify clean
# The manager-wide reload flag must not misclassify an absent vendor.
# The harmless unrelated service is never started.
( set -o noclobber; /usr/bin/printf '[Unit]\nDescription=Disposable vendor vacancy probe\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n[Install]\nWantedBy=multi-user.target\n' >"$probe" )
/usr/bin/systemctl enable --runtime --no-reload stl-disposable-vendor-reload-probe.service
/usr/bin/systemctl show charon-systemd.service -p NeedDaemonReload
verify clean
/usr/bin/systemctl disable --runtime --no-reload stl-disposable-vendor-reload-probe.service
/usr/bin/rm -f -- "$probe"
reload
/usr/bin/mkdir -m 0755 "$prefix"
/usr/bin/printf '[Service]\nEnvironment=STL_DISPOSABLE_VENDOR_PREFIX=1\n' >"$prefix/foreign.conf"
reload
verify prefix
/usr/bin/rm -f -- "$prefix/foreign.conf"
/usr/bin/rmdir -- "$prefix"
reload
verify clean

/usr/bin/ln -s charon-systemd.service "$alias"
reload
verify alias
/usr/bin/rm -f -- "$alias"
reload
verify clean

# A dormant UpheldBy= edge must block future-reload admission even
# while systemctl reports the vendor service not-found.
/usr/bin/mkdir -m 0755 "$upholds"
/usr/bin/ln -s /usr/lib/systemd/system/charon-systemd.service "$upholds/charon-systemd.service"
reload
verify upholds
/usr/bin/rm -f -- "$upholds/charon-systemd.service"
/usr/bin/rmdir -- "$upholds"
reload
verify clean

/usr/bin/printf '%s\n' '#!/bin/sh' '### BEGIN INIT INFO' \
  '# Provides: charon-systemd' '# Required-Start: $remote_fs' \
  '# Required-Stop: $remote_fs' '# Default-Start: 2 3 4 5' \
  '# Default-Stop: 0 1 6' \
  '# Short-Description: disposable systemd generator identity fixture' \
  '### END INIT INFO' 'exit 0' >"$legacy"
/usr/bin/chmod 0755 "$legacy"
reload
verify sysv
/usr/bin/rm -f -- "$legacy"
reload
verify clean
echo 'NATIVE_VENDOR_RELOADED_PREFIX_ALIAS_UPHOLDS_SYSV_GENERATOR=PASS'
