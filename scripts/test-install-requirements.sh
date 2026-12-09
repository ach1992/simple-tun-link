#!/usr/bin/env bash
# Offline distro/selection matrix for the release installer's apt planner.
# No sudo, APT commands, network accesses or host package changes.
set -Eeuo pipefail
umask 077
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
installer="$(cd "$(dirname "$0")" && pwd -P)/install.sh"
fail() { printf 'requirements test FAILED: %s\n' "$*" >&2; exit 1; }
write_os() {
  printf 'ID=%s\nVERSION_ID="%s"\n' "$1" "$2" > "$root/os-release"
}
plan() {
  bash "$installer" requirements --backends "$1" --os-release-file "$root/os-release" > "$root/out" 2> "$root/err"
}
bad() {
  if "$@" > "$root/out" 2> "$root/err"; then fail "unsafe or unsupported input accepted"; fi
}
for distro in 'ubuntu 20.04' 'ubuntu 22.04' 'ubuntu 22.10' 'ubuntu 24.04' 'ubuntu 26.04' \
              'debian 10' 'debian 11' 'debian 12' 'debian 13' 'debian 14'; do
  read -r os version <<< "$distro"
  write_os "$os" "$version"
  plan receiver-inspection
  grep -qx "packages=iproute2" "$root/out" || fail "receiver inventory requested unrelated tools on $distro"
  plan masque
  grep -qx "packages=iproute2" "$root/out" || fail "wrong MASQUE-only package list on $distro"
  plan spoof
  grep -qx "packages=iproute2" "$root/out" || fail "unmanaged Spoof requested firewall tools"
  plan spoof-ingress
  grep -qx "packages=iproute2 iptables" "$root/out" || fail "wrong managed Spoof package list"
  plan native,masque
  grep -qx "packages=iproute2 iptables kmod" "$root/out" || fail "MASQUE changed native packages on $distro"
  plan native
  grep -qx "distribution=$os" "$root/out" || fail "wrong distro for $distro"
  grep -qx "version=$version" "$root/out" || fail "wrong version for $distro"
  grep -qx "packages=iproute2 iptables kmod" "$root/out" || fail "wrong native package list on $distro"
  plan native,wireguard
  grep -qx "packages=iproute2 iptables kmod wireguard-tools" "$root/out" || fail "wrong WireGuard package list on $distro"
  plan native,wss
  grep -qx "packages=iproute2 iptables kmod wireguard-tools nftables" "$root/out" || fail "wrong WSS package list on $distro"
  plan native,wss,quic
  grep -qx "packages=iproute2 iptables kmod wireguard-tools nftables" "$root/out" || fail "duplicated WSS/QUIC packages on $distro"
  plan native,quic
  grep -qx "packages=iproute2 iptables kmod wireguard-tools nftables" "$root/out" || fail "wrong QUIC package list on $distro"
  plan quic,wireguard
  grep -qx "packages=iproute2 iptables kmod wireguard-tools nftables" "$root/out" || fail "duplicate QUIC provider packages on $distro"
  plan native,ipsec
  grep -qx "packages=iproute2 iptables kmod charon-systemd strongswan-swanctl libstrongswan-standard-plugins" "$root/out" || fail "wrong IPsec package list on $distro"
  grep -q 'notice=IPsec PREPARE may briefly activate a new vendor strongSwan service' "$root/out" || fail 'IPsec package activation risk not flagged'
  plan all
  grep -qx "packages=iproute2 iptables kmod wireguard-tools nftables charon-systemd strongswan-swanctl libstrongswan-standard-plugins" "$root/out" ||
    fail "wrong all-backend package list on $distro"
done

# Do not guess capability from a numeric release. Unsupported package
# managers and malformed OS identities still fail before package effects.
for distro in 'fedora 42' 'linuxmint 22'; do
  read -r os version <<< "$distro"
  write_os "$os" "$version"
  bad bash "$installer" requirements --backends all --os-release-file "$root/os-release"
done
printf 'ID=debian\nVERSION_ID="eleven"\n' > "$root/os-release"
bad bash "$installer" requirements --os-release-file "$root/os-release"
printf 'ID=debian\nID=ubuntu\nVERSION_ID="13"\n' > "$root/os-release"
bad bash "$installer" requirements --os-release-file "$root/os-release"

# A malicious os-release field is DATA; the read-only parser never sources it.
touch_marker="$root/should-not-exist"
printf 'ID=$(touch %s)\nVERSION_ID="13"\n' "$touch_marker" > "$root/os-release"
bad bash "$installer" requirements --os-release-file "$root/os-release"
[[ ! -e $touch_marker ]] || fail 'OS release contents were executed as shell'
write_os debian 13

for backends in receiver-inspection,native native,receiver-inspection receiver-inspection,receiver-inspection native, native,,wireguard wireguard,wireguard all,wireguard ipsec,ipsec wss,wss quic,quic quic, masque,masque masque, nativex; do
  bad bash "$installer" requirements --backends "$backends" --os-release-file "$root/os-release"
done

# Only the read-only requirements action accepts an OS release fixture.
mkdir -p "$root/prefix/bin" "$root/prefix/lib"
bad bash "$installer" install --bundle "$root/missing-bundle" --prefix "$root/prefix" \
  --os-release-file "$root/os-release"
[[ ! -e "$root/prefix/bin/stl" ]] || fail 'fixture input modified installed identity'
bad bash "$installer" uninstall --prefix "$root/prefix" --backends all

# Live-host REQUIREMENTS can legitimately fail on an arbitrary CI runner
# whose installed package is broken or whose unsigned/missing APT index
# prevents preview. Those are correct no-mutation outcomes, NOT proof of
# an incorrect installer. The deterministic distro matrix above and the
# dedicated selected-APT native guest E2E own successful package resolution.
# Demand either a complete inventory or an explicit canonical failure after
# validated distro selection; never treat a silent/partial failure as PASS.
live_out=; live_rc=0
live_out="$(bash "$installer" requirements --backends native 2>"$root/live.err")" || live_rc=$?
if [[ $live_rc == 0 ]]; then
  grep -q '^missing_packages=' <<< "$live_out" ||
    fail 'normal-host requirements succeeded without complete package inventory'
else
  grep -q '^distribution=' <<< "$live_out" &&
    grep -q '^version=' <<< "$live_out" &&
    grep -q '^selected_backends=native$' <<< "$live_out" &&
    grep -q '^packages=iproute2 iptables kmod$' <<< "$live_out" ||
    fail 'failed live-host requirements omitted the canonical source inventory'
  grep -Fq 'stl installer [FAILED]:' "$root/live.err" ||
    fail 'failed live-host requirements did not explain the refusal'
  if [[ $live_rc != 1 ]]; then fail 'unexpected host requirement exit status'; fi
  printf 'LIVE_HOST_REQUIREMENTS_CORRECTLY_REFUSED_UNVERIFIED_ENVIRONMENT=PASS\n'
fi
# A mismatched/unsafe expected package plan must not be accepted for any
# action other than explicit prepare, even with attacker shell variables.
bad bash "$installer" requirements --expected-missing iptables
bad bash "$installer" requirements --backends native --kernel-modules wireguard --os-release-file "$root/os-release"
bad bash "$installer" requirements --backends native --kernel-modules l2tp_eth,ip_gre --os-release-file "$root/os-release"
bad bash "$installer" prepare --backends receiver-inspection
bad bash "$installer" requirements --backends receiver-inspection --kernel-modules tun --os-release-file "$root/os-release"
bad bash "$installer" install --backends receiver-inspection --bundle "$root/missing-bundle" --prefix "$root/prefix"
bad bash "$installer" prepare --backends native --kernel-modules l2tp_ip,l2tp_eth
bad bash "$installer" install --expected-missing iptables --bundle "$root/missing-bundle" --prefix "$root/prefix"

# Package preparation must not act on a foreign or offline executable
# and has no fixture, bundle, version or implicit backend selection.
bad bash "$installer" prepare
bad bash "$installer" prepare --backends native --prefix "$root/prefix"
bad bash "$installer" prepare --backends native --bundle "$root/foreign"
bad bash "$installer" prepare --backends wireguard --version v0.1.0
bad bash "$installer" prepare --backends ipsec --os-release-file "$root/os-release"
# Under test-user (non-root), even the canonical prefix must reject APT
# before package resolution or any package-manager modifications.
if [[ $EUID -ne 0 ]]; then
  bad bash "$installer" prepare --backends wireguard
fi
[[ ! -e "$root/prefix/bin/stl" ]] || fail 'package preparation modified offline installation'

# Exercise the real GPGV machine-status parser directly. InRelease may carry
# both an official archive signature and a newer unknown co-signature. Never
# accept an unknown-only, malformed, bad, revoked or expired signer.
sed -n '/^apt_archive_signature_status_valid() {/,/^}/p' "$installer" > "$root/stl-archive-verify.sh"
[[ $(grep -c '^apt_archive_signature_status_valid() {' "$root/stl-archive-verify.sh") == 1 ]] ||
  fail 'canonical GPGV status parser unavailable'
# shellcheck source=/dev/null
source "$root/stl-archive-verify.sh"
key=78DBA3BC47EF2265
{
  printf '[GNUPG:] GOODSIG 6ED0E7B82643E131 Debian Archive Automatic Signing Key\n'
  printf '[GNUPG:] VALIDSIG 4CB50190207B4758A3F73A796ED0E7B82643E131 2026-07-11 1783765031 0 4 0 1 8 01 B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8\n'
  printf '[GNUPG:] ERRSIG %s 1 8 01 1783765032 9 B8E5F13176D2A7A75220028078DBA3BC47EF2265\n' "$key"
  printf '[GNUPG:] NO_PUBKEY %s\n' "$key"
  printf '[GNUPG:] VALIDSIG 4D64FEC119C2029067D6E791F8D2585B8783D481 2026-07-11 1783765141 0 4 0 22 8 01 4D64FEC119C2029067D6E791F8D2585B8783D481\n'
} > "$root/gpgv-status"
apt_archive_signature_status_valid 2 "$root/gpgv-status" || fail 'real Debian co-signed archive rejected'
apt_archive_signature_status_valid 0 "$root/gpgv-status" || fail 'verified co-signed archive rejected with success code'
bad_status="$root/gpgv-status"
printf '[GNUPG:] ERRSIG %s 1 8 01 1783765032 9 %s\n[GNUPG:] NO_PUBKEY %s\n' "$key" "$key" "$key" > "$bad_status"
if apt_archive_signature_status_valid 2 "$bad_status"; then fail 'unknown-only signer accepted'; fi
printf '[GNUPG:] VALIDSIG 4CB50190207B4758A3F73A796ED0E7B82643E131\n' > "$bad_status"
if apt_archive_signature_status_valid 2 "$bad_status"; then fail 'unexpected verifier error accepted'; fi
if apt_archive_signature_status_valid 1 "$bad_status"; then fail 'bad verifier exit accepted'; fi
for bad_code in BADSIG REVKEYSIG EXPKEYSIG EXPSIG KEYREVOKED KEYEXPIRED SIGEXPIRED NODATA FAILURE ERROR; do
  printf '[GNUPG:] VALIDSIG 4CB50190207B4758A3F73A796ED0E7B82643E131\n[GNUPG:] %s AAAAAAAA\n' "$bad_code" > "$bad_status"
  if apt_archive_signature_status_valid 0 "$bad_status"; then fail "$bad_code signer accepted"; fi
done
printf '[GNUPG:] VALIDSIG 4CB50190207B4758A3F73A796ED0E7B82643E131\n[GNUPG:] ERRSIG %s 1 8 01 1783765032 4 %s\n' "$key" "$key" > "$bad_status"
if apt_archive_signature_status_valid 2 "$bad_status"; then fail 'unknown non-missing signer failure accepted'; fi
printf '[GNUPG:] VALIDSIG 4CB50190207B4758A3F73A796ED0E7B82643E131\n[GNUPG:] ERRSIG %s 1 8 01 1783765032 9 %s\n' "$key" "$key" > "$bad_status"
if apt_archive_signature_status_valid 2 "$bad_status"; then fail 'unpaired NO_PUBKEY accepted'; fi
echo 'APT_OFFICIAL_COSIGNATURE_MISSING_KEY_AND_INVALID_SIGNER_GATES=PASS'

sed -n '/^apt_archive_verifier() {/,/^}/p; /^apt_sqv_archive_diagnostics_valid() {/,/^}/p; /^apt_verify_archive_signature() {/,/^}/p' "$installer" > "$root/stl-native-verifier.sh"
source "$root/stl-native-verifier.sh"
(
  mkdir -p "$root/verifier-bin"
  export PATH="$root/verifier-bin"
  if apt_archive_verifier; then fail 'absent verifier accepted'; fi
  printf '#!/bin/sh\nprintf "%%s\\n" "--cleartext --output --keyring"\n' > "$root/verifier-bin/sqv"
  /bin/chmod +x "$root/verifier-bin/sqv"
  [[ $(apt_archive_verifier) == sqv ]] || fail 'available sqv rejected without gpgv'
  printf '#!/bin/sh\nexit 1\n' > "$root/verifier-bin/gpgv"
  /bin/chmod +x "$root/verifier-bin/gpgv"
  [[ $(apt_archive_verifier) == sqv ]] || fail 'broken gpgv blocked available sqv'
  printf '#!/bin/sh\nexit 0\n' > "$root/verifier-bin/gpgv"
  [[ $(apt_archive_verifier) == gpgv ]] || fail 'existing gpgv path changed'
)
echo 'APT_NATIVE_VERIFIER_SELECTION=PASS'
# The native threshold alone is not equivalent to the established
# known-invalid co-signature rejection. Preserve explicit cryptographic
# errors without rejecting harmless missing-key or informational diagnostics.
: > "$root/sqv-diagnostics"
apt_sqv_archive_diagnostics_valid "$root/sqv-diagnostics" || fail 'quiet native verifier rejected'
printf 'Missing key 1234567890ABCDEF, which is needed to verify signature.\n' > "$root/sqv-diagnostics"
apt_sqv_archive_diagnostics_valid "$root/sqv-diagnostics" || fail 'missing native co-signer rejected'
printf 'Warning: advisory diagnostic\n' >> "$root/sqv-diagnostics"
apt_sqv_archive_diagnostics_valid "$root/sqv-diagnostics" || fail 'advisory native diagnostic rejected'
printf 'Verifying signature:\n           Message has been manipulated\n' >> "$root/sqv-diagnostics"
if apt_sqv_archive_diagnostics_valid "$root/sqv-diagnostics"; then fail 'invalid native co-signer accepted'; fi
echo 'APT_NATIVE_SQV_COSIGNER_DIAGNOSTICS=PASS'

# Exercise the ACTUAL canonical function, extracted verbatim without running
# the installer or mutating the host. A Go doctor query can leave a harmless
# private-unit LOAD=not-found placeholder that is not a foreign service.
sed -n '/^ipsec_only_not_found_private_placeholder() {/,/^}/p' "$installer" > "$root/ipsec-placeholder-function.sh"
[[ $(grep -c '^ipsec_only_not_found_private_placeholder() {' "$root/ipsec-placeholder-function.sh") == 1 ]] ||
  fail 'canonical placeholder parser unavailable'
# shellcheck source=/dev/null
source "$root/ipsec-placeholder-function.sh"
ghost=$'simple-tun-link-ipsec.service not-found inactive dead simple-tun-link-ipsec.service\n'
ipsec_only_not_found_private_placeholder "$ghost" ||
  fail 'benign absent STL-private systemd placeholder was rejected'
blocked=(
  ''
  'strongswan.service not-found inactive dead Vendor'
  'simple-tun-link-ipsec.service loaded inactive dead User'
  'simple-tun-link-ipsec.service not-found active running Bad'
  'simple-tun-link-ipsec.service not-found inactive dead'
  "$ghost"$'strongswan.service loaded active running Foreign\n'
  $'simple-tun-link-ipsec.service not-found inactive dead Unit\nsecond\n'
  $'simple-tun-link-ipsec.service not-found inactive dead Unit\r\n'
  $'simple-tun-link-ipsec.service not-found inactive dead \303\251\n'
  "$(printf 'simple-tun-link-ipsec.service not-found inactive dead %01200d\n' 0)"
)
for item in "${blocked[@]}"; do
  if ipsec_only_not_found_private_placeholder "$item"; then
    printf 'Unexpectedly accepted: %q\n' "$item" >&2
    fail 'foreign/malformed/overlong loaded-service identity was accepted'
  fi
done
echo 'IPSEC_CANONICAL_NOT_FOUND_GHOST_VS_FOREIGN_INVENTORY=PASS'

# Test the ACTUAL canonical command-invocation boundary as well as its
# parser. A fake systemctl writes independently controlled stdout/stderr;
# no host systemctl, package or service operation is performed.
sed -n '/^ipsec_loaded_unit_inventory_clean() (/,/^)/p' "$installer" > "$root/ipsec-loaded-units-function.sh"
[[ $(grep -c '^ipsec_loaded_unit_inventory_clean() (' "$root/ipsec-loaded-units-function.sh") == 1 ]] ||
  fail 'canonical systemctl observation boundary unavailable'
# shellcheck source=/dev/null
source "$root/ipsec-loaded-units-function.sh"
mkdir -p "$root/fake-systemd"
cat > "$root/fake-systemd/systemctl" <<'EOF'
#!/usr/bin/env bash
[[ " $* " == *" list-units "* ]] || exit 44
cat "$STL_TEST_SYSTEMCTL_STDOUT"
cat "$STL_TEST_SYSTEMCTL_STDERR" >&2
exit "$STL_TEST_SYSTEMCTL_EXIT"
EOF
chmod 0700 "$root/fake-systemd/systemctl"
export STL_TEST_SYSTEMCTL_STDOUT="$root/systemctl-stdout"
export STL_TEST_SYSTEMCTL_STDERR="$root/systemctl-stderr"
export STL_TEST_SYSTEMCTL_EXIT=0
original_path=$PATH
PATH="$root/fake-systemd:$PATH"
printf '%s' "$ghost" > "$STL_TEST_SYSTEMCTL_STDOUT"
: > "$STL_TEST_SYSTEMCTL_STDERR"
ipsec_loaded_unit_inventory_clean || fail 'real benign stdout-only ghost invocation rejected'
printf 'systemctl warning: incomplete metadata' > "$STL_TEST_SYSTEMCTL_STDERR"
if ipsec_loaded_unit_inventory_clean; then
  fail 'real invocation accepted benign ghost despite nonempty stderr'
fi
# A merged-stream parser could falsely accept this stdout fragment completed
# by stderr: require independent stderr rejection, not only shape matching.
printf '%s' 'simple-tun-link-ipsec.service not-found inactive dead ' > "$STL_TEST_SYSTEMCTL_STDOUT"
printf '%s\n' 'systemctl warning' > "$STL_TEST_SYSTEMCTL_STDERR"
if ipsec_loaded_unit_inventory_clean; then
  fail 'real invocation accepted stderr completing a truncated placeholder'
fi
printf '%s' "$ghost" > "$STL_TEST_SYSTEMCTL_STDOUT"
: > "$STL_TEST_SYSTEMCTL_STDERR"
STL_TEST_SYSTEMCTL_EXIT=7
if ipsec_loaded_unit_inventory_clean; then
  fail 'real invocation accepted nonzero systemctl exit'
fi
STL_TEST_SYSTEMCTL_EXIT=0
printf '%s' 'simple-tun-link-ipsec.service not-found inactive dead truncated' > "$STL_TEST_SYSTEMCTL_STDOUT"
if ipsec_loaded_unit_inventory_clean; then
  fail 'real invocation accepted stdout lacking its final newline'
fi
printf '%sstrongswan.service loaded active running Foreign\n' "$ghost" > "$STL_TEST_SYSTEMCTL_STDOUT"
if ipsec_loaded_unit_inventory_clean; then
  fail 'real invocation accepted multiple loaded units'
fi
: > "$STL_TEST_SYSTEMCTL_STDOUT"
ipsec_loaded_unit_inventory_clean || fail 'real successful empty systemctl stdout rejected'
PATH=$original_path
echo 'IPSEC_SYSTEMCTL_INDEPENDENT_STDOUT_STDERR_AND_EXIT_BOUNDARY=PASS'

# Exercise the canonical index-refresh helpers against a fake APT process and
# fake clock. Never run the host's apt-get, sleep, dpkg or package hooks.
sed -n '/^apt_update_retryable_stream() {/,/^}/p' "$installer" > "$root/apt-update-functions.sh"
sed -n '/^apt_update_indexes() {/,/^}/p' "$installer" >> "$root/apt-update-functions.sh"
[[ $(grep -c '^apt_update_indexes() {' "$root/apt-update-functions.sh") == 1 ]] || fail 'canonical APT refresh function unavailable'
# shellcheck source=/dev/null
source "$root/apt-update-functions.sh"
apt_safety=()
fake_apt_mode=
apt-get() {
  [[ ${*: -1} == update ]] || { echo 'unexpected APT operation' >&2; return 77; }
  local strict=0
  [[ " $* " != *' APT::Update::Error-Mode=any '* ]] || strict=1
  local calls=0
  [[ ! -f $root/apt-calls ]] || read -r calls < "$root/apt-calls"
  printf '%s\n' "$((calls+1))" > "$root/apt-calls"
  case "$fake_apt_mode" in
    transient) if (( calls == 0 )); then fake_apt_lock; return 100; fi ;;
    permanent) fake_apt_lock; return 100 ;;
    mirror_sync) if (( calls == 0 )); then fake_mirror_sync; return 100; fi ;;
    mirror_sync_permanent) fake_mirror_sync; return 100 ;;
    mirror_sync_with_signature) fake_mirror_sync; printf 'W: GPG error: invalid signature.\nE: The repository is not signed.\n' >&2; return 100 ;;
    mirror_sync_with_other_error) fake_mirror_sync; printf 'E: Failed to fetch another repository index.\n' >&2; return 100 ;;
    mirror_sync_wrong_exit) fake_mirror_sync; return 17 ;;
    initial_unreachable|initial_unreachable_signature|initial_unreachable_other_error|initial_unreachable_wrong_exit)
      printf '%s\n' 'Get:1 official distribution InRelease [140 kB]' \
        'E: Failed to fetch http://127.0.0.1:9/fixture/dists/trixie/InRelease  Could not connect to 127.0.0.1:9 (127.0.0.1). - connect (111: Connection refused)' \
        'E: Some index files failed to download. They have been ignored, or old ones used instead.' >&2
      case $fake_apt_mode in
        initial_unreachable_signature) printf 'W: GPG error: invalid signature.\n' >&2 ;;
        initial_unreachable_other_error) printf 'E: Failed to fetch other index: Hash Sum mismatch\n' >&2 ;;
        initial_unreachable_wrong_exit) return 17 ;;
      esac
      return 100 ;;
    untrusted) printf 'E: The repository is not signed.\n' >&2; return 100 ;;
    mixed) fake_apt_lock; printf 'E: The repository is not signed.\n' >&2; return 100 ;;
    mixed_warning) fake_apt_lock; printf 'W: GPG error: the repository signature is invalid.\n' >&2; return 100 ;;
    mixed_err) fake_apt_lock; printf 'Err:1 https://invalid.example.invalid repository metadata failed\n' >&2; return 100 ;;
    mixed_unrelated) fake_apt_lock; printf 'N: An unrelated package-manager notice\n' >&2; return 100 ;;
    mixed_progress) fake_apt_lock; printf 'Hit:1 distribution repository index\n' >&2; return 100 ;;
    missing_primary) printf 'E: Unable to lock directory /var/lib/apt/lists/\n' >&2; return 100 ;;
    transient_progress) if (( calls == 0 )); then printf 'Reading package lists... Done\n'; fake_apt_lock; return 100; fi ;;
    transient_old_lock) if (( calls == 0 )); then printf 'E: Could not get lock /var/lib/apt/lists/lock - open (11: Resource temporarily unavailable)\nE: Unable to lock directory /var/lib/apt/lists/\n' >&2; return 100; fi ;;
    progressive)
      printf 'APT_REFRESH_EARLY_PROGRESS\n'
      touch "$root/apt-progress-start"
      while [[ ! -e $root/apt-allow-finish ]]; do /bin/sleep 0.05; done
      printf 'Reading package lists... Done\n'
      return 0 ;;

    wrong_exit) fake_apt_lock; return 17 ;;
    partial_index)
      printf 'W: Failed to fetch repository index; using old index files instead.\n' >&2
      [[ $strict == 1 ]] && return 100
      return 0 ;;
    *) : ;;
  esac
  printf 'Reading package lists... Done\n'
}
fake_mirror_sync() {
  printf '%s\n' 'Get:1 signed distribution InRelease [120 kB]' \
    'E: Failed to fetch https://mirror.example.invalid/dists/stable/main/binary-amd64/Packages.gz  File has unexpected size (4656002 != 4656009). Mirror sync in progress? [IP: 192.0.2.1 443]' \
    '   Hashes of expected file:' '    - Filesize:4656009 [weak]' \
    '   Release file created at: Wed, 09 Dec 2026 14:15:01 +0000' \
    'E: Some index files failed to download. They have been ignored, or old ones used instead.' >&2
}
fake_apt_lock() {
  printf 'E: Could not get lock /var/lib/apt/lists/lock. It is held by process 840337 (apt-get)\nN: Be aware that removing the lock file is not a solution and may break your system.\nE: Unable to lock directory /var/lib/apt/lists/\n' >&2
}
sleep() {
  [[ $1 == 5 ]] || fail 'unexpected APT retry interval'
  printf 'wait\n' >> "$root/apt-waits"
}
reset_fake_apt() { rm -f "$root/apt-calls" "$root/apt-waits"; }
reset_fake_apt
fake_apt_mode=transient
apt_update_indexes > "$root/apt.out" 2> "$root/apt.err" || fail 'temporary APT lists lock was not retried'
[[ $(cat "$root/apt-calls") == 2 && $(wc -l < "$root/apt-waits") == 1 ]] || fail 'APT lock was not retried exactly once'
grep -q 'Reading package lists' "$root/apt.err" || fail 'successful APT refresh output lost'
for fake_apt_mode in transient_progress transient_old_lock; do
  reset_fake_apt
  apt_update_indexes > "$root/apt.out" 2> "$root/apt.err" || fail "expected APT lock variant was rejected: $fake_apt_mode"
  [[ $(cat "$root/apt-calls") == 2 && $(wc -l < "$root/apt-waits") == 1 ]] ||
    fail "legitimate APT lock variant was not retried once: $fake_apt_mode"
done
reset_fake_apt
fake_apt_mode=mirror_sync
apt_update_indexes > "$root/apt.out" 2> "$root/apt.err" || fail 'transient mirror synchronization failure was not recovered'
[[ $(cat "$root/apt-calls") == 2 && $(wc -l < "$root/apt-waits") == 1 ]] || fail 'mirror retry was not exactly one complete refresh'
grep -Fq 'Mirror sync in progress?' "$root/apt.err" || fail 'original mirror failure diagnostics were lost'
reset_fake_apt
fake_apt_mode=mirror_sync_permanent
if ( apt_update_indexes > "$root/apt.out" 2> "$root/apt.err" ); then
  fail 'failed mirror retry was accepted'
fi
[[ $(cat "$root/apt-calls") == 2 && $(wc -l < "$root/apt-waits") == 1 ]] || fail 'persistent mirror failure retried more than once'
for fake_apt_mode in untrusted mixed mixed_warning mixed_err mixed_unrelated mixed_progress missing_primary wrong_exit partial_index mirror_sync_with_signature mirror_sync_with_other_error mirror_sync_wrong_exit; do
  reset_fake_apt
  if ( apt_update_indexes > "$root/apt.out" 2> "$root/apt.err" ); then
    fail "APT refresh accepted non-lock error: $fake_apt_mode"
  fi
  [[ $(cat "$root/apt-calls") == 1 && ! -e $root/apt-waits ]] || fail "APT retried non-lock error: $fake_apt_mode"
  if [[ $fake_apt_mode == partial_index ]]; then
    grep -q 'APT_INDEX_REFRESH failed; missing selected packages:' "$root/apt.err" ||
      fail 'partial APT index failure passed without actionable diagnostics'
  fi
done
# An incomplete initial update is never success. Only the recognized
# network-only failure may return the internal scoped-recovery status.
reset_fake_apt
fake_apt_mode=initial_unreachable
rc=0
( apt_update_indexes --initial-source-recovery > "$root/apt.out" 2> "$root/apt.err" ) || rc=$?
[[ $rc == 44 && $(cat "$root/apt-calls") == 1 && ! -e $root/apt-waits ]] ||
  fail 'initial partial index recovery did not require independent refresh'
for fake_apt_mode in initial_unreachable initial_unreachable_signature initial_unreachable_other_error initial_unreachable_wrong_exit; do
  reset_fake_apt
  rc=0
  if [[ $fake_apt_mode == initial_unreachable ]]; then
    ( apt_update_indexes > "$root/apt.out" 2> "$root/apt.err" ) || rc=$?
  else
    ( apt_update_indexes --initial-source-recovery > "$root/apt.out" 2> "$root/apt.err" ) || rc=$?
  fi
  [[ $rc != 0 && $rc != 44 && $(cat "$root/apt-calls") == 1 && ! -e $root/apt-waits ]] ||
    fail "incomplete or non-network APT error admitted to initial recovery: $fake_apt_mode"
done
echo 'APT_INITIAL_PARTIAL_REFRESH_CLASSIFICATION=PASS'
reset_fake_apt
fake_apt_mode=permanent
if ( apt_update_indexes > "$root/apt.out" 2> "$root/apt.err" ); then
  fail 'APT permanent lock was not bounded'
fi
[[ $(cat "$root/apt-calls") == 12 && $(wc -l < "$root/apt-waits") == 11 ]] || fail 'APT lock retry budget was not bounded'
grep -q 'Do not delete APT lock files' "$root/apt.err" || fail 'permanent APT lock lacks safe recovery guidance'
# A live APT update must show progress before apt-get returns. The fake
# process blocks after writing the first line until the test opens the gate.
reset_fake_apt
fake_apt_mode=progressive
apt_update_indexes > "$root/apt-progress.out" 2> "$root/apt-progress.err" &
progress_pid=$!
progress_seen=0
for ((wait_attempt=0; wait_attempt<100; wait_attempt++)); do
  if grep -Fq 'APT_REFRESH_EARLY_PROGRESS' "$root/apt-progress.err" 2>/dev/null; then
    progress_seen=1
    break
  fi
  /bin/sleep 0.05
done
touch "$root/apt-allow-finish"
wait "$progress_pid" || fail 'progressive APT refresh unexpectedly failed'
[[ $progress_seen == 1 ]] || fail 'APT progress stayed buffered until the child exited'
grep -Fq 'Reading package lists... Done' "$root/apt-progress.err" ||
  fail 'APT final progress line was lost'

# The streaming classifier must forward the original bytes, even when a
# non-retryable line is longer than its bounded read chunk or lacks newline.
printf 'E: Could not get lock /var/lib/apt/lists/lock - open (11: Resource temporarily unavailable)\n' > "$root/apt-raw.txt"
printf '%02100d\n' 0 >> "$root/apt-raw.txt"
if apt_update_retryable_stream < "$root/apt-raw.txt" 2> "$root/apt-raw.err"; then
  fail 'long APT diagnostic was mistakenly classified as lists-lock-only'
fi
cmp -s "$root/apt-raw.txt" "$root/apt-raw.err" ||
  fail 'long APT diagnostic was truncated or modified'
printf 'E: Could not get lock /var/lib/apt/lists/lock - truncated' > "$root/apt-raw.txt"
if apt_update_retryable_stream < "$root/apt-raw.txt" 2> "$root/apt-raw.err"; then
  fail 'non-newline-terminated lock diagnostic was retried'
fi
cmp -s "$root/apt-raw.txt" "$root/apt-raw.err" ||
  fail 'non-newline-terminated APT diagnostic was lost or modified'
unset -f apt-get sleep fake_apt_lock fake_mirror_sync reset_fake_apt
printf 'APT_CANONICAL_LOCK_RETRY_AND_NONRETRYABLE_FAILURE=PASS\n'
printf 'APT_AUTHENTICATED_MIRROR_SYNC_RETRY=PASS\n'
printf 'APT_PARTIAL_INDEX_ERROR_MODE_ANY=PASS\n'


# Run actual canonical read-only simulation and capture helpers with a
# mock package manager. No host APT, disk inventory or package changes.
sed -n '/^apt_plan_capture_selected() {/,/^}/p' "$installer" > "$root/apt-resolver-functions.sh"
sed -n '/^apt_resolve_plan() {/,/^}/p' "$installer" >> "$root/apt-resolver-functions.sh"
[[ $(grep -c '^apt_plan_capture_selected() {' "$root/apt-resolver-functions.sh") == 1 &&
   $(grep -c '^apt_resolve_plan() {' "$root/apt-resolver-functions.sh") == 1 ]] ||
  fail 'canonical read-only resolver functions unavailable'
# shellcheck source=/dev/null
source "$root/apt-resolver-functions.sh"
apt_safety=()
missing=(wireguard-tools)
apt_sources_must_be_authenticated() { :; }
apt_verify_distro_candidates() { :; }
package_installed() { return 1; }
fake_plan_mode=success
apt-get() {
  [[ $1 == -s ]] || { echo 'Wrong fake simulation action' >&2; return 91; }
  case "$fake_plan_mode" in
    success)
      printf 'Reading package lists...\n'
      printf 'Inst wireguard-tools (1.2.3 Ubuntu:24.04 [amd64])\n'
      printf 'Conf wireguard-tools (1.2.3 Ubuntu:24.04 [amd64])\n'
      ;;
    fail_stdout)
      printf 'E: Unable to correct dependency problems: stdout-only resolver detail\n'
      return 100 ;;
    fail_stderr)
      printf 'W: simulated partial plan context\n'
      printf 'E: Dependency version conflict: stderr-only resolver detail\n' >&2
      return 100 ;;
    verbose_success)
      printf 'APT_SIMULATION_EARLY\n'
      printf '%070000d\n' 0
      printf 'APT_SIMULATION_LAST_LINE\n'
      printf 'Inst wireguard-tools (1.2.3 Ubuntu:24.04 [amd64])\n'
      ;;
    removal_after_verbose)
      printf '%070000d\n' 0
      printf 'Inst wireguard-tools (1.2.3 Ubuntu:24.04 [amd64])\n'
      printf 'Remv old-package [1.0]\n'
      ;;
    empty_plan)
      printf 'Reading package lists...\n'
      ;;
    unterminated_diagnostic)
      printf 'Inst wireguard-tools (1.2.3 Ubuntu:24.04 [amd64])\n'
      printf 'APT_DIAG_NO_FINAL_NEWLINE'
      ;;
    *) return 88 ;;
  esac
}
apt_resolve_plan > "$root/plan.out" 2> "$root/plan.err" ||
  fail 'valid APT simulation failed'
[[ $apt_plan == 'wireguard-tools=1.2.3' ]] ||
  fail "APT simulated plan parsing changed: $apt_plan"
grep -Fq 'Inst wireguard-tools' "$root/plan.err" ||
  fail 'valid APT simulation details were not displayed'
fake_plan_mode=unterminated_diagnostic
apt_resolve_plan > "$root/plan.out" 2> "$root/plan.err" ||
  fail 'valid simulation with non-newline-terminated trailing diagnostic was rejected'
[[ $apt_plan == wireguard-tools=1.2.3 ]] ||
  fail 'unterminated APT diagnostic changed the install plan'
[[ $(tail -c 25 "$root/plan.err") == 'APT_DIAG_NO_FINAL_NEWLINE' ]] ||
  fail 'unterminated APT diagnostic bytes were changed'
fake_plan_mode=verbose_success
apt_resolve_plan > "$root/plan.out" 2> "$root/plan.err" ||
  fail 'valid plan after 70 KiB of diagnostics was rejected'
[[ $apt_plan == 'wireguard-tools=1.2.3' ]] ||
  fail 'large diagnostics changed the selected plan'
[[ $apt_plan_sha256 == "$(printf '%s' "$apt_plan" | sha256sum | cut -d' ' -f1)" ]] ||
  fail 'selected APT plan fingerprint drifted'
grep -Fq 'APT_SIMULATION_LAST_LINE' "$root/plan.err" ||
  fail 'large APT diagnostics were not forwarded in full'
for fake_plan_mode in fail_stdout fail_stderr removal_after_verbose empty_plan; do
  apt_plan='unset'
  if ( apt_resolve_plan > "$root/plan.out" 2> "$root/plan.err" ); then
    fail "invalid simulation $fake_plan_mode was accepted"
  fi
  [[ $apt_plan == unset ]] ||
    fail "failed $fake_plan_mode published partial approved plan"
  case "$fake_plan_mode" in
    fail_stdout)
      grep -Fq 'stdout-only resolver detail' "$root/plan.err" || {
        cat "$root/plan.err" >&2
        fail 'failed APT simulation suppressed stdout diagnostic'
      } ;;
    fail_stderr)
      grep -Fq 'stderr-only resolver detail' "$root/plan.err" &&
      grep -Fq 'simulated partial plan context' "$root/plan.err" ||
        fail 'failed APT simulation suppressed stderr or stdout' ;;
    removal_after_verbose)
      grep -Fq 'Remv old-package' "$root/plan.err" ||
        fail 'late destructive APT fact was not observed' ;;
    empty_plan)
      grep -Fq 'Reading package lists' "$root/plan.err" ||
        fail 'empty plan diagnostics were suppressed' ;;
  esac
  if [[ $fake_plan_mode == removal_after_verbose ]]; then
    grep -Fq 'APT plan would remove packages' "$root/plan.err" ||
      fail 'late destructive APT operation was not rejected'
  elif [[ $fake_plan_mode == empty_plan ]]; then
    grep -Fq 'APT plan omitted a required selected package' "$root/plan.err" ||
      fail 'empty simulated plan was accepted'
  else
    grep -Fq 'APT_DEPENDENCY_PLAN' "$root/plan.err" ||
      fail "failed APT simulation lacked a typed stage: $fake_plan_mode"
  fi
  if [[ $fake_plan_mode == fail_stdout || $fake_plan_mode == fail_stderr ]]; then
    grep -Fq 'apt_get_exit=100' "$root/plan.err" ||
      fail "APT failure lost actual process exit code: $fake_plan_mode"
  fi
done
unset -f apt-get apt_sources_must_be_authenticated apt_verify_distro_candidates package_installed
printf 'APT_SIMULATION_SELECTIVE_CAPTURE_AND_FULL_DIAGNOSTICS=PASS\n'

# Exercise the production native inventory collector without network/dpkg.
# Distinct ambiguous unselected rows must not erase a valid selected mapping.
source <(sed -n '/^apt_collect_index_targets() {/,/^}/p' "$installer")
(
  local_test_inventory() {
    local -A index_map=() entry_map=() ambiguous_map=()
    apt-get() {
      [[ "${*: -1}" == indextargets ]] || return 91
      printf '%s\n' \
        'Description: https://official.invalid stable/main amd64 Packages' \
        'Filename: /var/lib/apt/lists/official_dists_stable_main_binary-amd64_Packages.lz4' \
        'Component: main' 'Architecture: amd64' 'Identifier: Packages' 'Target-Of: deb' \
        'Sourcesentry: /etc/apt/sources.list.d/official.sources:1' '' \
        'Description: https://unrelated.invalid stable/main amd64 Packages' \
        'Filename: /var/lib/apt/lists/unrelated_a_main_binary-amd64_Packages' \
        'Component: main' 'Architecture: amd64' 'Identifier: Packages' 'Target-Of: deb' '' \
        'Description: https://unrelated.invalid stable/main amd64 Packages' \
        'Filename: /var/lib/apt/lists/unrelated_b_main_binary-amd64_Packages' \
        'Component: main' 'Architecture: amd64' 'Identifier: Packages' 'Target-Of: deb'
    }
    apt_collect_index_targets || fail 'native index inventory failed'
    local selected='https://official.invalid stable/main amd64 Packages'
    local unrelated='https://unrelated.invalid stable/main amd64 Packages'
    [[ ${index_map[$selected]} == /var/lib/apt/lists/official_dists_stable_InRelease &&
       ${entry_map[$selected]} == /etc/apt/sources.list.d/official.sources:1 &&
       -z ${ambiguous_map[$selected]+present} &&
       -n ${ambiguous_map[$unrelated]+present} ]] ||
      fail 'selected and unrelated index identities were confused'
  }
  local_test_inventory
)
echo 'APT_SELECTED_INDEX_MAPPING_AND_UNRELATED_AMBIGUITY=PASS'

# Native .list positions are physical lines; deb822 positions count
# paragraphs with content, including disabled records. Preserve every
# option and continuation in selected records, never split a paragraph.
source <(sed -n '/^apt_copy_selected_source_records() {/,/^}/p' "$installer")
cat > "$root/mixed.list" <<'LIST'
# first comment
deb [signed-by=/usr/share/keyrings/fixture.gpg] https://official.invalid stable main

deb https://unrelated.invalid stable main
# another comment
deb [arch=amd64] https://official.invalid stable-updates main
LIST
printf '%s\n' \
  'deb [signed-by=/usr/share/keyrings/fixture.gpg] https://official.invalid stable main' \
  'deb [arch=amd64] https://official.invalid stable-updates main' > "$root/records-expected"
apt_copy_selected_source_records "$root/mixed.list" "$root/records-actual" list 6 2 ||
  fail 'selected one-line records could not be copied'
cmp -s "$root/records-expected" "$root/records-actual" ||
  fail 'one-line selection changed options or order'
if apt_copy_selected_source_records "$root/mixed.list" "$root/records-actual" list 3; then
  fail 'an invalid native one-line position was selected'
fi
cat > "$root/mixed.sources" <<'SOURCES'
# comment-only paragraph

Types: deb
URIs: https://disabled.invalid
Suites: stable
Components: main
Enabled: no

# another comment-only paragraph

# chosen original paragraph
Types: deb
URIs: https://official.invalid
Suites: stable stable-updates
Components: main
Signed-By:
 -----BEGIN PGP PUBLIC KEY BLOCK-----
 .
 placeholder
 -----END PGP PUBLIC KEY BLOCK-----

Types: deb
URIs: https://unrelated.invalid
Suites: stable
Components: main

Types: deb
URIs: https://official.invalid
Suites: stable-security
Components: main
Architectures: amd64
SOURCES
cat > "$root/records-expected" <<'SOURCES'
# chosen original paragraph
Types: deb
URIs: https://official.invalid
Suites: stable stable-updates
Components: main
Signed-By:
 -----BEGIN PGP PUBLIC KEY BLOCK-----
 .
 placeholder
 -----END PGP PUBLIC KEY BLOCK-----

Types: deb
URIs: https://official.invalid
Suites: stable-security
Components: main
Architectures: amd64
SOURCES
apt_copy_selected_source_records "$root/mixed.sources" "$root/records-actual" deb822 4 2 ||
  fail 'selected deb822 records could not be copied'
cmp -s "$root/records-expected" "$root/records-actual" ||
  fail 'deb822 selection changed complete records or order'
if apt_copy_selected_source_records "$root/mixed.sources" "$root/records-actual" deb822 5; then
  fail 'an unavailable deb822 position was selected'
fi
printf 'Types: deb\nURIs: https://official.invalid\n \nSuites: stable\nComponents: main\n' > "$root/ambiguous.sources"
if apt_copy_selected_source_records "$root/ambiguous.sources" "$root/records-actual" deb822 1; then
  fail 'ambiguous deb822 whitespace was reinterpreted'
fi
echo 'APT_SELECTED_COMPLETE_SOURCE_RECORDS=PASS'

# Native scope coverage alone is not enough to refine a selected file:
# the original snapshot must report the same selected record association.
source <(sed -n '/^apt_scope_covers_selected_indexes() {/,/^}/p' "$installer")
(
  desc='https://official.invalid stable/main amd64 Packages'
  fixture_release='/var/lib/apt/lists/official_dists_stable_InRelease'
  apt_selected_index_rows=("$desc"$'\t'"$fixture_release")
  apt_selected_index_source_rows=("$desc"$'\t'"/etc/apt/sources.list.d/official.sources:2")
  apt_collect_index_targets() {
    index_map["$desc"]=$fixture_release
    entry_map["$desc"]=$observed
  }
  observed=/snapshot/parts/official.sources:2
  apt_scope_covers_selected_indexes /snapshot || fail 'exact original source association rejected'
  observed=/snapshot/parts/official.sources:1
  if apt_scope_covers_selected_indexes /snapshot; then
    fail 'changed original source association admitted to record refinement'
  fi
  apt_scope_covers_selected_indexes "" ||
    fail 'optional record association broke the complete-file coverage fallback'
  apt_collect_index_targets() {
    index_map["$desc"]=/var/lib/apt/lists/another_InRelease
  }
  if apt_scope_covers_selected_indexes ""; then
    fail 'changed signed index identity accepted'
  fi
)
echo 'APT_NATIVE_SOURCE_RECORD_ASSOCIATION_AND_COVERAGE=PASS'

# Test the scoped refresh coordinator independently of root filesystem and
# package effects; the real signed APT guests exercise actual file selection.
source <(sed -n '/^apt_refresh_prepared_plan() {/,/^}/p' "$installer")
for mode in scoped_success unavailable selected_failure changed_plan changed_index changed_source initial_scoped_success initial_unavailable initial_selected_failure initial_changed_plan initial_changed_index initial_changed_source; do
  : > "$root/apt-scope-calls"
  require_scope=0
  if [[ $mode == initial_* ]]; then
    require_scope=1
    mode=${mode#initial_}
  fi
  rc=0
  (
    apt_plan=wireguard-tools=1.2.3
    apt_candidate_index_digest=before
    scope_resolved=0
    apt_selected_sources_digest() {
      if [[ $mode == changed_source && $scope_resolved == 1 ]]; then printf 'changed\n'; else printf 'source\n'; fi
    }
    apt_refresh_selected_source_files() {
      printf 'scoped\n' >> "$root/apt-scope-calls"
      case $mode in unavailable) return 42 ;; selected_failure) return 1 ;; esac
    }
    apt_update_indexes() { printf 'full\n' >> "$root/apt-scope-calls"; }
    apt_resolve_plan() {
      scope_resolved=1
      printf 'resolve\n' >> "$root/apt-scope-calls"
      if [[ $mode == changed_plan ]]; then apt_plan=wireguard-tools=2.0; fi
      if [[ $mode == changed_index ]]; then apt_candidate_index_digest=changed; fi
      return 0
    }
    apt_refresh_prepared_plan "$apt_plan" "$require_scope"
  ) > "$root/apt-scope.out" 2> "$root/apt-scope.err" || rc=$?
  calls=$(< "$root/apt-scope-calls")
  if (( require_scope )); then
    case $mode in
      scoped_success) [[ $rc == 0 && $calls == $'scoped\nresolve' ]] ;;
      unavailable|selected_failure) [[ $rc != 0 && $calls == scoped ]] ;;
      changed_plan|changed_index|changed_source) [[ $rc != 0 && $calls == $'scoped\nresolve' ]] ;;
    esac || fail "incorrect initial scoped recovery for $mode: status=$rc calls=$calls"
    continue
  fi
  case $mode in
    scoped_success) [[ $rc == 0 && $calls == $'scoped\nresolve' ]] ;;
    unavailable) [[ $rc == 0 && $calls == $'scoped\nfull\nresolve' ]] ;;
    selected_failure) [[ $rc != 0 && $calls == scoped ]] ;;
    changed_plan) [[ $rc != 0 && $calls == $'scoped\nresolve' ]] ;;
    changed_index|changed_source) [[ $rc == 0 && $calls == $'scoped\nresolve\nfull\nresolve' ]] ;;
  esac || fail "incorrect scoped-refresh recovery for $mode: status=$rc calls=$calls"
done
echo 'APT_SCOPED_REFRESH_PLAN_SOURCE_DRIFT_AND_FAILURE=PASS'

# Package names are not the admission contract when an existing tool is
# usable. Exercise the exact production helper, not a duplicate test policy;
# nothing below runs APT or alters the host package database.
(
  sed -n '/^prerequisite_tool_usable() {/,/^}/p' "$installer" > "$root/prerequisite-probe.sh"
  sed -n '/^prerequisite_satisfied() {/,/^}/p' "$installer" >> "$root/prerequisite-probe.sh"
  [[ $(grep -c '^prerequisite_tool_usable() {' "$root/prerequisite-probe.sh") == 1 &&
     $(grep -c '^prerequisite_satisfied() {' "$root/prerequisite-probe.sh") == 1 ]] ||
    fail 'canonical capability-based package reuse functions unavailable'
  # shellcheck source=/dev/null
  source "$root/prerequisite-probe.sh"
  prerequisite_tool_usable cat --version || fail 'working root-controlled system executable not accepted'
  if prerequisite_tool_usable cat --not-an-option; then
    fail 'unusable executable accepted solely because it exists'
  fi
  # Real Ubuntu iptables/ip6tables are symlink entrypoints into a multi-call
  # executable. Checking the resolved target is legitimate, but EXECUTING it
  # loses argv[0] and causes the same precise E2E failure as a broken tool.
  if (( EUID != 0 )); then
    cat > "$root/xtables-nft-multi" <<'SH'
#!/bin/sh
case "${0##*/}" in
  iptables|ip6tables) [ "${1:-}" = -V ] ;;
  *) exit 1 ;;
esac
SH
    chmod 0755 "$root/xtables-nft-multi"
    ln -s xtables-nft-multi "$root/iptables"
    ln -s xtables-nft-multi "$root/ip6tables"
    prerequisite_tool_usable "$root/iptables" -V ||
      fail 'verified IPv4 firewall alias lost its multi-call program name'
    prerequisite_tool_usable "$root/ip6tables" -V ||
      fail 'verified IPv6 firewall alias lost its multi-call program name'
    if prerequisite_tool_usable "$root/xtables-nft-multi" -V; then
      fail 'multi-call target without its expected alias falsely passed'
    fi
  fi
  package_installed() { [[ $1 == "${existing_package:-none}" ]]; }
  prerequisite_tool_usable() {
    case "$*" in
      'ip -V'|'iptables -V'|'ip6tables -V'|'modprobe --version'|'modinfo --version'|'wg --version'|'nft --version') return 0 ;;
      *) return 1 ;;
    esac
  }
  existing_package=
  for pkg in iproute2 iptables kmod wireguard-tools nftables; do
    prerequisite_satisfied "$pkg" || fail "functional alternative blocked by package name: $pkg"
  done
  for pkg in charon-systemd strongswan-swanctl libstrongswan-standard-plugins; do
    if prerequisite_satisfied "$pkg"; then
      fail "unverified IPsec vendor service/plugin accepted on tool-version proof: $pkg"
    fi
  done
  existing_package=iproute2
  prerequisite_tool_usable() { return 0; }
  prerequisite_satisfied iproute2 || fail 'installed working package was not reused'
  prerequisite_tool_usable() { return 1; }
  if prerequisite_satisfied iproute2; then
    fail 'broken tool from nominally installed package falsely accepted'
  fi
  if prerequisite_satisfied iptables; then fail 'unusable alternate firewall tool accepted'; fi
  existing_package=
  prerequisite_tool_usable() { [[ $1 != ip6tables ]]; }
  if prerequisite_satisfied iptables; then fail 'missing IPv6 firewall command was ignored'; fi
  prerequisite_tool_usable() { [[ $1 != modinfo ]]; }
  if prerequisite_satisfied kmod; then fail 'missing module metadata capability was ignored'; fi
)
printf 'PREREQUISITE_WORKING_TOOL_REUSE_NO_VERSION_PIN_AND_IPSEC_BOUNDARY=PASS\n'

# Reused prerequisites must not depend on functional APT or configured
# repositories. The exact canonical Ensure function is exercised with APT
# operations forbidden; a truly missing prerequisite must still fail closed.
(
  for fn in ensure_packages verify_selected_tun_artifact; do
    sed -n "/^$fn() {/,/^}/p" "$installer"
  done > "$root/ensure-reuse.sh"
  [[ $(grep -c '^ensure_packages() {' "$root/ensure-reuse.sh") == 1 ]] ||
    fail 'cannot extract canonical selected-package installer gate'
  # shellcheck source=/dev/null
  source "$root/ensure-reuse.sh"
  packages=(iproute2 iptables kmod)
  action=install backends=native os_id=debian os_version=13 want_ipsec=0
  kernel_modules_supplied=0 selected_kernel_modules=
  select_kernel_extra_package() { [[ $kernel_modules_supplied == 0 ]] || fail "unexpected kernel selection"; }
  expected_missing_supplied=0 expected_apt_plan_supplied=0 expected_apt_plan_sha256_supplied=0
  prerequisite_satisfied() { return 0; }
  command() {
    if [[ ${1:-} == -v && ( ${2:-} == apt-get || ${2:-} == dpkg-query ) ]]; then return 1; fi
    builtin command "$@"
  }
  apt_sources_must_be_authenticated() { fail 'unnecessary APT source check'; }
  apt_update_indexes() { fail 'unnecessary APT network refresh'; }
  apt_resolve_plan() { fail 'unnecessary APT dependency resolution'; }
  ensure_packages > "$root/available-reuse.out" 2>&1 ||
    fail 'working prerequisites still required unavailable APT'
  grep -Fq 'no APT changes' "$root/available-reuse.out" ||
    fail 'no-APT success result not explained'
  prerequisite_satisfied() { [[ $1 != iproute2 ]]; }
  package_installed() { return 1; }
  if ( ensure_packages > "$root/missing-requires-apt.out" 2>&1 ); then
    fail 'actually missing prerequisite bypassed APT dependency gate'
  fi
  grep -Fq 'selected prerequisites are missing' "$root/missing-requires-apt.out" ||
    fail 'missing prerequisite had no actionable package-manager error'
  package_installed() { [[ $1 == iproute2 ]]; }
  if ( ensure_packages > "$root/installed-broken.out" 2>&1 ); then
    fail 'installed but broken tool falsely passed without a working command'
  fi
  grep -Fq 'installed selected prerequisite iproute2 is unusable' "$root/installed-broken.out" ||
    fail 'installed but broken tool has no precise manual repair explanation'
  ! grep -q 'unnecessary APT' "$root/installed-broken.out" ||
    fail 'installed broken tool attempted APT'
)
printf 'ALREADY_USABLE_TOOLS_SKIP_MISSING_APT_AND_REPOSITORY_GATES=PASS\n'

# Exercise the exact production module/package selection with an isolated
# fake kernel inventory and deterministic resolver. Never call host APT.
(
  for fn in selected_module_config ubuntu_kernel_extra_needed select_kernel_extra_package_for select_tun_inspection_package_for verify_kernel_extra_modules_for selected_kernel_module_status; do
    sed -n "/^$fn() {/,/^}/p" "$installer"
  done > "$root/kernel-extra-functions.sh"
  source "$root/kernel-extra-functions.sh"
  kernel=6.8.0-117-generic
  next=6.8.0-151-generic
  modules="$root/modules/$kernel"
  sys="$root/sys-module"
  config="$root/config-$kernel"
  mkdir -p "$modules/kernel" "$root/modules/$next/kernel" "$sys"
  printf 'CONFIG_L2TP_IP=m\nCONFIG_L2TP_ETH=m\nCONFIG_NET_IPGRE=m\nCONFIG_NET_FOU=m\n' > "$config"
  selected_kernel_modules=l2tp_ip,l2tp_eth
  packages=(iproute2 iptables kmod)
  installed_provider=0
  package_installed() { [[ $installed_provider == 1 && $1 == "linux-modules-extra-$kernel" ]]; }
  modinfo() {
    [[ $1 == -k && $2 == "$kernel" && $3 == -n ]] || fail 'modinfo queried a nonselected kernel'
    case "$4" in
      l2tp_ip|l2tp_eth|ip_gre|fou)
        [[ -e $modules/kernel/$4.ko.zst ]] || return 1
        printf '%s\n' "$modules/kernel/$4.ko.zst" ;;
      *) fail "unexpected module $4" ;;
    esac
  }
  # A module present for the installed-next kernel is not evidence for
  # the running kernel. It must never select that other kernel's package.
  touch "$root/modules/$next/kernel/l2tp_ip.ko.zst" "$root/modules/$next/kernel/l2tp_eth.ko.zst"
  select_kernel_extra_package_for "$kernel" "$config" "$modules" "$sys"
  [[ ${packages[*]} == "iproute2 iptables kmod linux-modules-extra-$kernel" ]] ||
    fail 'matching running-kernel extra package was not selected exactly once'
  # Canonical signed APT resolver must carry the exact package and all
  # transitive versions; this fixture tests plan selection, not archive trust
  # (that is exercised independently by the canonical GPGV tests above).
  source "$root/apt-resolver-functions.sh"
  apt_safety=()
  missing=("linux-modules-extra-$kernel")
  apt_sources_must_be_authenticated() { :; }
  apt_verify_distro_candidates() { :; }
  apt-get() {
    [[ $1 == -s && ${*: -1} == "linux-modules-extra-$kernel" ]] || fail 'wrong APT resolver selection'
    printf 'Inst linux-modules-extra-%s (6.8.0-117.117 Ubuntu:24.04 [amd64])\n' "$kernel"
    printf 'Inst wireless-regdb (2025.10.07-1 Ubuntu:24.04 [all])\n'
  }
  apt_resolve_plan > "$root/kernel-plan.out" 2> "$root/kernel-plan.err"
  [[ $apt_plan == "linux-modules-extra-$kernel=6.8.0-117.117 wireless-regdb=2025.10.07-1" ]] ||
    fail 'dynamic kernel dependency plan lost exact identities'
  apt-get() { return 100; }
  if ( apt_resolve_plan > "$root/kernel-offline.out" 2> "$root/kernel-offline.err" ); then
    fail 'unavailable kernel package accepted as installable'
  fi
  grep -Fq 'APT_DEPENDENCY_PLAN' "$root/kernel-offline.err" || fail 'resolver failure lost diagnostic'
  # The same plan must be idempotent after a successful provider install,
  # and fail explicitly if the provider is installed but the module is absent.
  installed_provider=1
  if ( select_kernel_extra_package_for "$kernel" "$config" "$modules" "$sys" ) > "$root/kernel-broken.out" 2>&1; then
    fail 'installed but incomplete provider silently accepted'
  fi
  grep -Fq 'installed running-kernel module provider' "$root/kernel-broken.out" ||
    fail 'missing artifact from installed provider lost diagnosis'
  touch "$modules/kernel/l2tp_ip.ko.zst" "$modules/kernel/l2tp_eth.ko.zst"
  packages=(iproute2 iptables kmod)
  select_kernel_extra_package_for "$kernel" "$config" "$modules" "$sys"
  [[ ${packages[*]} == "iproute2 iptables kmod" ]] || fail 'healthy installed modules triggered APT'
  verify_kernel_extra_modules_for "$kernel" "$config" "$modules" "$sys" ||
    fail 'post-install selected module verification rejected existing artifacts'
  rm "$modules/kernel/l2tp_ip.ko.zst"
  if verify_kernel_extra_modules_for "$kernel" "$config" "$modules" "$sys"; then
    fail 'post-install verification accepted missing selected artifact'
  fi
  touch "$modules/kernel/l2tp_ip.ko.zst"
  rm "$modules/kernel/l2tp_ip.ko.zst" "$modules/kernel/l2tp_eth.ko.zst"
  installed_provider=0
  mkdir "$sys/l2tp_ip" "$sys/l2tp_eth"
  select_kernel_extra_package_for "$kernel" "$config" "$modules" "$sys"
  [[ ${packages[*]} == "iproute2 iptables kmod" ]] || fail 'loaded selected modules triggered APT'
  rmdir "$sys/l2tp_ip" "$sys/l2tp_eth"
  printf 'CONFIG_L2TP_IP=y\n# CONFIG_L2TP_ETH is not set\n' > "$config"
  select_kernel_extra_package_for "$kernel" "$config" "$modules" "$sys"
  [[ ${packages[*]} == "iproute2 iptables kmod" ]] || fail 'built-in or unsupported kernel selected a package'
  printf 'CONFIG_NET_IPGRE=m\nCONFIG_NET_FOU=m\n' > "$config"
  selected_kernel_modules=ip_gre
  # An unrelated missing FOU must not enter a Native GRE plan. A module
  # file present despite failing modinfo indicates an ambiguous index.
  touch "$modules/kernel/ip_gre.ko.zst"
  modinfo() { return 1; }
  select_kernel_extra_package_for "$kernel" "$config" "$modules" "$sys"
  [[ ${packages[*]} == "iproute2 iptables kmod" ]] || fail 'stale index or unselected module triggered APT'
  selected_kernel_modules=ip_gre,fou
  select_kernel_extra_package_for "$kernel" "$config" "$modules" "$sys"
  [[ ${packages[*]} == "iproute2 iptables kmod linux-modules-extra-$kernel" ]] ||
    fail 'selected missing FOU did not enter package plan'
  # A live loaded driver is not evidence for a different installed kernel.
  selected_kernel_modules=l2tp_ip,l2tp_eth
  nextroot="$root/modules/$next"
  nextconfig="$root/config-$next"
  printf 'CONFIG_L2TP_IP=m\nCONFIG_L2TP_ETH=m\n' > "$nextconfig"
  rm "$nextroot/kernel/l2tp_ip.ko.zst" "$nextroot/kernel/l2tp_eth.ko.zst"
  mkdir "$sys/l2tp_ip" "$sys/l2tp_eth"
  packages=(iproute2 iptables kmod)
  kernel_target_scope=installed
  select_kernel_extra_package_for "$next" "$nextconfig" "$nextroot" ""
  [[ ${packages[*]} == "iproute2 iptables kmod linux-modules-extra-$next" ]] ||
    fail 'next-kernel preparation reused running loaded evidence'
  [[ $(selected_kernel_module_status "$next" "$nextconfig" "$nextroot" "" l2tp_ip) == missing_modular_artifact ]] ||
    fail 'next-kernel missing module was not observed'
  touch "$nextroot/kernel/l2tp_ip.ko.zst" "$nextroot/kernel/l2tp_eth.ko.zst"
  modinfo() {
    [[ $1 == -k && $2 == "$next" && $3 == -n ]] || fail 'wrong verification kernel'
    [[ -f $nextroot/kernel/$4.ko.zst ]] || return 1
    printf '%s\n' "$nextroot/kernel/$4.ko.zst"
  }
  verify_kernel_extra_modules_for "$next" "$nextconfig" "$nextroot" "" ||
    fail 'next-kernel artifact verification failed'
  [[ $(selected_kernel_module_status "$next" "$nextconfig" "$nextroot" "" l2tp_ip) == installed_artifact ]] ||
    fail 'next-kernel artifact was mistaken for a loaded module'
  rm "$nextroot/kernel/l2tp_eth.ko.zst"
  if verify_kernel_extra_modules_for "$next" "$nextconfig" "$nextroot" ""; then
    fail 'running loaded module masked missing next-kernel artifact'
  fi
  printf 'SELECTED_INSTALLED_KERNEL_ARTIFACT_SCOPE=PASS\n'
)
printf 'SELECTED_RUNNING_KERNEL_PACKAGE_DISCOVERY_AND_EXACT_APT_PLAN=PASS\n'
# Selected TUN observation must work on either kernel scope without
# adding kmod to healthy built-in/loaded TUN or accepting bare filenames.
(
  source "$root/kernel-extra-functions.sh"
  selected_kernel_modules=tun
  kernel=6.8.0-155-generic
  next=6.8.0-151-generic
  inspector=0 metadata=0
  command() {
    if [[ ${1:-} == -v && ${2:-} == modinfo ]]; then [[ $inspector == 1 ]]; return; fi
    builtin command "$@"
  }
  package_installed() { return 1; }
  modinfo() {
    [[ $inspector == 1 && $1 == -k && $2 == "$target" ]] || return 1
    case "$3" in
      -n) [[ $4 == tun && -f $tree/kernel/tun.ko.zst ]] || return 1
          printf '%s\n' "$tree/kernel/tun.ko.zst" ;;
      -F) [[ $4 == name && $5 == tun && $metadata == 1 ]] || return 1
          printf 'tun\n' ;;
      *) fail 'unexpected modinfo invocation' ;;
    esac
  }
  for target in "$kernel" "$next"; do
    tree="$root/tun/modules/$target"
    config="$root/tun/config-$target"
    sys="$root/tun/sys"
    mkdir -p "$tree/kernel" "$sys"
    if [[ $target == "$next" ]]; then sys=; fi
    printf 'CONFIG_TUN=y\n' > "$config"
    inspector=0 metadata=0
    packages=(iproute2)
    select_kernel_extra_package_for "$target" "$config" "$tree" "$sys"
    select_tun_inspection_package_for "$target" "$config" "$tree" "$sys"
    [[ ${packages[*]} == iproute2 &&
       $(selected_kernel_module_status "$target" "$config" "$tree" "$sys" tun) == builtin ]] ||
      fail 'built-in TUN gained unnecessary tooling'
    printf 'CONFIG_TUN=m\n' > "$config"
    if [[ -n $sys ]]; then
      mkdir "$sys/tun"
      select_tun_inspection_package_for "$target" "$config" "$tree" "$sys"
      [[ ${packages[*]} == iproute2 ]] || fail 'loaded TUN gained unnecessary tooling'
      rmdir "$sys/tun"
    fi
    touch "$tree/kernel/tun.ko.zst"
    select_kernel_extra_package_for "$target" "$config" "$tree" "$sys"
    select_tun_inspection_package_for "$target" "$config" "$tree" "$sys"
    [[ ${packages[*]} == "iproute2 kmod" &&
       $(selected_kernel_module_status "$target" "$config" "$tree" "$sys" tun) == inspection_tool_missing ]] ||
      fail 'modular TUN with missing inspector did not plan kmod exactly'
    if verify_kernel_extra_modules_for "$target" "$config" "$tree" "$sys"; then
      fail 'unindexed TUN filename accepted without inspector'
    fi
    inspector=1
    [[ $(selected_kernel_module_status "$target" "$config" "$tree" "$sys" tun) == artifact_unindexed ]] ||
      fail 'damaged TUN metadata treated as a verified artifact'
    if verify_kernel_extra_modules_for "$target" "$config" "$tree" "$sys"; then
      fail 'corrupt TUN accepted after kmod installation'
    fi
    metadata=1
    verify_kernel_extra_modules_for "$target" "$config" "$tree" "$sys" ||
      fail 'valid TUN metadata not accepted'
    packages=(iproute2)
    select_kernel_extra_package_for "$target" "$config" "$tree" "$sys"
    select_tun_inspection_package_for "$target" "$config" "$tree" "$sys"
    [[ ${packages[*]} == iproute2 ]] || fail 'already verified TUN triggered a repeat install'
    inspector=0 metadata=0
    rm "$tree/kernel/tun.ko.zst"
    packages=(iproute2)
    select_kernel_extra_package_for "$target" "$config" "$tree" "$sys"
    select_tun_inspection_package_for "$target" "$config" "$tree" "$sys"
    [[ ${packages[*]} == "iproute2 linux-modules-extra-$target kmod" &&
       $(selected_kernel_module_status "$target" "$config" "$tree" "$sys" tun) == missing_modular_artifact ]] ||
      fail 'missing provider did not include selected TUN inspection dependency'
    touch "$tree/kernel/tun.ko.zst"
    inspector=1 metadata=1
    verify_kernel_extra_modules_for "$target" "$config" "$tree" "$sys" ||
      fail 'provider and inspector install did not verify exact TUN'
  done
)
printf 'SELECTED_TUN_MODULAR_INSPECTION_AND_VERIFICATION=PASS\n'


printf 'Installer requirements checks PASS (capability-based Debian/Ubuntu, signed GPGV status, package plans, unsafe inputs).\n'
