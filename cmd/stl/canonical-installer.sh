#!/usr/bin/env bash
# Release installer for simple-tun-link. Does not create/remove Links or systemd units.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

usage() {
  cat >&2 <<'USAGE'
Usage:
  install.sh unpack --archive /private/stl_vX.Y.Z_linux_ARCH_local-install.tar.gz --destination /new/private/dir --sha256 VERIFIED_64_HEX_DIGEST
  install.sh install --version vX.Y.Z [--prefix /usr/local]
  install.sh install|update --version vX.Y.Z --release-base https://trusted.example/releases/vX.Y.Z --release-sums-sha256 VERIFIED_64_HEX
  install.sh update --version vX.Y.Z [--prefix /usr/local]
  install.sh install|update --bundle /path/to/release-bundle [--prefix /usr/local]
  install.sh install --auto-stable --bundle /path/to/verified-local-bundle [--prefix /usr/local]
  install.sh install|update --version vX.Y.Z [--backends native,wireguard,wss,quic,ipsec,masque,spoof,spoof-ingress]
  install.sh install|update --bundle /path/to/release-bundle [--prefix /usr/local] [--backends all]
  install.sh requirements [--backends native,wireguard,wss,quic,ipsec,masque,spoof,spoof-ingress|receiver-inspection] [--os-release-file /path/to/read-only-fixture]
  install.sh prepare --backends native|wireguard|wss|quic|ipsec|masque|spoof|spoof-ingress|all|receiver-inspection [--expected-missing '...'] [--expected-apt-plan '...' | --expected-apt-plan-sha256 SHA256]
  requirements/prepare also accept --kernel-modules SELECTED_CSV [--kernel-release INSTALLED_RELEASE]
  install.sh uninstall [--prefix /usr/local] [--retire-owned-restore]

The default backend selection is native (GRE/IPIP). Add wireguard, wss, quic,
ipsec or masque explicitly to prepare only the selected dependencies.
MASQUE needs iproute2, without an external helper package. "all" selects all.
IPsec on a verified clean systemd host may be prepared after a fresh, exact
package/dependency PREPARE consent. Distribution hooks can temporarily
start/enable a newly introduced strongSwan vendor service.
The internal --kernel-modules option is used for selected running-kernel
requirements and exact-plan PREPARE (no kernel upgrade or module insertion).
The prepare action installs only missing selected packages on an existing,
installer-owned /usr/local/bin/stl, without replacing STL or modifying Links.
Only the proven transaction-created vendor strongSwan service may be stopped
and disabled; pre-existing/foreign services are never modified. Private STL
service admission remains a separate verified step under the same UI consent.
No host Link or network configuration is modified by this installer.
--bundle uses verified local release files without downloading from GitHub.
--auto-stable is for one-file local launchers: under the existing exclusive
maintenance lock, allow fresh installs, identical verified artifacts and
newer Stable-to-Stable updates only. Ordinary explicit update still supports
a separately reviewed downgrade or RC transition.
The internal --signed-forward-from VERSION COMMIT mode is used only by
publisher-authenticated Mirror Update; it rechecks the actual installed
identity under the existing exclusive maintenance lock and refuses stale
consent or any same-version/downgrade transaction. Operators should use
stl update --signed-mirror rather than call this internal flag directly.
Unpack requires a verified SHA256 from independently trusted release metadata,
then checks regular-file members and a fresh private destination without APT.
Missing selected distro packages may use only currently configured signed APT;
failed repositories require operator-controlled mirror remediation.
System packages are never installed for an isolated nondefault test prefix.
USAGE
  exit 2
}
fail() { printf 'stl installer [FAILED]: %s\n' "$*" >&2; exit 1; }
# Both optional companion actions use the same source/prefix parser.
# Installed-binary callers additionally bind the exact current core identity;
# the standalone verified release installer retains its original path.
parse_companion_args() {
  local required=$1 prefix_supplied=0 identity_supplied=0
  shift
  [[ $# -ge 2 && $1 == "$required" ]] || usage
  companion_source=$2
  shift 2
  companion_prefix=/usr/local
  companion_expected_core=
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --prefix)
        [[ $# -ge 2 && $prefix_supplied == 0 ]] || usage
        companion_prefix=$2
        prefix_supplied=1
        shift 2 ;;
      --expected-installed-sha256)
        [[ $# -ge 2 && $identity_supplied == 0 && $2 =~ ^[0-9a-f]{64}$ ]] || usage
        companion_expected_core=$2
        identity_supplied=1
        shift 2 ;;
      *) usage ;;
    esac
  done
}
[[ $# -ge 1 ]] || usage
action=$1
shift
case "$action" in
  companion-quic)
    # Internal optional-companion operation. The ONE approved local STL
    # installer calls this after verifying/installing the core executable.
    # No Link, network, nft rule or service is created here.
    parse_companion_args --binary "$@"
    [[ $companion_prefix == /* && $companion_prefix != / &&
       -d $companion_prefix && ! -L $companion_prefix &&
       $(realpath -e -- "$companion_prefix") == "$companion_prefix" ]] ||
      fail 'unsafe QUIC installation prefix'
    case $(uname -m) in
      x86_64) companion_arch=amd64
        companion_exe_sha=907ba8c9693edb104b20582681fb7dc15639d5b64a9cbb616a7b539190a86691 ;;
      aarch64) companion_arch=arm64
        companion_exe_sha=a68a61a84452ca250ce0368202521965ca9cc9d801a404f1dc9008ac6cf677a7 ;;
      *) fail 'official QUIC companion supports only linux/amd64 and linux/arm64' ;;
    esac
    expected_name=hysteria-linux-${companion_arch}
    [[ $companion_source == /* && ! -L $companion_source &&
       -f $companion_source && $(basename -- "$companion_source") == "$expected_name" &&
       $(realpath -e -- "$companion_source") == "$companion_source" ]] ||
       fail 'official QUIC companion binary must be a canonical regular file with its exact release filename'
    # The source binary may live beside a user-downloaded one-file
    # installer. The raw source and its directory are NOT trusted; only
    # an immutable private snapshot after pinned SHA-256 is executable.
    bytes=$(stat -c %s -- "$companion_source")
    (( bytes > 1024 && bytes < 100000000 )) || fail 'QUIC binary size is unsafe'
    [[ $companion_prefix != /usr/local || $EUID == 0 ]] ||
       fail 'system-wide QUIC companion installation requires root'
    # Verify the destination ancestor chain; source is untrusted input.
    if [[ $EUID == 0 ]]; then
      step=/
      IFS=/ read -ra components <<< "${companion_prefix#/}"
      for component in "${components[@]}"; do
        [[ -z $component ]] && continue
        step="${step%/}/$component"
        [[ -d $step && ! -L $step && $(stat -c %u -- "$step") == 0 ]] ||
           fail "QUIC destination ancestor untrusted: $step"
        mode=$(stat -c %a -- "$step")
        [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) ||
           fail "QUIC destination ancestor writable: $step"
      done
    fi
    companion_dir="$companion_prefix/lib/simple-tun-link"
    companion_lock="$companion_dir/.maintenance.lock"
    core_record="$companion_dir/install-record"
    core_binary="$companion_prefix/bin/stl"
    [[ -d $companion_dir && ! -L $companion_dir &&
       -f $core_record && ! -L $core_record &&
       -f $core_binary && ! -L $core_binary ]] ||
       fail 'QUIC companion requires an existing installer-owned STL core'
    [[ $(stat -c %u -- "$core_record") == "$EUID" &&
       $(stat -c %u -- "$companion_dir") == "$EUID" ]] ||
       fail 'STL installer core ownership is unverified'
    for entry in "$companion_dir" "$core_record" "$core_binary"; do
      [[ $(stat -c %u -- "$entry") == "$EUID" ]] || fail 'untrusted QUIC installer identity'
      entry_mode=$(stat -c %a -- "$entry")
      [[ $entry_mode =~ ^[0-7]{3,4}$ ]] && (( (8#$entry_mode & 8#022) == 0 )) ||
        fail 'QUIC installer identity is writable by another user'
    done
    if [[ $EUID == 0 ]]; then
      for directory in "${core_record%/*}" "${core_binary%/*}"; do
        step=/
        IFS=/ read -ra components <<< "${directory#/}"
        for component in "${components[@]}"; do
          [[ -z $component ]] && continue
          step="${step%/}/$component"
          [[ -d $step && ! -L $step && $(stat -c %u -- "$step") == 0 ]] ||
            fail 'untrusted QUIC installer directory chain'
          entry_mode=$(stat -c %a -- "$step")
          [[ $entry_mode =~ ^[0-7]{3,4}$ ]] && (( (8#$entry_mode & 8#022) == 0 )) ||
            fail 'QUIC installer directory chain is writable'
        done
      done
    fi
    [[ ! -L $companion_lock ]] || fail 'untrusted core maintenance lock'
    if [[ -e $companion_lock ]]; then
      [[ -f $companion_lock && $(stat -c %u:%a:%h -- "$companion_lock") == "$EUID:600:1" ]] ||
        fail 'untrusted QUIC maintenance lock identity'
    fi
    exec 9>> "$companion_lock"
    flock -x -w 30 9 || fail 'QUIC companion requires exclusive STL maintenance lock'
    grep -qx 'format=1' "$core_record" &&
      grep -qx 'project=simple-tun-link' "$core_record" ||
      fail 'STL core install record does not identify an owned installation'
    core_hash=$(sed -n 's/^sha256=//p' "$core_record")
    [[ $core_hash =~ ^[0-9a-f]{64}$ &&
       $(sha256sum -- "$core_binary" | awk '{print $1}') == "$core_hash" ]] ||
      fail 'STL core executable differs from its ownership record'
    [[ -z $companion_expected_core || $core_hash == "$companion_expected_core" ]] ||
      fail 'installed STL identity changed since companion confirmation'
    target_dir="$companion_prefix/libexec/stl"
    target="$target_dir/hysteria"
    own_record="$companion_dir/quic-companion-record"
    # Immutable-for-operation snapshot, with all untrusted parsing after
    # pinned hash verification. No extraction into the user's directory.
    stage=$(mktemp -d "$companion_dir/.quic-install.XXXXXXXX") ||
       fail 'cannot allocate private QUIC staging'
    trap '[[ -d $stage && ! -L $stage ]] && rm -rf --one-file-system -- "$stage"' EXIT
    head -c "$bytes" -- "$companion_source" > "$stage/hysteria" ||
       fail 'cannot snapshot the selected QUIC binary'
    chmod 0755 "$stage/hysteria"
    [[ $(stat -c %s -- "$stage/hysteria") == "$bytes" &&
       $(sha256sum -- "$stage/hysteria" | awk '{print $1}') == "$companion_exe_sha" ]] ||
       fail 'official upstream Hysteria binary SHA-256 mismatch'
    # Hold the original executable inode across no-replace publication.
    exec 8< "$stage/hysteria"
    original_companion_identity=$(stat -Lc '%d:%i' /proc/self/fd/8)
    for directory in "$companion_prefix/libexec" "$target_dir"; do
      if [[ -e $directory || -L $directory ]]; then
        [[ -d $directory && ! -L $directory && $(stat -c %u -- "$directory") == "$EUID" ]] ||
          fail 'untrusted QUIC destination directory'
        entry_mode=$(stat -c %a -- "$directory")
        [[ $entry_mode =~ ^[0-7]{3,4}$ ]] && (( (8#$entry_mode & 8#022) == 0 )) ||
          fail 'QUIC destination directory is writable by another user'
      fi
    done
    if [[ -e $own_record || -L $own_record || -e $target || -L $target ]]; then
       [[ -f $own_record && ! -L $own_record &&
          -f $target && ! -L $target &&
          $(stat -c %u -- "$target") == "$EUID" &&
          $(stat -c %u -- "$own_record") == "$EUID" ]] ||
         fail 'foreign or interrupted QUIC companion identity; do not adopt it'
       expected_companion_record=$(printf 'format=1\nproject=simple-tun-link\ncompanion=hysteria\nversion=2.13.0\nsha256=%s' "$companion_exe_sha")
       [[ $(cat -- "$own_record") == "$expected_companion_record" ]] ||
         fail 'QUIC companion record does not match the approved pinned version'
       [[ $(stat -c %a:%h -- "$target") == 755:1 &&
          $(stat -c %a:%h -- "$own_record") == 600:1 ]] ||
         fail 'installed QUIC companion permissions or link count differ'
       [[ $(sha256sum -- "$target" | awk '{print $1}') == "$companion_exe_sha" ]] ||
         fail 'installed companion executable drift'
       printf '[OK] Approved hysteria v2.13.0 companion is already installed.\n'
       exit 0
    fi
    for base in "$companion_prefix/libexec" "$target_dir"; do
      if [[ ! -e $base && ! -L $base ]]; then
        mkdir -m 0755 -- "$base" || fail 'cannot create private STL companion directory'
      fi
      [[ -d $base && ! -L $base &&
         $(stat -c %u -- "$base") == "$EUID" ]] ||
         fail 'QUIC executable ancestor is not installer-owned'
      mode=$(stat -c %a -- "$base")
      [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) ||
         fail 'QUIC executable ancestor writable by another user'
    done
    # The verified binary and ownership record become durable independently.
    incoming_record="$stage/incoming-record"
    printf 'format=1\nproject=simple-tun-link\ncompanion=hysteria\nversion=2.13.0\nsha256=%s\n' "$companion_exe_sha" > "$incoming_record"
    chmod 0600 "$incoming_record"
    sync -f "$stage/hysteria" "$incoming_record" "$stage" "$target_dir" "$companion_dir" ||
       fail 'QUIC companion prepublication sync failed'
    # Exact no-replace only: a foreign hysteria must never be truncated.
    [[ ! -e $target && ! -L $target && ! -e $own_record && ! -L $own_record ]] ||
       fail 'QUIC companion pathname raced with a foreign owner'
    mv -T -n -- "$stage/hysteria" "$target"
    [[ ! -e $stage/hysteria && -f $target && ! -L $target &&
       $(stat -Lc '%d:%i' -- "$target") == "$original_companion_identity" &&
       $(sha256sum -- "$target" | awk '{print $1}') == "$companion_exe_sha" ]] ||
       fail 'QUIC companion publication not confirmed'
    sync -f "$target" "$target_dir" || fail 'QUIC companion binary durability unverified'
    mv -T -n -- "$incoming_record" "$own_record"
    [[ ! -e $incoming_record && -f $own_record && ! -L $own_record ]] ||
       fail 'QUIC companion ownership record publication unverified'
    sync -f "$own_record" "$companion_dir" || fail 'QUIC companion record durability unverified'
    printf '[OK] Installed pinned official hysteria v2.13.0 for optional STL-managed QUIC Links.\n'
    exit 0
    ;;
  companion-wss)
    # Internal optional-companion operation. The ONE approved local STL
    # installer calls this after verifying/installing the core executable.
    # No Link, network, nft rule or service is created here.
    parse_companion_args --archive "$@"
    [[ $companion_prefix == /* && $companion_prefix != / &&
       -d $companion_prefix && ! -L $companion_prefix &&
       $(realpath -e -- "$companion_prefix") == "$companion_prefix" ]] ||
      fail 'unsafe WSS installation prefix'
    case $(uname -m) in
      x86_64) companion_arch=amd64
        companion_archive_sha=9708a99717b5a951453c2ff7c14c25d3418d02ca7fcb96fdb382a8f2083bab5e
        companion_exe_sha=6a1d6ab8f4537823d0a8157416b264fa1313253574143e3900eba93e17c6de49 ;;
      aarch64) companion_arch=arm64
        companion_archive_sha=b86abf73e340ed0c3ff9a77a5458aa27213784920ec65513132b36def45edc94
        companion_exe_sha=c0fa96ec1ceb9275137939159f095d1063b0365641e9d63f84d032c23c7c81ed ;;
      *) fail 'official WSS companion supports only linux/amd64 and linux/arm64' ;;
    esac
    expected_name=wstunnel_11.0.0_linux_${companion_arch}.tar.gz
    [[ $companion_source == /* && ! -L $companion_source &&
       -f $companion_source && $(basename -- "$companion_source") == "$expected_name" &&
       $(realpath -e -- "$companion_source") == "$companion_source" ]] ||
       fail 'official WSS companion archive must be a canonical regular file with its exact release filename'
    # The source archive may live beside a user-downloaded one-file
    # installer. The raw source and its directory are NOT trusted; only
    # an immutable private snapshot after pinned SHA-256 is executable.
    bytes=$(stat -c %s -- "$companion_source")
    (( bytes > 1024 && bytes < 100000000 )) || fail 'WSS archive size is unsafe'
    [[ $companion_prefix != /usr/local || $EUID == 0 ]] ||
       fail 'system-wide WSS companion installation requires root'
    # Verify the destination ancestor chain; source is untrusted input.
    if [[ $EUID == 0 ]]; then
      step=/
      IFS=/ read -ra components <<< "${companion_prefix#/}"
      for component in "${components[@]}"; do
        [[ -z $component ]] && continue
        step="${step%/}/$component"
        [[ -d $step && ! -L $step && $(stat -c %u -- "$step") == 0 ]] ||
           fail "WSS destination ancestor untrusted: $step"
        mode=$(stat -c %a -- "$step")
        [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) ||
           fail "WSS destination ancestor writable: $step"
      done
    fi
    companion_dir="$companion_prefix/lib/simple-tun-link"
    companion_lock="$companion_dir/.maintenance.lock"
    core_record="$companion_dir/install-record"
    core_binary="$companion_prefix/bin/stl"
    [[ -d $companion_dir && ! -L $companion_dir &&
       -f $core_record && ! -L $core_record &&
       -f $core_binary && ! -L $core_binary ]] ||
       fail 'WSS companion requires an existing installer-owned STL core'
    [[ $(stat -c %u -- "$core_record") == "$EUID" &&
       $(stat -c %u -- "$companion_dir") == "$EUID" ]] ||
       fail 'STL installer core ownership is unverified'
    [[ ! -L $companion_lock ]] || fail 'untrusted core maintenance lock'
    exec 9>> "$companion_lock"
    flock -x -w 30 9 || fail 'WSS companion requires exclusive STL maintenance lock'
    grep -qx 'format=1' "$core_record" &&
      grep -qx 'project=simple-tun-link' "$core_record" ||
      fail 'STL core install record does not identify an owned installation'
    core_hash=$(sed -n 's/^sha256=//p' "$core_record")
    [[ $core_hash =~ ^[0-9a-f]{64}$ &&
       $(sha256sum -- "$core_binary" | awk '{print $1}') == "$core_hash" ]] ||
      fail 'STL core executable differs from its ownership record'
    [[ -z $companion_expected_core || $core_hash == "$companion_expected_core" ]] ||
      fail 'installed STL identity changed since companion confirmation'
    target_dir="$companion_prefix/libexec/stl"
    target="$target_dir/wstunnel"
    own_record="$companion_dir/wss-companion-record"
    # Immutable-for-operation snapshot, with all untrusted parsing after
    # pinned hash verification. No extraction into the user's directory.
    stage=$(mktemp -d "$companion_dir/.wss-install.XXXXXXXX") ||
       fail 'cannot allocate private WSS staging'
    trap '[[ -d $stage && ! -L $stage ]] && rm -rf --one-file-system -- "$stage"' EXIT
    cp -- "$companion_source" "$stage/$expected_name"
    chmod 0600 "$stage/$expected_name"
    [[ $(stat -c %s -- "$stage/$expected_name") == "$bytes" &&
       $(sha256sum -- "$stage/$expected_name" | awk '{print $1}') == "$companion_archive_sha" ]] ||
       fail 'official upstream wstunnel archive SHA-256 mismatch'
    [[ $(tar -tzf "$stage/$expected_name") == $'LICENSE\nREADME.md\nwstunnel' ]] ||
       fail 'WSS companion archive contains unexpected members'
    tar -xOzf "$stage/$expected_name" wstunnel > "$stage/wstunnel" ||
       fail 'WSS companion extraction failed'
    [[ $(sha256sum -- "$stage/wstunnel" | awk '{print $1}') == "$companion_exe_sha" ]] ||
       fail 'official upstream executable SHA-256 mismatch'
    chmod 0755 "$stage/wstunnel"
    [[ $("$stage/wstunnel" --version) == 'wstunnel-cli 11.0.0' ]] ||
       fail 'WSS companion version differs from pinned upstream'
    if [[ -e $own_record || -L $own_record || -e $target || -L $target ]]; then
       [[ -f $own_record && ! -L $own_record &&
          -f $target && ! -L $target &&
          $(stat -c %u -- "$target") == "$EUID" &&
          $(stat -c %u -- "$own_record") == "$EUID" ]] ||
         fail 'foreign or interrupted WSS companion identity; do not adopt it'
       expected_companion_record=$(printf 'format=1\nproject=simple-tun-link\ncompanion=wstunnel\nversion=11.0.0\narchive_sha256=%s\nsha256=%s' "$companion_archive_sha" "$companion_exe_sha")
       [[ $(cat -- "$own_record") == "$expected_companion_record" ]] ||
         fail 'WSS companion record does not match the approved pinned version'
       [[ $(sha256sum -- "$target" | awk '{print $1}') == "$companion_exe_sha" ]] ||
         fail 'installed companion executable drift'
       printf '[OK] Approved wstunnel v11.0.0 companion is already installed.\n'
       exit 0
    fi
    for base in "$companion_prefix/libexec" "$target_dir"; do
      if [[ ! -e $base && ! -L $base ]]; then
        mkdir -m 0755 -- "$base" || fail 'cannot create private STL companion directory'
      fi
      [[ -d $base && ! -L $base &&
         $(stat -c %u -- "$base") == "$EUID" ]] ||
         fail 'WSS executable ancestor is not installer-owned'
      mode=$(stat -c %a -- "$base")
      [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) ||
         fail 'WSS executable ancestor writable by another user'
    done
    # The archive and binary are both checked before making either public.
    incoming_record="$stage/incoming-record"
    printf 'format=1\nproject=simple-tun-link\ncompanion=wstunnel\nversion=11.0.0\narchive_sha256=%s\nsha256=%s\n' "$companion_archive_sha" "$companion_exe_sha" > "$incoming_record"
    chmod 0600 "$incoming_record"
    sync -f "$stage/wstunnel" "$incoming_record" "$stage" "$target_dir" "$companion_dir" ||
       fail 'WSS companion prepublication sync failed'
    # Exact no-replace only: a foreign wstunnel must never be truncated.
    [[ ! -e $target && ! -L $target && ! -e $own_record && ! -L $own_record ]] ||
       fail 'WSS companion pathname raced with a foreign owner'
    mv -T -n -- "$stage/wstunnel" "$target"
    [[ -f $target && ! -L $target &&
       $(sha256sum -- "$target" | awk '{print $1}') == "$companion_exe_sha" ]] ||
       fail 'WSS companion publication not confirmed'
    sync -f "$target" "$target_dir" || fail 'WSS companion binary durability unverified'
    mv -T -n -- "$incoming_record" "$own_record"
    [[ -f $own_record && ! -L $own_record ]] ||
       fail 'WSS companion ownership record publication unverified'
    sync -f "$own_record" "$companion_dir" || fail 'WSS companion record durability unverified'
    printf '[OK] Installed pinned official wstunnel v11.0.0 for optional STL-managed WSS Links.\n'
    exit 0
    ;;
  unpack)
    # Source this exact-tag canonical script from a separately authenticated
    # archive, then use it to validate/extract that archive. No second installer.
    [[ $# == 6 && $1 == --archive && $3 == --destination && $5 == --sha256 ]] || usage
    archive=$2 destination=$4 expected_digest=$6
    [[ $expected_digest =~ ^[0-9a-f]{64}$ ]] || fail 'expected archive SHA256 must be 64 lowercase hex characters'
    [[ $archive == /* && -f $archive && ! -L $archive &&
       $(realpath -e -- "$archive") == "$archive" ]] ||
      fail 'archive must be an existing canonical absolute regular file'
    [[ $destination == /* && $destination != / && ! -e $destination &&
       ! -L $destination ]] || fail 'extract destination must be a new absolute path'
    parent=$(dirname -- "$destination")
    [[ -d $parent && ! -L $parent && $(realpath -e -- "$parent") == "$parent" ]] ||
      fail 'extract parent must be an existing canonical directory'
    if [[ $EUID == 0 ]]; then
      # Source and destination parent chains must not be replaceable by
      # unprivileged users during privileged extraction.
      for base in "$(dirname -- "$archive")" "$parent"; do
        path=/
        IFS=/ read -ra parts <<< "${base#/}"
        for component in "${parts[@]}"; do
          [[ -z $component ]] && continue
          path="${path%/}/$component"
          [[ -d $path && ! -L $path && $(stat -c %u -- "$path") == 0 ]] ||
            fail "untrusted archive/extract ancestor: $path"
          permissions=$(stat -c %a -- "$path")
          [[ $permissions =~ ^[0-7]{3,4}$ ]] ||
            fail "invalid archive/extract ancestor mode: $path"
          if (( (8#$permissions & 8#022) != 0 )); then
            fail "untrusted writable archive/extract ancestor: $path"
          fi
        done
      done
      [[ $(stat -c %u -- "$archive") == 0 ]] ||
        fail 'privileged extraction requires a root-owned transferred archive'
    fi
    permissions=$(stat -c %a -- "$archive")
    [[ $permissions =~ ^[0-7]{3,4}$ ]] &&
      (( (8#$permissions & 8#022) == 0 )) ||
      fail 'local source archive is writable by group or others'
    [[ $(stat -c %u -- "$archive") == "$EUID" ]] ||
      fail 'local source archive ownership is unsafe'
    # Bound the untrusted transfer BEFORE allocating the private snapshot.
    # Check its copied size again before any tar inspection.
    source_bytes=$(stat -c %s -- "$archive")
    (( source_bytes > 0 && source_bytes <= 134217728 )) ||
      fail 'local archive exceeds the 128 MiB compressed-size bound'

    archive_name=$(basename -- "$archive")
    [[ $archive_name =~ ^stl_(v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?|dev-[0-9a-f]{12})_linux_(amd64|arm64)_local-install\.tar\.gz$ ]] ||
      fail 'unexpected local archive filename/version/architecture'
    version=${BASH_REMATCH[1]}
    arch=${BASH_REMATCH[3]}
    names=("stl_${version}_linux_${arch}" install.sh LICENSE THIRD-PARTY-NOTICES.txt BUILD-MANIFEST.txt LOCAL-INSTALL.txt SHA256SUMS)
    expected_names=$(printf '%s\n' "${names[@]}")

    # Copy the supplied archive to a private newly created operation-local
    # snapshot BEFORE authenticating it. Only this root/user-owned 0700
    # directory's 0600 copy is ever hashed, inspected or extracted. Even an
    # already-open writer to the transferred original cannot alter this copy.
    stage=$(mktemp -d "$parent/.stl-unpack.XXXXXXXX") ||
      fail 'cannot stage a private immutable-for-operation archive snapshot'
    snapshot="$stage/$archive_name"
    unpack_complete=0
    destination_created=0
    unpack_cleanup() {
      if [[ -d $stage && ! -L $stage ]]; then
        rm -rf --one-file-system -- "$stage"
      fi
      if [[ $unpack_complete != 1 && $destination_created == 1 &&
            -d $destination && ! -L $destination ]]; then
        rm -rf --one-file-system -- "$destination"
      fi
    }
    trap unpack_cleanup EXIT
    cp -- "$archive" "$snapshot" ||
      fail 'cannot copy archive into private verification snapshot'
    chmod 0600 -- "$snapshot" || fail 'cannot restrict private archive snapshot'
    [[ -f $snapshot && ! -L $snapshot &&
       $(stat -c %u -- "$snapshot") == "$EUID" ]] ||
      fail 'private archive snapshot identity is unsafe'
    archive_bytes=$(stat -c %s -- "$snapshot")
    (( archive_bytes > 0 && archive_bytes <= 134217728 )) ||
      fail 'local archive exceeds the 128 MiB compressed-size bound'
    actual_digest=$(sha256sum -- "$snapshot" | awk '{print $1}')
    [[ $actual_digest == "$expected_digest" ]] ||
      fail 'local archive SHA256 differs from the independently confirmed release digest'

    listed=$(LC_ALL=C tar -tzf "$snapshot" --quoting-style=escape) ||
      fail 'cannot inspect archive member names'
    [[ $listed == "$expected_names" ]] ||
      fail 'local archive has unexpected, duplicate or unsafe member names'

    # GNU tar verbose listing supplies file type, declared size and owner.
    # Reject every symlink/hardlink/sparse/device/directory member, including
    # type substitutions with correct names, before writing a single file.
    metadata=$(LC_ALL=C tar -tvzf "$snapshot" --numeric-owner --full-time --quoting-style=escape) ||
      fail 'cannot inspect archive metadata'
    mapfile -t details <<< "$metadata"
    [[ ${#details[@]} == ${#names[@]} ]] ||
      fail 'local archive has unexpected member metadata'
    for i in "${!names[@]}"; do
      IFS=$' \t' read -r mode owner size date time name extra <<< "${details[$i]}"
      [[ $mode =~ ^-[rwx-]{9}$ && $owner == 0/0 &&
         $size =~ ^[0-9]+$ && $name == "${names[$i]}" && -z $extra ]] ||
        fail 'local archive has non-regular, linked or malformed file metadata'
      case "$name" in
        stl_*) limit=134217728 ;;
        install.sh) limit=1048576 ;;
        *) limit=65536 ;;
      esac
      (( 10#$size <= limit )) || fail "local archive has oversized member: $name"
    done
    # Extraction is exclusive to a newly created private directory; tar is
    # never allowed to overwrite existing names or restore archive owners.
    mkdir -m 0700 -- "$destination" || fail 'cannot create private extract directory'
    destination_created=1
    tar --extract --gzip --file "$snapshot" --directory "$destination" \
      --no-same-owner --no-same-permissions --keep-old-files ||
      fail 'local archive extraction failed'
    for name in "${names[@]}"; do
      file="$destination/$name"
      [[ -f $file && ! -L $file && $(stat -c %u -- "$file") == "$EUID" ]] ||
        fail "extracted file identity is unsafe: $name"
      permissions=$(stat -c %a -- "$file")
      [[ $permissions =~ ^[0-7]{3,4}$ ]] &&
        (( (8#$permissions & 8#077) == 0 )) ||
        fail "extracted file is not private: $name"
    done
    [[ -x "$destination/${names[0]}" ]] ||
      fail 'extracted STL binary is not executable'
    mapfile -t checksum_lines < "$destination/SHA256SUMS"
    [[ ${#checksum_lines[@]} == 6 ]] ||
      fail 'local internal checksum inventory is incomplete'
    for i in 0 1 2 3 4 5; do
      line=${checksum_lines[$i]}
      [[ ${line:0:64} =~ ^[0-9a-f]{64}$ &&
         ${line:64:2} == '  ' && ${line:66} == "${names[$i]}" ]] ||
        fail 'local internal checksum inventory names are unsafe'
    done
    (cd "$destination" && sha256sum --check SHA256SUMS >/dev/null) ||
      fail 'local archive payload checksum mismatch'
    grep -Fxq "version=$version" "$destination/BUILD-MANIFEST.txt" ||
      fail 'extracted local release version does not match archive'
    bash -n "$destination/install.sh" ||
      fail 'extracted canonical installer syntax invalid'
    unpack_complete=1
    # EXIT cleanup removes only the private authenticated snapshot on success.
    printf '[OK] Verified and extracted seven regular release files into %s; no installation or APT operation occurred.\n' "$destination"
    exit 0
    ;;
  install|update|uninstall|requirements|prepare) ;;
  *) usage ;;
esac
prefix=/usr/local
version=
bundle=
release_base=
release_sums_sha256=
auto_stable=0
retire_owned_restore=0
backends=native
backends_supplied=0
selected_kernel_modules=
kernel_modules_supplied=0
selected_kernel_release=
kernel_release_supplied=0
kernel_target=
kernel_target_scope=
kernel_target_root=
kernel_target_sys=
os_release_fixture=
expected_missing=
expected_missing_supplied=0
expected_installed_sha256=
expected_installed_sha256_supplied=0
expected_apt_plan=
expected_apt_plan_supplied=0
expected_apt_plan_sha256=
expected_apt_plan_sha256_supplied=0
signed_prior_version=
signed_prior_commit=
signed_prior_supplied=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) [[ $# -ge 2 && -z $version ]] || usage; version=$2; shift 2 ;;
    --bundle) [[ $# -ge 2 && -z $bundle ]] || usage; bundle=$2; shift 2 ;;
    --release-base) [[ $# -ge 2 && -z $release_base ]] || usage; release_base=$2; shift 2 ;;
    --release-sums-sha256) [[ $# -ge 2 && -z $release_sums_sha256 ]] || usage; release_sums_sha256=$2; shift 2 ;;
    --auto-stable) [[ $auto_stable == 0 ]] || usage; auto_stable=1; shift ;;
    --signed-forward-from) [[ $# -ge 3 && $signed_prior_supplied == 0 ]] || usage; signed_prior_version=$2; signed_prior_commit=$3; signed_prior_supplied=1; shift 3 ;;
    --retire-owned-restore) [[ $retire_owned_restore == 0 ]] || usage; retire_owned_restore=1; shift ;;
    --prefix) [[ $# -ge 2 ]] || usage; prefix=$2; shift 2 ;;
    --backends) [[ $# -ge 2 && $backends_supplied == 0 ]] || usage; backends=$2; backends_supplied=1; shift 2 ;;
    --kernel-modules) [[ $# -ge 2 && $kernel_modules_supplied == 0 ]] || usage; selected_kernel_modules=$2; kernel_modules_supplied=1; shift 2 ;;
    --kernel-release) [[ $# -ge 2 && $kernel_release_supplied == 0 ]] || usage; selected_kernel_release=$2; kernel_release_supplied=1; shift 2 ;;
    --os-release-file) [[ $# -ge 2 && -z $os_release_fixture ]] || usage; os_release_fixture=$2; shift 2 ;;
    --expected-missing) [[ $# -ge 2 && $expected_missing_supplied == 0 ]] || usage; expected_missing=$2; expected_missing_supplied=1; shift 2 ;;
    --expected-installed-sha256) [[ $# -ge 2 && $expected_installed_sha256_supplied == 0 ]] || usage; expected_installed_sha256=$2; expected_installed_sha256_supplied=1; shift 2 ;;
    --expected-apt-plan) [[ $# -ge 2 && $expected_apt_plan_supplied == 0 ]] || usage; expected_apt_plan=$2; expected_apt_plan_supplied=1; shift 2 ;;
    --expected-apt-plan-sha256) [[ $# -ge 2 && $expected_apt_plan_sha256_supplied == 0 ]] || usage; expected_apt_plan_sha256=$2; expected_apt_plan_sha256_supplied=1; shift 2 ;;
    *) usage ;;
  esac
done
if [[ $action == uninstall || $action == requirements || $action == prepare ]]; then
  [[ -z $version && -z $bundle ]] || usage
  [[ $action != uninstall || $backends_supplied == 0 ]] || usage
  [[ $action != prepare || $backends_supplied == 1 ]] || usage
else
  [[ -n $version && -z $bundle || -z $version && -n $bundle ]] || usage
fi
[[ $auto_stable == 0 || ( $action == install && -n $bundle ) ]] || usage
# The signed forward admission is an EXTRA constraint enforced under the
# canonical maintenance lock. Local --bundle is allowed only for isolated
# offline acceptance; normal signed production Updates use a pinned Mirror.
if [[ $signed_prior_supplied == 1 ]]; then
  [[ $action == update && $auto_stable == 0 &&
     ( -n $bundle || -n $release_base ) &&
     $signed_prior_version =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ &&
     $signed_prior_commit =~ ^[0-9a-f]{40}$ ]] || usage
fi
# An operator-managed HTTPS mirror is an explicit, hash-pinned release
# transport, never a fallback for an untrusted official download.
[[ -z $release_base && -z $release_sums_sha256 ||
   -n $release_base && -n $release_sums_sha256 &&
   ( $action == install || $action == update ) && -n $version && -z $bundle ]] || usage
if [[ -n $release_base ]]; then
  [[ $release_sums_sha256 =~ ^[0-9a-f]{64}$ &&
     $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ &&
     ( $release_base =~ ^https://[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]{1,5})?/releases/v[0-9]+\.[0-9]+\.[0-9]+$ ||
       $release_base =~ ^https://\[([0-9a-fA-F]*:){2,}[0-9a-fA-F:.]*\](:[0-9]{1,5})?/releases/v[0-9]+\.[0-9]+\.[0-9]+$ ) &&
     $release_base == */releases/$version && $release_base != *..* ]] ||
    fail 'mirror requires exact versioned HTTPS release directory and independently trusted SHA256SUMS digest'
fi
[[ $retire_owned_restore == 0 || $action == uninstall ]] || usage
[[ $action == requirements || -z $os_release_fixture ]] || usage
[[ $kernel_modules_supplied == 0 || $action == requirements || $action == prepare ]] || usage
if [[ $kernel_release_supplied == 1 ]]; then
  [[ $kernel_modules_supplied == 1 && -z $os_release_fixture &&
    $selected_kernel_release =~ ^[a-zA-Z0-9][a-zA-Z0-9._+~-]*$ ]] || usage
fi
[[ $action == prepare || ( $expected_missing_supplied == 0 && $expected_apt_plan_supplied == 0 && $expected_apt_plan_sha256_supplied == 0 ) ]] || usage
[[ $expected_installed_sha256_supplied == 0 || ( $action == prepare && $expected_installed_sha256 =~ ^[a-f0-9]{64}$ ) ]] || usage
[[ $expected_apt_plan_supplied == 0 || $expected_apt_plan_sha256_supplied == 0 ]] || usage
[[ $action != prepare || $prefix == /usr/local ]] || fail 'package preparation is allowed only for the installer-owned /usr/local installation'

# Use a data-only OS release parser. Never "source" /etc/os-release as shell
# code, and never accept caller-controlled OS paths for privileged installs.
read_os_value() {
  local path=$1 key=$2 line value= count=0
  [[ -f $path && -r $path ]] || fail "OS release file is unreadable: $path"
  while IFS= read -r line || [[ -n $line ]]; do
    if [[ $line == "$key="* ]]; then
      ((count+=1))
      value=${line#*=}
    fi
  done < "$path"
  [[ $count == 1 ]] || fail "OS release must define $key exactly once"
  if [[ $value == \"*\" ]]; then value=${value:1:${#value}-2}; fi
  [[ $value =~ ^[a-zA-Z0-9._-]+$ ]] || fail "invalid $key in OS release"
  printf '%s' "$value"
}

validate_os() {
  local os_file=$1 major minor
  os_id=$(read_os_value "$os_file" ID)
  os_version=$(read_os_value "$os_file" VERSION_ID)
  case "$os_id" in
    debian)
      [[ $os_version =~ ^([0-9]+)(\.[0-9]+)?$ ]] || fail "invalid Debian version: $os_version"
      major=${BASH_REMATCH[1]}
      # Do not infer kernel, repository or backend capabilities from the
      # release number. Signed APT and per-backend preflight decide support.
      ;;
    ubuntu)
      [[ $os_version =~ ^([0-9]+)\.([0-9]{2})$ ]] || fail "invalid Ubuntu version: $os_version"
      major=${BASH_REMATCH[1]}
      minor=${BASH_REMATCH[2]}
      # Accept valid release metadata without inventing a version allowlist.
      ;;
    *) fail "unsupported package-manager distribution: $os_id $os_version; this installer currently integrates with Debian/Ubuntu APT" ;;
  esac
}

# Explicit backend selection prevents unexpectedly provisioning an IPsec
# daemon on a host that already has another strongSwan deployment.
select_packages() {
  local item
  local -a requested=()
  want_native=0
  want_wg=0
  want_wss=0
  want_quic=0
  want_ipsec=0
  want_masque=0
  want_spoof=0
  want_spoof_ingress=0
  [[ $backends =~ ^[a-z,-]+$ ]] || usage
  # Bash read -a silently discards an empty trailing CSV item.
  [[ $backends != ,* && $backends != *, && $backends != *,,* ]] || usage
  IFS=',' read -ra requested <<< "$backends"
  [[ ${#requested[@]} -gt 0 ]] || usage
  for item in "${requested[@]}"; do
    case "$item" in
      receiver-inspection)
        # Only the prerequisite for the read-only receiver inventory.
        # This is not a shipping backend or a full installation selection.
        [[ ${#requested[@]} == 1 && ( $action == requirements || $action == prepare ) ]] || usage
        [[ $action != prepare || ( $expected_missing_supplied == 1 &&
          ( $expected_apt_plan_supplied == 1 || $expected_apt_plan_sha256_supplied == 1 ) ) ]] ||
          fail 'receiver inspection preparation requires explicit exact-plan PREPARE consent' ;;
      native) [[ $want_native == 0 ]] || usage; want_native=1 ;;
      wireguard) [[ $want_wg == 0 ]] || usage; want_wg=1 ;;
      wss) [[ $want_wss == 0 ]] || usage; want_wss=1 ;;
      quic) [[ $want_quic == 0 ]] || usage; want_quic=1 ;;
      ipsec) [[ $want_ipsec == 0 ]] || usage; want_ipsec=1 ;;
      masque) [[ $want_masque == 0 ]] || usage; want_masque=1 ;;
      spoof) [[ $want_spoof == 0 ]] || usage; want_spoof=1 ;;
      spoof-ingress) [[ $want_spoof_ingress == 0 ]] || usage; want_spoof_ingress=1 ;;
      all)
        [[ ${#requested[@]} == 1 ]] || usage
        want_native=1
        want_wg=1
        want_wss=1
        want_quic=1
        want_ipsec=1
        want_masque=1
        want_spoof=1
        want_spoof_ingress=1
        ;;
      *) usage ;;
    esac
  done
  # MASQUE uses native Go TLS/H2 plus a systemd-managed TUN. iproute2 is
  # its baseline OS package; selected modular TUN may need inspection tooling. A running systemd host and
  # /dev/net/tun are checked at runtime; replacing init is not an APT fix.
  # Other backends retain their existing native networking/module baseline.
  packages=(iproute2)
  if [[ $want_native == 1 || $want_wg == 1 || $want_wss == 1 || $want_quic == 1 || $want_ipsec == 1 ]]; then
    packages+=(iptables kmod)
  fi
  # Spoof ingress is opt-in; only that selection needs the firewall CLI.
  # The ordinary native baseline already includes it.
  if [[ $want_spoof_ingress == 1 && $want_native == 0 && $want_wg == 0 &&
        $want_wss == 0 && $want_quic == 0 && $want_ipsec == 0 ]]; then
    packages+=(iptables)
  fi
  [[ $want_wss == 0 && $want_quic == 0 ]] || want_wg=1
  [[ $want_wg == 0 ]] || packages+=(wireguard-tools)
  [[ $want_wss == 0 && $want_quic == 0 ]] || packages+=(nftables)
  # The standard plugin bundle supplies common cryptographic backends such
  # as OpenSSL/GCM; --no-install-recommends would omit it otherwise.
  [[ $want_ipsec == 0 ]] || packages+=(charon-systemd strongswan-swanctl libstrongswan-standard-plugins)
}

# Resolve only the module set selected by the caller's backend/mode.
# Package selection is distinct from loading modules and runtime readiness.
# Ubuntu splits some configured modules into a running-kernel extra package.
# No package name is taken from user input or inferred for other distros.
validate_selected_kernel_modules() {
  [[ $kernel_modules_supplied == 1 ]] || return 0
  case "$selected_kernel_modules" in
    ip_gre|ip_gre,fou|ipip|ipip,fou|l2tp_ip,l2tp_eth)
      [[ $want_native == 1 ]] || usage ;;
    wireguard)
      [[ $want_wg == 1 ]] || usage ;;
    tun)
      [[ $want_masque == 1 || $want_spoof == 1 || $want_spoof_ingress == 1 ]] || usage ;;
    xfrm_user,xfrm_interface,esp4)
      [[ $want_ipsec == 1 ]] || usage ;;
    *) usage ;;
  esac
  [[ $action != prepare || ( $expected_missing_supplied == 1 &&
    ( $expected_apt_plan_supplied == 1 || $expected_apt_plan_sha256_supplied == 1 ) ) ]] ||
    fail 'kernel package preparation requires explicit exact-plan PREPARE consent'
}

selected_module_config() {
  case "$1" in
    ip_gre) printf CONFIG_NET_IPGRE ;;
    ipip) printf CONFIG_NET_IPIP ;;
    fou) printf CONFIG_NET_FOU ;;
    l2tp_ip) printf CONFIG_L2TP_IP ;;
    l2tp_eth) printf CONFIG_L2TP_ETH ;;
    wireguard) printf CONFIG_WIREGUARD ;;
    tun) printf CONFIG_TUN ;;
    xfrm_user) printf CONFIG_XFRM_USER ;;
    xfrm_interface) printf CONFIG_XFRM_INTERFACE ;;
    esp4) printf CONFIG_INET_ESP ;;
    *) return 1 ;;
  esac
}

# A failing modinfo alone is ambiguous (permissions, incomplete indexes,
# incompatible kernel, etc.). Only a readable exact-kernel configuration
# indicating a modular feature AND confirmed absence from the module tree
# justify asking the canonical signed resolver for an extra-package plan.
ubuntu_kernel_extra_needed() {
  local kernel=$1 module=$2 config=$3 module_root=$4 sys_root=$5 symbol matches filename resolved
  # A different installed kernel cannot use running sysfs evidence.
  # An empty sys_root explicitly denotes artifact-only inspection.
  if [[ -n $sys_root ]]; then
    [[ -d $sys_root && -r $sys_root && -x $sys_root && ! -e $sys_root/$module ]] || return 1
  fi
  [[ -r $config && -d $module_root && -r $module_root && -x $module_root ]] || return 1
  symbol=$(selected_module_config "$module") || return 1
  grep -Fxq "$symbol=m" "$config" || return 1
  # modinfo can be unavailable on a minimal host. Positive metadata alone
  # is insufficient, and a readable tree is required independently.
  # Existing files/symlinks must be investigated rather than reinstalled.
  if filename=$(modinfo -k "$kernel" -n "$module" 2>/dev/null); then
    [[ $filename != '(builtin)' ]] || return 1
    [[ $filename == /* ]] || return 1
    resolved=$(realpath -m -- "$filename") || return 1
    [[ $resolved == "$module_root/"* ]] || return 1
    [[ ! -e $resolved ]] || return 1
  fi
  matches=$(find "$module_root" \( \
    -name "$module.ko" -o -name "$module.ko.*" -o \
    -name "${module//_/-}.ko" -o -name "${module//_/-}.ko.*" \
    \) -print -quit 2>/dev/null) || return 1
  [[ -z $matches ]]
}

# The live caller supplies only trusted OS paths; separating the inventory
# seam also permits deterministic tests without touching host module trees.
select_kernel_extra_package_for() {
  local kernel=$1 config=$2 module_root=$3 sys_root=$4 module candidate
  local -a selected_modules=()
  IFS=',' read -ra selected_modules <<< "$selected_kernel_modules"
  candidate="linux-modules-extra-$kernel"
  for module in "${selected_modules[@]}"; do
    if ubuntu_kernel_extra_needed "$kernel" "$module" "$config" "$module_root" "$sys_root"; then
      if package_installed "$candidate"; then
        fail "installed ${kernel_target_scope:-running}-kernel module provider $candidate is missing selected module $module; inspect the module tree and package integrity before retrying"
      fi
      packages+=("$candidate")
      return 0
    fi
  done
}

resolve_selected_kernel_target() {
  local running
  running=$(uname -r) || fail 'cannot identify running kernel release'
  [[ $running =~ ^[a-zA-Z0-9][a-zA-Z0-9._+~-]*$ ]] || fail 'cannot safely identify running kernel release'
  kernel_target=${selected_kernel_release:-$running}
  kernel_target_scope=running
  kernel_target_sys=/sys/module
  kernel_target_root=$(realpath -e -- "/lib/modules/$kernel_target" 2>/dev/null) || kernel_target_root=
  if [[ -n $kernel_target_root && $(basename -- "$kernel_target_root") != "$kernel_target" ]]; then kernel_target_root=; fi
  if [[ $kernel_target != "$running" ]]; then
    kernel_target_scope=installed
    kernel_target_sys=
    # Positive installed-kernel evidence, not a guessed future package
    # release or boot-order policy. No running sysfs/module loading here.
    [[ -n $kernel_target_root && -d $kernel_target_root &&
       -f /boot/vmlinuz-$kernel_target && -r /boot/vmlinuz-$kernel_target &&
       -f /boot/config-$kernel_target && -r /boot/config-$kernel_target ]] ||
      fail 'selected non-running kernel is not verified installed; inspect kernel image, config and module inventory'
  fi
}

select_kernel_extra_package() {
  [[ $kernel_modules_supplied == 1 ]] || return 0
  resolve_selected_kernel_target
  if [[ $os_id == ubuntu && -n $kernel_target_root && $kernel_target =~ ^[a-z0-9][a-z0-9.+-]*$ ]]; then
    select_kernel_extra_package_for "$kernel_target" "/boot/config-$kernel_target" "$kernel_target_root" "$kernel_target_sys"
  fi
  select_tun_inspection_package_for "$kernel_target" "/boot/config-$kernel_target" "$kernel_target_root" "$kernel_target_sys"
}

# A modular TUN artifact needs actual modinfo evidence, unlike a positively
# observed built-in or loaded TUN. Only plan kmod when absent modinfo is
# preventing that observation, or a selected provider will supply the artifact.
select_tun_inspection_package_for() {
  [[ $selected_kernel_modules == tun ]] || return 0
  local kernel=$1 config=$2 module_root=$3 sys_root=$4 status pkg
  command -v modinfo >/dev/null && return 0
  status=$(selected_kernel_module_status "$kernel" "$config" "$module_root" "$sys_root" tun)
  if [[ $status != inspection_tool_missing ]]; then
    [[ $status == missing_modular_artifact ]] || return 0
    # Only a provider actually selected by the existing distro adapter
    # makes absent-artifact verification preparable.
    local provider_selected=0
    for pkg in "${packages[@]}"; do
      [[ $pkg != "linux-modules-extra-$kernel" ]] || provider_selected=1
    done
    [[ $provider_selected == 1 ]] || return 0
  fi
  for pkg in "${packages[@]}"; do
    [[ $pkg != kmod ]] || return 0
  done
  packages+=(kmod)
}

# Positive artifact evidence is distinct from runtime readiness. Report
# observations for the exact selected release; never use live sysfs for a
# different installed kernel. Unknown is not unsupported.
selected_kernel_module_status() {
  local kernel=$1 config=$2 module_root=$3 sys_root=$4 module=$5 symbol filename resolved matches observed_name
  symbol=$(selected_module_config "$module") || { printf unknown; return; }
  if [[ -n $sys_root && -d $sys_root/$module ]]; then printf loaded; return; fi
  if [[ -r $config ]] && grep -Fxq "$symbol=y" "$config"; then printf builtin; return; fi
  if filename=$(modinfo -k "$kernel" -n "$module" 2>/dev/null); then
    if [[ $filename == '(builtin)' ]]; then printf builtin; return; fi
    if [[ -n $module_root && $filename == /* ]] &&
       resolved=$(realpath -e -- "$filename") &&
       [[ $resolved == "$module_root/"* && -f $resolved && -r $resolved ]]; then
      # For TUN, actually read the module's name metadata as well as its
      # indexed filename. A corrupt/empty file must not pass artifact
      # verification merely because the index points to it.
      if [[ $module == tun ]] && { ! observed_name=$(modinfo -k "$kernel" -F name "$module" 2>/dev/null) || [[ $observed_name != tun ]]; }; then
        printf artifact_unindexed; return
      fi
      printf installed_artifact; return
    fi
  fi
  if [[ -n $module_root && -d $module_root && -r $module_root && -x $module_root ]]; then
    matches=$(find "$module_root" -type f \( -name "$module.ko" -o -name "$module.ko.*" -o -name "${module//_/-}.ko" -o -name "${module//_/-}.ko.*" \) -readable -print -quit 2>/dev/null) || matches=
    if [[ -n $matches ]]; then
      if command -v modinfo >/dev/null; then
        printf artifact_unindexed
      else
        printf inspection_tool_missing
      fi
      return
    fi
  fi
  if [[ -n $module_root ]] && ubuntu_kernel_extra_needed "$kernel" "$module" "$config" "$module_root" "$sys_root"; then
    printf missing_modular_artifact; return
  fi
  if [[ -r $config ]] && grep -Fxq "# $symbol is not set" "$config"; then
    printf not_configured; return
  fi
  printf unknown
}

print_selected_kernel_inventory() {
  [[ $kernel_modules_supplied == 1 ]] || return 0
  local module status
  local -a selected_modules=() observations=()
  IFS=',' read -ra selected_modules <<< "$selected_kernel_modules"
  for module in "${selected_modules[@]}"; do
    status=$(selected_kernel_module_status "$kernel_target" "/boot/config-$kernel_target" "$kernel_target_root" "$kernel_target_sys" "$module")
    observations+=("$module:$status")
  done
  printf 'kernel_release=%s\nkernel_scope=%s\nkernel_modules=%s\n' "$kernel_target" "$kernel_target_scope" "${observations[*]}"
}

# Check the selected running-kernel artifacts after installing its provider.
# A package status or a filename alone does not establish runtime readiness.
# Kernel capability/load checks still run in the calling STL operation.
verify_kernel_extra_modules_for() {
  local kernel=$1 config=$2 module_root=$3 sys_root=$4 module symbol filename resolved
  local -a selected_modules=()
  IFS=',' read -ra selected_modules <<< "$selected_kernel_modules"
  for module in "${selected_modules[@]}"; do
    symbol=$(selected_module_config "$module") || return 1
    grep -Fxq "$symbol=m" "$config" || continue
    [[ -n $sys_root && -d $sys_root/$module ]] && continue
    if [[ $module == tun ]]; then
      [[ $(selected_kernel_module_status "$kernel" "$config" "$module_root" "$sys_root" "$module") == installed_artifact ]] || return 1
      continue
    fi
    command -v modinfo >/dev/null || return 1
    filename=$(modinfo -k "$kernel" -n "$module" 2>/dev/null) || return 1
    [[ $filename == /* ]] || return 1
    resolved=$(realpath -e -- "$filename") || return 1
    [[ $resolved == "$module_root/"* && -f $resolved && -r $resolved ]] || return 1
  done
}

# Use the same positive artifact states as the machine and guided callers.
# A successful package command, or a readable .ko filename, is not proof.
verify_selected_tun_artifact() {
  [[ $selected_kernel_modules == tun ]] || return 0
  case "$(selected_kernel_module_status "$kernel_target" "/boot/config-$kernel_target" "$kernel_target_root" "$kernel_target_sys" tun)" in
    loaded|builtin|installed_artifact) return 0 ;;
    *) return 1 ;;
  esac
}

verify_kernel_extra_modules() {
  local prior_target=$kernel_target prior_scope=$kernel_target_scope
  resolve_selected_kernel_target
  [[ $kernel_target == "$prior_target" && $kernel_target_scope == "$prior_scope" &&
     -n $kernel_target_root && -r /boot/config-$kernel_target ]] || return 1
  verify_kernel_extra_modules_for "$kernel_target" "/boot/config-$kernel_target" "$kernel_target_root" "$kernel_target_sys"
}

package_installed() {
  local result
  result=$(dpkg-query -W -f='${Status}' -- "$1" 2>/dev/null) || return 1
  [[ $result == 'install ok installed' ]]
}

# The distro package NAME is a delivery mechanism, not the runtime contract.
# An existing usable tool installed through another package or root-owned
# local installation should not trigger APT. The selected Engine/backend
# separately rechecks real kernel, packet and service readiness.
prerequisite_tool_usable() {
  local executable=$1 candidate resolved current uid mode
  shift
  # This is the normal privileged runtime search path, not a caller PATH.
  candidate=$(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin command -v -- "$executable") || return 1
  [[ $candidate == /* ]] || return 1
  resolved=$(realpath -e -- "$candidate") || return 1
  [[ -f $resolved && -x $resolved ]] || return 1
  if [[ $EUID == 0 ]]; then
    # Both the discovered executable's directory and the resolved target
    # chain must be root-controlled (including /usr/local alternatives).
    local start
    for start in "$resolved" "$(dirname -- "$candidate")"; do
      current=$(realpath -e -- "$start") || return 1
      while :; do
        uid=$(stat -c %u -- "$current") || return 1
        mode=$(stat -c %a -- "$current") || return 1
        [[ $uid == 0 && $mode =~ ^[0-7]{3,4}$ ]] || return 1
        (( (8#$mode & 8#022) == 0 )) || return 1
        [[ $current == / ]] && break
        current=$(dirname -- "$current")
      done
    done
  fi
  # Execute the verified DISCOVERED entrypoint, not its canonical target.
  # Debian/Ubuntu multi-call programs (iptables/ip6tables -> xtables-nft-multi)
  # dispatch on argv[0]; running the resolved file name breaks a healthy tool.
  # Root-controlled path checks above still apply to the resolved target.
  timeout -k 1 5 "$candidate" "$@" >/dev/null 2>&1
}

prerequisite_satisfied() {
  local pkg=$1
  # A nominally installed distro package is NOT enough when its required
  # command is broken, absent or cannot perform a read-only compatibility
  # probe. Check these same capabilities for both distro and alternate tools.
  case "$pkg" in
    # Only binary availability belongs to PREPARE. Live netlink inventory
    # requires host/network permissions and is verified by the selected Engine.
    iproute2) prerequisite_tool_usable ip -V ;;
    iptables) prerequisite_tool_usable iptables -V && prerequisite_tool_usable ip6tables -V ;;
    kmod) prerequisite_tool_usable modprobe --version && prerequisite_tool_usable modinfo --version ;;
    wireguard-tools) prerequisite_tool_usable wg --version ;;
    nftables) prerequisite_tool_usable nft --version ;;
    # These three are vendor-package eligibility only. Actual IPsec daemon,
    # service and cryptographic plugin admission remains separately verified.
    charon-systemd|strongswan-swanctl|libstrongswan-standard-plugins)
      package_installed "$pkg" ;;
    linux-modules-extra-*)
      [[ $os_id == ubuntu && $kernel_modules_supplied == 1 && -n $kernel_target && $pkg == "linux-modules-extra-$kernel_target" ]] &&
        package_installed "$pkg" ;;
    *) return 1 ;;
  esac
}

# Accept a distribution-authenticated Release with at least one valid signature
# from the installed official archive keyring. gpgv can return 2 for another
# co-signer absent from that keyring (as on Debian 12 in Nov 2026). Do not
# treat missing-key signers as trusted, or tolerate an invalid known signature.
# This parser takes ONLY gpgv --status-fd output, never APT human text.
apt_archive_signature_status_valid() {
  local rc=$1 status_file=$2
  [[ $rc =~ ^[0-9]+$ && -f $status_file ]] || return 1
  LC_ALL=C awk -v rc="$rc" '
    $1 == "[GNUPG:]" && $2 == "VALIDSIG" { valid++ }
    $1 == "[GNUPG:]" && $2 == "NO_PUBKEY" { no_key[$3] = 1 }
    $1 == "[GNUPG:]" && $2 == "ERRSIG" {
      if ($8 == 9) missing_error[$3] = 1
      else invalid = 1
    }
    $1 == "[GNUPG:]" && $2 ~ /^(BADSIG|REVKEYSIG|EXPKEYSIG|EXPSIG|KEYREVOKED|KEYEXPIRED|SIGEXPIRED|NODATA|FAILURE|ERROR)$/ { invalid = 1 }
    END {
      missing = 0
      for (key in missing_error) {
        if (!(key in no_key)) invalid = 1
        else missing++
      }
      if (rc != 0 && (rc != 2 || missing == 0)) invalid = 1
      exit !(valid > 0 && invalid == 0)
    }
  ' "$status_file"
}

# Select a native verifier before checking any archive; absence of one
# implementation is not an unsupported distribution. Keep the existing gpgv
# status contract when it is available. Debian 13's APT uses sqv, whose
# documented success status establishes a valid signature from the supplied
# keyring. Never try a different verifier after a signature failure.
apt_archive_verifier() {
  local help
  if command -v gpgv >/dev/null && gpgv --version >/dev/null 2>&1; then
    printf '%s\n' gpgv
  elif command -v sqv >/dev/null && help=$(LC_ALL=C sqv --help 2>/dev/null) &&
       [[ $help == *--cleartext* && $help == *--output* && $help == *--keyring* ]]; then
    printf '%s\n' sqv
  else
    return 1
  fi
}

apt_sqv_archive_diagnostics_valid() {
  # sqv reports its positive signer threshold through the exit status, but
  # its diagnostics also distinguish known-invalid co-signatures. Treat
  # concrete negative evidence as failure; informational messages are not
  # an additional authorization criterion.
  LC_ALL=C awk '
    /^(Malformed signature:|Signature is malformed:|Verifying signature:)/ { invalid = 1 }
    /^Signing key on .* is (not bound|bad):/ { invalid = 1 }
    /^Signature by .* was created (before|after) the --not-(before|after) date[.]$/ { invalid = 1 }
    END { exit invalid }
  ' "$1"
}

apt_verify_archive_signature() {
  local verifier=$1 anchor=$2 release=$3 origin=$4
  local status_file gpgv_rc=0 output_dir rc=0
  case "$verifier" in
    gpgv)
      status_file=$(mktemp /tmp/stl-archive-gpgv.XXXXXXXX) || return 1
      gpgv --quiet --status-fd 3 --keyring "$anchor" "$release" 3> "$status_file" ||
        gpgv_rc=$?
      apt_archive_signature_status_valid "$gpgv_rc" "$status_file" || rc=1
      rm -f -- "$status_file"
      (( rc == 0 )) && grep -qx "Origin: $origin" "$release"
      ;;
    sqv)
      # sqv writes authenticated cleartext to a new file, and returns success
      # only when its native cryptographic policy accepts the required signer.
      # Use a private, operation-local directory, not an existing output file.
      output_dir=$(mktemp -d /tmp/stl-archive-sqv.XXXXXXXX) || return 1
      # The native verifier can accept a valid co-signer alongside an
      # invalid one. Preserve the existing archive-signature contract:
      # reject known-invalid co-signers, not unrelated advisory output.
      # Forward all diagnostics.
      LC_ALL=C sqv --keyring "$anchor" --cleartext --output "$output_dir/release" "$release" \
        > /dev/null 2> "$output_dir/diagnostics" || rc=1
      cat -- "$output_dir/diagnostics" >&2 || rc=1
      if (( rc == 0 )); then
        apt_sqv_archive_diagnostics_valid "$output_dir/diagnostics" &&
          grep -qx "Origin: $origin" "$output_dir/release" || rc=1
      fi
      rm -f -- "$output_dir/release" "$output_dir/diagnostics"
      rmdir -- "$output_dir" || return 1
      (( rc == 0 ))
      ;;
    *) return 1 ;;
  esac
}

# Native APT source/index inventory; Sourcesentry is optional metadata
# for the selected-source refresh optimization, not a trust prerequisite.
apt_collect_index_targets() {
  # The caller supplies operation-local associative maps using Bash's
  # dynamic function scope (as with the existing selected plan).
  local index_targets row description filename component architecture target identifier release suffix index_file source_entry
  # indextargets reports the exact local Packages indices APT associates
  # with the configured sources. Match its Description to apt-cache policy's
  # per-version source line; never accept a matching label alone.
  index_targets=$(LC_ALL=C apt-get "$@" indextargets) || return 1
  description= filename= component= architecture= target= identifier= source_entry=
  while IFS= read -r row || [[ -n $row ]]; do
    if [[ -n $row ]]; then
      case "$row" in
        'Description: '*) description=${row#Description: } ;;
        'Filename: '*) filename=${row#Filename: } ;;
        'Component: '*) component=${row#Component: } ;;
        'Architecture: '*) architecture=${row#Architecture: } ;;
        'Target-Of: '*) target=${row#Target-Of: } ;;
        'Identifier: '*) identifier=${row#Identifier: } ;;
        'Sourcesentry: '*) source_entry=${row#Sourcesentry: } ;;
      esac
      continue
    fi
    if [[ $target == deb && $identifier == Packages && -n $description && -n $filename &&
          -n $component && -n $architecture ]]; then
      suffix="_${component}_binary-${architecture}_Packages"
      # Debian reports logical filenames; Ubuntu may report compressed .lz4
      # package-index paths from apt-get indextargets. Strip known APT formats.
      index_file=$filename
      case "$index_file" in
        *.lz4|*.xz|*.gz|*.zst|*.bz2) index_file="${index_file%.*}" ;;
      esac
      # Skip NONSELECTED index targets that have no signed release mapping.
      # The selected candidate below always fails if its mapping is absent.
      if [[ $index_file != /var/lib/apt/lists/* || $index_file != *"$suffix" ]]; then
        description= filename= component= architecture= target= identifier= source_entry=
        continue
      fi
      release="${index_file%"$suffix"}_InRelease"
      # The mapped InRelease must be local and immutable by non-root users;
      # its actual cryptographic signer is checked only if selected by APT.
      if [[ -n ${index_map[$description]+present} ]]; then
        # Preserve conflicts but reject them only for selected candidates.
        [[ ${index_map[$description]} == "$release" ]] || ambiguous_map["$description"]=1
        [[ ${entry_map[$description]} == "$source_entry" ]] || entry_map["$description"]=
      else
        index_map["$description"]=$release
        entry_map["$description"]=$source_entry
      fi
    fi
    description= filename= component= architecture= target= identifier= source_entry=
  done <<< "$index_targets"$'\n'
}

# Verify the source of each SELECTED candidate, not merely its APT-trusted
# Release Origin/Label. A third-party source may sign its own Release metadata
# with a trusted key and claim "Ubuntu" or "Debian". The signed InRelease that
# backs the precise candidate Packages index must instead verify against the
# distribution's installed archive-keyring trust anchor. This does not edit
# source lists, add keys or relax APT's own signature/hash verification.
apt_verify_distro_candidates() {
  local anchor keyring_package release pkg_version pkg version policy_line selected=0
  local source candidate=0 matches policy verifier origin source_entry source_file
  local -A index_map=() release_verified=() entry_map=() ambiguous_map=() selected_files=() selected_entries=()
  apt_selected_source_files=()
  apt_selected_source_entries=()
  apt_selected_index_source_rows=()
  apt_selected_index_rows=()
  apt_source_scope_available=1
  apt_candidate_index_digest=
  if [[ $os_id == ubuntu ]]; then
    anchor=/usr/share/keyrings/ubuntu-archive-keyring.gpg
    keyring_package=ubuntu-keyring
    origin=Ubuntu
  else
    anchor=/usr/share/keyrings/debian-archive-keyring.gpg
    keyring_package=debian-archive-keyring
    origin=Debian
  fi
  [[ -r $anchor && -f $anchor && $(stat -Lc %u "$anchor") == 0 ]] ||
    fail 'official distribution archive signing keyring unavailable'
  [[ $(dpkg-query -S "$anchor" 2>/dev/null) == "$keyring_package: "* ]] ||
    fail 'official archive keyring package ownership unverified'
  package_installed "$keyring_package" || fail 'distribution archive keyring package not fully installed'
  verifier=$(apt_archive_verifier) || fail 'cannot verify distribution archive signatures; no usable distro archive verifier (gpgv or sqv) is available. Restore the distribution-supported verifier using authenticated APT or verified offline media, then retry.'
  apt_collect_index_targets ||
    fail 'APT index-to-release inventory could not be inspected'
  [[ ${#index_map[@]} -gt 0 ]] || fail 'no APT package index mapping available'
  for pkg_version in "${planned[@]}"; do
    pkg=${pkg_version%%=*}
    version=${pkg_version#*=}
    selected=0
    candidate=0
    matches=0
    policy=$(LC_ALL=C apt-cache policy -- "$pkg") ||
      fail 'APT candidate-to-index policy could not be read'
    while IFS= read -r policy_line; do
      if [[ $policy_line == '  Candidate: '* ]]; then
        [[ ${policy_line#  Candidate: } == "$version" ]] ||
          fail 'APT preferred candidate differs from the consented version'
        candidate=1
      # APT may append its informational phased-update percentage to a
      # version row. Keep the exact selected version and all source/signature
      # checks; this is not permission to select a different version.
      elif [[ $policy_line =~ ^[[:space:]]+(\*\*\*[[:space:]]+)?([^[:space:]]+)[[:space:]]+-?[0-9]+([[:space:]]+\(phased[[:space:]]+(100|[0-9]{1,2})%\))?$ ]]; then
        [[ ${BASH_REMATCH[2]} == "$version" ]] && selected=1 || selected=0
      elif [[ $selected == 1 && $policy_line =~ ^[[:space:]]+[0-9]+[[:space:]]+(.+[[:space:]]Packages)$ ]]; then
        source=${BASH_REMATCH[1]}
        [[ -n ${index_map[$source]+present} ]] ||
          fail 'APT candidate includes a non-distribution package source'
        [[ -z ${ambiguous_map[$source]+present} ]] ||
          fail 'APT candidate source maps to ambiguous release identities'
        release=${index_map[$source]}
        apt_selected_index_rows+=("$source"$'\t'"$release")
        source_entry=${entry_map[$source]}
        source_file=${source_entry%:*}
        # Optional scope discovery. Unsupported metadata or layout leaves
        # the existing authenticated complete-refresh path available.
        if [[ $source_entry =~ ^/etc/apt/(sources[.]list|sources[.]list[.]d/[A-Za-z0-9_.-]+[.](list|sources)):[1-9][0-9]*$ ]]; then
          apt_selected_index_source_rows+=("$source"$'\t'"$source_entry")
          if [[ -z ${selected_files[$source_file]+present} ]]; then
            selected_files["$source_file"]=1
            apt_selected_source_files+=("$source_file")
          fi
          if [[ -z ${selected_entries[$source_entry]+present} ]]; then
            selected_entries["$source_entry"]=1
            apt_selected_source_entries+=("$source_entry")
          fi
        else
          apt_source_scope_available=0
        fi
        if [[ -z ${release_verified[$release]+present} ]]; then
          [[ -f $release && ! -L $release && $(stat -c %u "$release") == 0 ]] ||
            fail 'APT candidate InRelease is missing or untrusted'
          # Trust only the native verifier's result against the explicit
          # distribution keyring, not a claimed Origin/Label. The authenticated
          # Release must also identify this distribution.
          apt_verify_archive_signature "$verifier" "$anchor" "$release" "$origin" ||
            fail 'APT candidate InRelease has no valid distribution archive signature or contains an invalid signature or mismatched distribution metadata'
          release_verified["$release"]=1
        fi
        ((matches+=1))
      fi
    done <<< "$policy"
    [[ $candidate == 1 && $matches -gt 0 ]] ||
      fail 'APT candidate package version has no verified distribution index'
  done
  # Bind the optimization to exact selected indexes, not just versions.
  if apt_candidate_index_digest=$(printf '%s\0' "${apt_selected_index_rows[@]}" | LC_ALL=C sort -zu | sha256sum); then
    apt_candidate_index_digest=${apt_candidate_index_digest%% *}
  else
    apt_source_scope_available=0
  fi
}

# Read-only APT resolver: give the operator the complete install/dependency
# set BEFORE consent, and forbid upgrades, removals or unresolved candidates.
# APT signature checks remain mandatory at execution; never allow insecure,
# unauthenticated or trusted=yes repository shortcuts.
apt_safety=(-o APT::Get::AllowUnauthenticated=false
            -o Acquire::AllowInsecureRepositories=false
            -o Acquire::AllowDowngradeToInsecureRepositories=false
            -o APT::Get::AllowRemoveEssential=false
            -o APT::Get::AllowChangeHeldPackages=false)
# APT's DPkg::Lock::Timeout does not cover the package-index lists lock on
# supported Debian/Ubuntu releases. Retry a positively classified lists
# lock failure or a proven transient mirror synchronization mismatch before
# any package transaction. Every retry is a fresh strict authenticated
# refresh; never accept a failed index, ignore a trust error or use stale
# metadata as a substitute for successful refresh.
# Forward every APT refresh byte live through tee; inspect only small,
# fixed-size lines for the specific retryable refresh conditions. A lengthy
# or unfamiliar line can NEVER authorize another attempt.
apt_update_retryable_stream() {
  local LC_ALL=C
  local chunk lock_seen=0 unrelated=0 mirror_seen=0 mirror_error=0 unreachable_seen=0 unreachable_error=0
  # APT output is a stream, not a command-substitution buffer. Read at
  # most 2048 characters at a time and write each fragment immediately,
  # preserving even long/unknown lines while never retrying on them.
  while :; do
    chunk=
    if IFS= read -r -n 2048 chunk; then
      if (( ${#chunk} >= 2048 )); then
        printf '%s' "$chunk" >&2 || return 2
        unrelated=1
        mirror_error=1
        unreachable_error=1
        continue
      fi
      printf '%s\n' "$chunk" >&2 || return 2
      case "$chunk" in
        'E: Could not get lock /var/lib/apt/lists/lock'*) lock_seen=1 ;;
        'E: Unable to lock directory /var/lib/apt/lists/' | \
        'N: Be aware that removing the lock file is not a solution and may break your system.' | \
        'Reading package lists...' | 'Reading package lists... Done' | '') ;;
        *) unrelated=1 ;;
      esac
      # This diagnosis only authorizes another strict update, never use of
      # the failed index. Recognize the native final APT error rather than
      # treating every download failure or hash mismatch as transient.
      case "$chunk" in
        'E: Failed to fetch '*"File has unexpected size "*'Mirror sync in progress?'*)
          mirror_seen=1 ;;
        'E: Some index files failed to download. They have been ignored, or old ones used instead.') ;;
        E:*|W:*) mirror_error=1 ;;
      esac
      # A native transport failure can leave usable signed indexes from
      # other sources. This classification permits ONLY a later strict,
      # independently verified selected-source refresh during initial
      # installation. Unknown errors, trust warnings and incomplete
      # diagnostics never qualify; failed indexes never authorize install.
      case "$chunk" in
        'E: Failed to fetch '*"  Could not connect to "*'Connection refused'*| \
        'E: Failed to fetch '*"  Could not connect to "*'Connection timed out'*| \
        'E: Failed to fetch '*"  Unable to connect to "*| \
        'E: Failed to fetch '*"  Temporary failure resolving "*| \
        'E: Failed to fetch '*"  Could not resolve "*| \
        'E: Failed to fetch '*"  Connection timed out"*)
          unreachable_seen=1 ;;
        'E: Some index files failed to download. They have been ignored, or old ones used instead.') ;;
        E:*|W:*) unreachable_error=1 ;;
      esac
    else
      [[ -z $chunk ]] && break
      # EOF without a newline: preserve bytes, but never classify as a
      # safe lists-lock-only failure because the diagnostic is incomplete.
      printf '%s' "$chunk" >&2 || return 2
      unrelated=1
      mirror_error=1
      unreachable_error=1
      break
    fi
  done
  if (( lock_seen == 1 && unrelated == 0 )); then return 0; fi
  if (( mirror_seen == 1 && mirror_error == 0 && lock_seen == 0 )); then return 3; fi
  if (( unreachable_seen == 1 && unreachable_error == 0 && lock_seen == 0 )); then return 4; fi
  return 1
}

apt_update_indexes() {
  local attempt mirror_retried=0 initial_recovery=0
  local -a outcomes=()
  if [[ ${1:-} == --initial-source-recovery ]]; then
    initial_recovery=1
    shift
  fi
  # No command substitution: APT progress and failure evidence must not
  # accumulate in unbounded shell memory or wait for the process to finish.
  # A single bounded-line consumer forwards every fragment directly to
  # the operator and classifies only a proven retryable failure.
  # No async tee subprocess or unbounded replay buffer is involved.
  for ((attempt=1; attempt<=12; attempt++)); do
    if LC_ALL=C DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none \
       apt-get "${apt_safety[@]}" "$@" -o Acquire::Retries=2 \
         -o APT::Update::Error-Mode=any update 2>&1 |
       apt_update_retryable_stream; then
      outcomes=("${PIPESTATUS[@]}")
    else
      outcomes=("${PIPESTATUS[@]}")
    fi
    if (( ${#outcomes[@]} != 2 || outcomes[1] == 2 || outcomes[1] > 4 )); then
      fail 'APT_INDEX_REFRESH diagnostics could not be streamed completely; no retry or package install attempted.'
    fi
    if (( outcomes[0] == 0 )); then
      return 0
    fi
    if (( outcomes[0] == 100 && outcomes[1] == 3 && mirror_retried == 0 && attempt < 12 )); then
      mirror_retried=1
      printf 'stl installer [INFO]: APT reported a mirror index synchronization mismatch; retrying the complete authenticated index refresh once.\n' >&2
      sleep 5
      continue
    fi
    if (( outcomes[0] == 100 && outcomes[1] == 4 && initial_recovery == 1 )); then
      printf '[INFO] Initial APT refresh reported an unreachable source; checking whether a complete selected plan can be independently refreshed and authenticated. No package install attempted.\n' >&2
      return 44
    fi
    if (( outcomes[0] != 100 || outcomes[1] != 0 )); then
      fail "APT_INDEX_REFRESH failed; missing selected packages: ${missing[*]}; apt_get_exit=${outcomes[0]}. No package install attempted. Inspect the APT output and signature trust. If current repositories are unreachable, manually select an accessible official signed Debian/Ubuntu mirror (including a suitable Iranian/regional mirror), update your APT configuration yourself, then rerun. STL will not edit repositories or disable signatures."
    fi
    if (( attempt == 12 )); then
      fail 'APT lists lock remained busy after bounded waiting; let the other apt-get finish, then rerun this operation. Do not delete APT lock files or kill package-manager processes.'
    fi
    printf 'stl installer [INFO]: Another APT process holds the lists lock; waiting 5 seconds before retry %d/12.\n' "$((attempt+1))" >&2
    sleep 5
  done
}

# Stream all APT diagnostics immediately. Capture ONLY the real install/removal
# facts, never progress, dependency explanations or other verbose diagnostics.
# This makes the machine plan scale with actual selected dependencies instead
# of imposing an arbitrary cap on otherwise harmless apt-get -s output.
apt_plan_capture_selected() {
  local capture=$1 line ended=0
  : > "$capture" || return 1
  while :; do
    line=
    if IFS= read -r line; then
      ended=1
    elif [[ -n $line ]]; then
      ended=0
    else
      break
    fi
    # Preserve the exact visible bytes, including a final unterminated line.
    printf '%s' "$line" >&2 || return 2
    if (( ended )); then printf '\n' >&2 || return 2; fi
    case "$line" in
      Inst\ *|Remv\ *|Purg\ *)
        printf '%s' "$line" >> "$capture" || return 1
        if (( ended )); then printf '\n' >> "$capture" || return 1; fi ;;
    esac
    (( ended )) || break
  done
}


apt_resolve_plan() {
  local text line pkg version requested found
  local -a planned=()
  local -A seen_plan=()
  apt_plan=
  apt_plan_sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  (( ${#missing[@]} > 0 )) || return 0
  apt_sources_must_be_authenticated
  local capture
  local -a outcomes=()
  capture=$(/usr/bin/mktemp /tmp/stl-apt-plan.XXXXXXXX) ||
    fail 'APT_DEPENDENCY_PLAN cannot create private simulation plan capture; no packages changed.'
  # Stream complete stdout/stderr while retaining only APT's install/removal
  # facts. Verbose diagnostic text is not part of the authorization plan.
  # A failed simulation is never an accepted plan.
  if LC_ALL=C apt-get -s -o Debug::NoLocking=1 "${apt_safety[@]}" \
       install --no-install-recommends -- "${missing[@]}" |
     apt_plan_capture_selected "$capture"; then
    outcomes=("${PIPESTATUS[@]}")
  else
    outcomes=("${PIPESTATUS[@]}")
  fi
  if (( ${#outcomes[@]} != 2 || outcomes[0] != 0 )); then
    /bin/rm -f -- "$capture"
    fail "APT_DEPENDENCY_PLAN failed; missing selected packages: ${missing[*]}; apt_get_exit=${outcomes[0]}. No packages changed. Inspect the complete APT simulation diagnostics above and signed configured repositories before retrying."
  fi
  if (( outcomes[1] == 2 )); then
    /bin/rm -f -- "$capture"
    fail 'APT_DEPENDENCY_PLAN could not stream complete diagnostics to the operator; no packages changed.'
  fi
  if (( outcomes[1] != 0 )); then
    /bin/rm -f -- "$capture"
    fail 'APT_DEPENDENCY_PLAN could not capture all install/removal facts; no packages changed.'
  fi
  text=$(< "$capture")
  /bin/rm -f -- "$capture"
  while IFS= read -r line; do
    case "$line" in
      Remv\ *|Purg\ *) fail 'APT plan would remove packages; no changes allowed' ;;
      Inst\ *)
        [[ $line =~ ^Inst[[:space:]]+([a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?)[[:space:]] ]] ||
          fail 'APT returned an unrecognized install identity'
        pkg=${BASH_REMATCH[1]}
        [[ $line =~ \(([0-9][A-Za-z0-9:.+~_-]*)[[:space:]] ]] ||
          fail 'APT returned an unrecognized candidate version'
        version=${BASH_REMATCH[1]}
        # All selected dependencies must come from a signed official distro
        # index, not an APT-trusted third-party source claiming the same label.
        case "$line" in
          *" Debian:"*|*" Debian-Security:"*|*" Ubuntu:"*) ;;
          *) fail 'APT selected a dependency outside the distribution archive; no changes allowed' ;;
        esac
        if package_installed "$pkg"; then
          fail 'APT plan would upgrade an installed package; review separately'
        fi
        [[ -z ${seen_plan[$pkg]+present} ]] || fail 'APT plan includes duplicate package identity'
        seen_plan["$pkg"]=1
        planned+=("$pkg=$version")
        ;;
    esac
  done <<< "$text"
  for requested in "${missing[@]}"; do
    found=0
    for pkg in "${planned[@]}"; do
      [[ $pkg != "$requested="* ]] || found=1
    done
    [[ $found == 1 ]] || fail 'APT plan omitted a required selected package'
  done
  apt_plan="${planned[*]}"
  [[ -n $apt_plan ]] || fail 'APT could not produce a complete install plan'
  apt_plan_sha256=$(printf '%s' "$apt_plan" | sha256sum) ||
    fail 'APT plan digest could not be calculated'
  apt_plan_sha256=${apt_plan_sha256%% *}
  [[ $apt_plan_sha256 =~ ^[a-f0-9]{64}$ ]] ||
    fail 'APT plan digest is invalid'
  apt_verify_distro_candidates
}

# Source-file metadata is optional. When it cannot be established, retain
# the original authenticated complete-refresh workflow.
apt_selected_sources_digest() {
  local snapshot=${1:-} file actual mode hash
  local -a hashes=()
  [[ ${apt_source_scope_available:-0} == 1 && ${#apt_selected_source_files[@]} -gt 0 ]] || return 1
  for file in "${apt_selected_source_files[@]}"; do
    actual=$file
    if [[ -n $snapshot ]]; then
      if [[ $file == /etc/apt/sources.list ]]; then
        actual=$snapshot/sources.list
      else
        actual=$snapshot/parts/${file##*/}
      fi
    fi
    [[ -f $actual && ! -L $actual && -r $actual && $(stat -c %u -- "$actual") == 0 ]] || return 1
    mode=$(stat -c %a -- "$actual") || return 1
    [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) || return 1
    hash=$(sha256sum -- "$actual") || return 1
    hash=${hash%% *}
    [[ $hash =~ ^[0-9a-f]{64}$ ]] || return 1
    hashes+=("$file"$'\t'"$hash")
  done
  # The association is from the original native inventory. Snapshot paths
  # are normalized by the separate whole-file scope proof below.
  printf '%s\0' "${hashes[@]}" "${apt_selected_index_source_rows[@]}" | LC_ALL=C sort -zu | sha256sum | cut -d' ' -f1
}

# APT identifies a one-line .list entry by its physical line number and
# a deb822 .sources entry by its (non-comment) paragraph number. Preserve
# complete records, including options and multiline Signed-By values.
# Unknown syntax/positions only disable record selection; the caller can
# still use complete selected source files. Never rewrite the original.
apt_copy_selected_source_records() {
  local input=$1 output=$2 format=$3
  shift 3
  (( $# > 0 )) || return 1
  local positions="$*"
  LC_ALL=C awk -v positions="$positions" -v format="$format" '
    BEGIN {
      if (format != "list" && format != "deb822") exit 1
      n=split(positions, ids, " ")
      for (i=1;i<=n;i++) {
        if (ids[i] !~ /^[1-9][0-9]*$/) { invalid=1; exit 1 }
        wanted[ids[i]]=1
      }
    }
    function emit_paragraph() {
      if (content) {
        record++
        if (record in wanted) {
          if (emitted++) printf "\n"
          printf "%s", paragraph
          seen[record]=1
        }
      }
      content=0
      paragraph=""
    }
    format=="list" {
      if (NR in wanted) {
        if ($0 !~ /^[ \t]*deb[ \t]+/) { invalid=1; exit 1 }
        print
        seen[NR]=1
      }
      next
    }
    # A real empty line (including CRLF) ends a deb822 paragraph.
    # Whitespace-only continuations are ambiguous across parsers; do
    # not reinterpret them. Inline PGP keys use an indented dot.
    /^\r?$/ { emit_paragraph(); next }
    /^[ \t]+\r?$/ { invalid=1; exit 1 }
    {
      paragraph=paragraph $0 "\n"
      if ($0 !~ /^#/) content=1
    }
    END {
      if (invalid) exit 1
      if (format=="deb822") emit_paragraph()
      for (id in wanted) if (!(id in seen)) exit 1
    }
  ' "$input" > "$output"
}

# Copy only native-identified source records from the protected snapshot.
# Do not split multiple suites/URIs/components inside a deb822 paragraph.
apt_create_source_record_scope() {
  local original=$1 scoped=$2 file src dst format entry
  local -a positions=()
  local -A all_entries=()
  [[ ${#apt_selected_source_entries[@]} -gt 0 ]] || return 1
  mkdir -m 0700 -- "$scoped" "$scoped/parts" || return 1
  : > "$scoped/sources.list" || return 1
  for entry in "${apt_selected_source_entries[@]}"; do
    all_entries["$entry"]=1
  done
  for file in "${apt_selected_source_files[@]}"; do
    if [[ $file == /etc/apt/sources.list ]]; then
      src=$original/sources.list
      dst=$scoped/sources.list
      format=list
    else
      src=$original/parts/${file##*/}
      dst=$scoped/parts/${file##*/}
      case "$file" in *.sources) format=deb822 ;; *) format=list ;; esac
    fi
    positions=()
    for entry in "${!all_entries[@]}"; do
      [[ ${entry%:*} != "$file" ]] || positions+=("${entry##*:}")
    done
    apt_copy_selected_source_records "$src" "$dst" "$format" "${positions[@]}" || return 1
  done
}

# Skip the optional narrowed refresh when it would be the exact original
# source configuration. No extra tool or package dependency.
apt_record_scope_differs() {
  local original=$1 scoped=$2 file relative
  for file in "${apt_selected_source_files[@]}"; do
    if [[ $file == /etc/apt/sources.list ]]; then
      relative=sources.list
    else
      relative=parts/${file##*/}
    fi
    cmp -s -- "$original/$relative" "$scoped/$relative" || return 0
  done
  return 1
}

# Native APT must independently identify every selected signed index in
# the candidate temporary scope. Reinitialize the maps for each attempt.
apt_scope_covers_selected_indexes() {
  local original=$1 row description release source_entry relative expected
  shift
  local -A index_map=() entry_map=() ambiguous_map=()
  apt_collect_index_targets "$@" || return 1
  for row in "${apt_selected_index_rows[@]}"; do
    description=${row%$'\t'*}
    release=${row##*$'\t'}
    [[ -n ${index_map[$description]+present} &&
       -z ${ambiguous_map[$description]+present} &&
       ${index_map[$description]} == "$release" ]] || return 1
  done
  if [[ -n $original ]]; then
    for row in "${apt_selected_index_source_rows[@]}"; do
      description=${row%$'\t'*}
      source_entry=${row##*$'\t'}
      if [[ $source_entry == /etc/apt/sources.list:* ]]; then
        relative=sources.list:${source_entry##*:}
      else
        relative=parts/${source_entry##*/}
      fi
      expected=$original/$relative
      [[ ${entry_map[$description]:-} == "$expected" ]] || return 1
    done
  fi
}

# Refresh a verified plan with native APT. Record filtering is an optional
# refinement of the already qualified whole-file scope. Before dispatch,
# validate the exact full source snapshot, copied records, and native
# selected index coverage. Keep native locks and unrelated cached lists.
# Return 42 only when no safe useful scope can be established BEFORE
# refresh; never turn a real selected-source refresh failure into success.
apt_refresh_selected_source_files() {
  (
    local expected_sources=$1 config file other=0 dir original scoped dest
    local -a options=() record_options=() common_options=(
      -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=
      -o APT::Get::List-Cleanup=false
    )
    local -A chosen=()
    config=$(LC_ALL=C apt-config shell STL_LIST Dir::Etc::sourcelist/f STL_PARTS Dir::Etc::sourceparts/d STL_LISTS Dir::State::lists/d) || exit 42
    # Compare native configuration as data, never execute it.
    [[ $config == $'STL_LIST=\x27/etc/apt/sources.list\x27\nSTL_PARTS=\x27/etc/apt/sources.list.d/\x27\nSTL_LISTS=\x27/var/lib/apt/lists/\x27' ]] || exit 42
    for file in "${apt_selected_source_files[@]}"; do chosen["$file"]=1; done
    for file in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
      [[ -f $file ]] || continue
      [[ -n ${chosen[$file]+present} ]] || other=1
    done
    dir=$(/usr/bin/mktemp -d /tmp/stl-apt-sources.XXXXXXXX) || exit 42
    trap 'rm -rf -- "$dir"' EXIT
    original=$dir/original
    scoped=$dir/records
    mkdir -m 0700 -- "$original" "$original/parts" || exit 42
    : > "$original/sources.list" || exit 42
    for file in "${apt_selected_source_files[@]}"; do
      if [[ $file == /etc/apt/sources.list ]]; then
        dest=$original/sources.list
      else
        dest=$original/parts/${file##*/}
      fi
      cp -- "$file" "$dest" && cmp -s -- "$file" "$dest" || exit 42
    done
    [[ $(apt_selected_sources_digest "$original") == "$expected_sources" ]] || exit 42
    apt_sources_must_be_authenticated "$original/sources.list" "$original/parts/"*.list "$original/parts/"*.sources
    [[ $(apt_selected_sources_digest) == "$expected_sources" ]] || exit 42
    options=(-o "Dir::Etc::sourcelist=$original/sources.list"
             -o "Dir::Etc::sourceparts=$original/parts"
             "${common_options[@]}")
    record_options=(-o "Dir::Etc::sourcelist=$scoped/sources.list"
                    -o "Dir::Etc::sourceparts=$scoped/parts"
                    "${common_options[@]}")
    if apt_scope_covers_selected_indexes "$original" "${options[@]}" &&
       apt_create_source_record_scope "$original" "$scoped" &&
       { (( other == 1 )) || apt_record_scope_differs "$original" "$scoped"; } &&
       apt_scope_covers_selected_indexes "" "${record_options[@]}"; then
      apt_sources_must_be_authenticated "$scoped/sources.list" "$scoped/parts/"*.list "$scoped/parts/"*.sources
      options=("${record_options[@]}")
      printf '[INFO] Refreshing verified selected APT source records without rewriting original sources or requesting cleanup of unrelated cached indexes.\n' >&2
    elif (( other == 1 )) && apt_scope_covers_selected_indexes "" "${options[@]}"; then
      printf '[INFO] Refreshing verified selected APT source files without rewriting sources or requesting cleanup of unrelated cached indexes.\n' >&2
    else
      exit 42
    fi
    [[ $(apt_selected_sources_digest "$original") == "$expected_sources" ]] || exit 42
    [[ $(apt_selected_sources_digest) == "$expected_sources" ]] || exit 42
    apt_update_indexes "${options[@]}"
  )
}

apt_refresh_prepared_plan() {
  local before_plan=$1 before_indices=$apt_candidate_index_digest source_digest rc require_scope=${2:-0}
  if source_digest=$(apt_selected_sources_digest); then
    if apt_refresh_selected_source_files "$source_digest"; then
      # Re-resolve against the complete original configuration. Do not
      # consume an unrefreshed candidate or silently change the plan.
      apt_resolve_plan
      [[ $apt_plan == "$before_plan" ]] ||
        fail 'APT dependency plan changed after index refresh; package install cancelled'
      if [[ $apt_candidate_index_digest == "$before_indices" ]] &&
         [[ $(apt_selected_sources_digest) == "$source_digest" ]]; then
        return 0
      fi
      if (( require_scope )); then
        fail 'APT_INDEX_REFRESH failed; selected source inventory changed after the incomplete initial refresh; no package install attempted.'
      fi
      printf '[INFO] APT selected source inventory changed; performing the complete authenticated refresh.\n' >&2
    else
      rc=$?
      (( rc == 42 )) || exit "$rc"
    fi
  fi
  if (( require_scope )); then
    fail 'APT_INDEX_REFRESH failed; incomplete initial refresh and no independently verified selected source scope; no package install attempted. Inspect configured signed repositories.'
  fi
  apt_update_indexes
  apt_resolve_plan
  [[ $apt_plan == "$before_plan" ]] ||
    fail 'APT dependency plan changed after index refresh; package install cancelled'
}

# Every selected candidate must originate from signed official Debian/Ubuntu
# archives. Reject *active* sources with explicit trust bypass, not old
# commented .list entries or disabled Deb822 stanzas. APT remains responsible
# for validating all other repository syntax; signed candidate checks are
# independently enforced later for the complete dependency plan.
apt_sources_must_be_authenticated() {
  local file format status
  local -a source_files=("$@")
  if (( $# == 0 )); then
    source_files=(/etc/apt/sources.list /etc/apt/sources.list.d/*.list
                  /etc/apt/sources.list.d/*.sources)
  fi
  for file in "${source_files[@]}"; do
    [[ -f $file ]] || continue
    [[ -r $file ]] || fail 'APT source inventory could not be read'
    case "$file" in *.sources) format=deb822 ;; *) format=list ;; esac
    if LC_ALL=C awk -v format="$format" '
      function trim(v) {
        sub(/^[[:space:]]+/, "", v)
        sub(/[[:space:]]+$/, "", v)
        return v
      }
      function record_field(  v) {
        v = tolower(trim(value))
        if (key == "trusted" && v == "yes") trusted = 1
        if (key == "enabled") {
          # Any duplicate/ambiguous Enabled fields fail closed.
          if (seen_enabled) disabled = 0
          else disabled = (v == "no")
          seen_enabled = 1
        }
        key = ""; value = ""
      }
      function end_stanza() {
        record_field()
        if (trusted && !disabled) rejected = 1
        trusted = disabled = seen_enabled = 0
      }
      {
        line = $0
        if (format == "list") {
          # APT treats every # and all remaining text as a comment.
          sub(/#.*/, "", line)
          line = trim(line)
          if (line !~ /^deb(-src)?[[:space:]]+/) next
          sub(/^deb(-src)?[[:space:]]+/, "", line)
          if (substr(line, 1, 1) != "[") next
          closing = index(line, "]")
          if (closing < 2) next
          options = tolower(substr(line, 2, closing - 2))
          if (options ~ /(^|[[:space:]])trusted[[:space:]]*=[[:space:]]*yes([[:space:]]|$)/)
            rejected = 1
          next
        }
        # Deb822 entries end at a blank line; an Enabled: no disables only
        # the stanza containing it. Whole-line comments are ignored.
        if (line ~ /^[[:space:]]*$/) { end_stanza(); next }
        if (line ~ /^[[:space:]]*#/) next
        if (line ~ /^[[:space:]]/ && key != "") {
          value = value " " trim(line)
          next
        }
        record_field()
        if (line ~ /^[[:alnum:]][[:alnum:]-]*[[:space:]]*:/) {
          colon = index(line, ":")
          key = tolower(trim(substr(line, 1, colon - 1)))
          value = trim(substr(line, colon + 1))
        }
      }
      END {
        if (format == "deb822") end_stanza()
        if (rejected) exit 77
      }
    ' "$file"; then
      :
    else
      status=$?
      [[ $status == 77 ]] ||
        fail 'APT source inventory could not be inspected'
      fail 'APT sources explicitly bypass signature verification'
    fi
  done
}

# Reconcile the real system manager's effective UnitPath against a bounded
# distro-supported system-unit path set. Use the SAME inventory before distro
# package hooks, after APT and in read-only interruption diagnosis. An unknown
# manager path (including a SYSTEMD_UNIT_PATH override) is NOT a clean host.
# /lib is retained as the distro usr-merge compatibility spelling.
ipsec_system_unit_paths() {
  local report path allowed matched=0 has_etc=0 has_vendor=0
  local -a effective_paths=()
  local -A seen=()
  ipsec_system_unit_dirs=(
    /etc/systemd/system.control /run/systemd/system.control
    /run/systemd/transient /run/systemd/generator.early
    /etc/systemd/system /etc/systemd/system.attached
    /run/systemd/system /run/systemd/system.attached
    /run/systemd/generator /usr/local/lib/systemd/system
    /lib/systemd/system /usr/lib/systemd/system
    /run/systemd/generator.late
  )
  report=$(systemctl --system --no-pager show -p UnitPath 2>/dev/null) || return 1
  [[ $report == UnitPath=* && $report != *$'\n'* ]] || return 1
  report=${report#UnitPath=}
  [[ -n $report ]] || return 1
  read -r -a effective_paths <<< "$report"
  [[ ${#effective_paths[@]} -gt 0 ]] || return 1
  for path in "${effective_paths[@]}"; do
    [[ $path == /* ]] || return 1
    matched=0
    for allowed in "${ipsec_system_unit_dirs[@]}"; do
      if [[ $path == "$allowed" ]]; then matched=1; break; fi
    done
    [[ $matched == 1 && -z ${seen[$path]+present} ]] || return 1
    seen["$path"]=1
    [[ $path != /etc/systemd/system ]] || has_etc=1
    case "$path" in
      /lib/systemd/system|/usr/lib/systemd/system) has_vendor=1 ;;
    esac
  done
  [[ $has_etc == 1 && $has_vendor == 1 ]] || return 1
  # An unexpected unreadable/non-directory unit path cannot prove absence.
  for path in "${ipsec_system_unit_dirs[@]}"; do
    [[ -e $path || -L $path ]] || continue
    [[ -d $path && -r $path && -x $path ]] || return 1
  done
  return 0
}

# systemd merges drop-ins from a unit's real name, aliases, type-wide
# service.d/, and dash-prefix names. A post-APT DropInPaths check is too late
# if maintainer hooks briefly start a vendor service. Reject every applicable
# pre-existing override before allowing APT, including an alias that the
# package may not have created yet (strongswan-swanctl.service).
ipsec_reject_applicable_dropins() {
  local dir name
  ipsec_system_unit_paths ||
    fail 'systemd effective unit search paths unverified or unsupported; no APT attempted'
  for dir in "${ipsec_system_unit_dirs[@]}"; do
    for name in service.d strongswan.service.d strongswan-swanctl.service.d \
                strongswan-starter.service.d strongswan-.service.d \
                charon-systemd.service.d charon-.service.d ipsec.service.d \
                simple-tun-link-ipsec.service.d simple-tun-link-.service.d \
                simple-tun-.service.d simple-.service.d; do
      [[ ! -e "$dir/$name" && ! -L "$dir/$name" ]] ||
        fail 'pre-existing systemd service/alias/prefix override requires reconciliation'
    done
  done
}

# Classify ONLY the harmless one-line in-memory placeholder for STL's
# own as-yet-uninstalled private service. This matches Go's independently
# checked nativeProvisionInventoryUnoccupied boundary; no service, vendor,
# alias, loaded unit or extra output is adopted. A missing final newline,
# control/non-ASCII bytes or additional line fails closed.
ipsec_only_not_found_private_placeholder() {
  local raw=$1 line
  local LC_ALL=C
  local -a fields=()
  [[ ${#raw} -le 1024 && $raw == *$'\n' ]] || return 1
  line=${raw%$'\n'}
  [[ -n $line && $line != *$'\n'* && $line != *[![:print:]]* ]] || return 1
  read -r -a fields <<< "$line"
  [[ ${#fields[@]} -ge 5 &&
     ${fields[0]} == simple-tun-link-ipsec.service &&
     ${fields[1]} == not-found &&
     ${fields[2]} == inactive &&
     ${fields[3]} == dead ]]
}

# Keep stderr independent from the stdout inventory. A command substitution
# ordinarily strips trailing LF, so append a sentinel only to successful
# stdout. The private 0600 temporary stderr file is always unlinked by the
# subshell EXIT trap, including every failed verification path.
ipsec_loaded_unit_inventory_clean() (
  local list errfile
  umask 077
  errfile=$(mktemp /tmp/stl-ipsec-units.XXXXXXXX) || return 1
  trap 'rm -f -- "$errfile"' EXIT
  list=$(systemctl --system --no-pager --no-legend --plain --all \
    --type=service list-units 'strongswan*.service' 'charon*.service' \
    'ipsec.service' 'simple-tun-link-ipsec.service' 2>"$errfile" &&
    printf '\036') || return 1
  [[ ! -s $errfile && $list == *$'\036' ]] || return 1
  list=${list%$'\036'}
  [[ -z $list ]] || ipsec_only_not_found_private_placeholder "$list"
)

# Conservative CLEAN-host boundary before any strongSwan package hooks.
# A pre-existing unit (including a disabled or masked one) is NEVER owned.
# This is intentionally eligibility for first install, not foreign-service
# remediation. The existing Go provisioner separately admits the STL unit.
ipsec_clean_host_before_apt() {
  local item dir unit proc line list edge alias target
  [[ $EUID == 0 && -d /run/systemd/system ]] ||
    fail 'automatic IPsec requires a running root systemd host'
  [[ ! -e /var/lib/simple-tun-link/ipsec && ! -L /var/lib/simple-tun-link/ipsec ]] ||
    fail 'existing STL-private IPsec state requires reconciliation before APT'
  apt_sources_must_be_authenticated
  ipsec_reject_applicable_dropins
  [[ -z $(dpkg --audit) ]] || fail 'dpkg has unfinished package configuration; repair before IPsec preparation'
  for item in charon-systemd strongswan-swanctl libstrongswan-standard-plugins; do
    package_installed "$item" && fail 'partial strongSwan installation is not eligible for clean-host preparation'
  done
  # Foreign partial/alternate distro packages must not be adopted.
  while IFS= read -r line; do
    [[ $line != *$'\tinstall ok installed' ]] ||
      fail 'a foreign/alternate strongSwan package is installed'
  done < <(dpkg-query -W -f='${binary:Package}\t${Status}\n' \
              'charon*' 'strongswan*' 'libstrongswan*' 2>/dev/null || true)
  for item in /etc/strongswan.conf /etc/strongswan.d /etc/swanctl \
              /etc/ipsec.conf /etc/ipsec.secrets /etc/ipsec.d; do
    [[ ! -e $item && ! -L $item ]] ||
      fail 'pre-existing strongSwan/IPsec configuration is not STL-owned'
  done
  # Keep one canonical set of IPsec identities for unit files and all
  # supported systemd dependency links. Unrelated services are allowed.
  local -a ipsec_units=(
    strongswan.service strongswan-swanctl.service
    strongswan-starter.service charon-systemd.service
    ipsec.service simple-tun-link-ipsec.service
  )
  for unit in "${ipsec_units[@]}"; do
    for dir in "${ipsec_system_unit_dirs[@]}"; do
      [[ ! -e "$dir/$unit" && ! -L "$dir/$unit" &&
         ! -e "$dir/$unit.d" && ! -L "$dir/$unit.d" ]] ||
        fail 'an existing vendor/STL systemd unit or override is present'
    done
  done
  # Inspect each dependency directory exactly once (not once per unit).
  # Alongside WantedBy=/RequiredBy=, UpheldBy= has existed since systemd 249.
  for dir in "${ipsec_system_unit_dirs[@]}"; do
    for edge in "$dir"/*.wants "$dir"/*.requires "$dir"/*.upholds; do
      if [[ -e $edge || -L $edge ]]; then
        [[ -d $edge && ! -L $edge ]] ||
          fail 'unverified systemd dependency directory before APT'
      fi
      for unit in "${ipsec_units[@]}"; do
        [[ ! -e "$edge/$unit" && ! -L "$edge/$unit" ]] ||
          fail 'a pre-existing vendor/STL service boot edge is present'
      done
      for alias in "$edge"/*.service; do
        [[ -L $alias ]] || continue
        target=$(readlink -- "$alias") ||
          fail 'cannot inspect pre-existing service dependency alias'
        case ${target##*/} in
          strongswan.service|strongswan-swanctl.service|strongswan-starter.service|charon-systemd.service|ipsec.service|simple-tun-link-ipsec.service)
            fail 'a pre-existing vendor/STL service boot edge alias is present' ;;
        esac
      done
    done
  done
  # A harmless private-unit placeholder is not a real service. Its
  # stdout must be the sole exact record with ZERO stderr and a successful
  # systemctl exit. All other outcomes block privileged APT.
  if ! ipsec_loaded_unit_inventory_clean; then
    printf 'STL IPsec next: inspect loaded units and unit files with systemctl; any real/foreign unit must be reconciled before PREPARE. Never blindly stop another VPN.\n' >&2
    fail 'pre-existing or ambiguous strongSwan/IPsec service identity detected'
  fi
  # systemctl list-unit-files with a glob returns exit 1 when NO unit
  # matched on Ubuntu/systemd 255, even though the manager query succeeded.
  # Accept that exact negative only after the independent earlier successful
  # list-units query and only with completely empty stdout/stderr.
  local rc=0
  list=$(systemctl --system --no-pager --no-legend --plain list-unit-files \
    'strongswan*.service' 'charon*.service' 'ipsec.service' \
    'simple-tun-link-ipsec.service' 2>&1) || rc=$?
  [[ ( $rc == 0 || $rc == 1 ) && -z $list ]] ||
    fail 'systemd vendor unit-file inventory unavailable or occupied'
  for proc in /proc/[0-9]*/comm; do
    [[ -r $proc ]] || continue
    IFS= read -r item < "$proc" || continue
    case "$item" in
      charon|charon-systemd|starter|ipsec) fail 'foreign IKE process already running' ;;
    esac
  done
  for item in /proc/net/udp /proc/net/udp6; do
    [[ -r $item ]] || fail 'kernel UDP socket inventory unavailable'
    awk 'NR>1 { split($2, a, ":"); p=a[length(a)]; if(p=="01F4" || p=="1194") exit 42 }' "$item" ||
      fail 'IKE UDP 500/4500 is occupied or cannot be inspected'
  done
}

# Only strongswan.service installed *by this verified transaction* is
# eligible for vendor normalization. Package files, effective systemd source
# and absence of foreign drop-ins must agree before ANY stop/disable.
ipsec_normalize_new_vendor() {
  local unit=strongswan.service fragment meta enable active owner
  meta=$(systemctl --system --no-pager show "$unit" \
    -p FragmentPath -p SourcePath -p DropInPaths -p NeedDaemonReload) ||
    fail 'new vendor service could not be inspected after APT'
  fragment=$(sed -n 's/^FragmentPath=//p' <<< "$meta")
  [[ $fragment == /lib/systemd/system/strongswan.service ||
     $fragment == /usr/lib/systemd/system/strongswan.service ]] ||
    fail 'installed vendor unit path is unknown; no foreign unit will be modified'
  [[ $(grep -c '^FragmentPath=' <<< "$meta") == 1 &&
     $(grep -c '^SourcePath=$' <<< "$meta") == 1 &&
     $(grep -c '^DropInPaths=$' <<< "$meta") == 1 &&
     $(grep -c '^NeedDaemonReload=no$' <<< "$meta") == 1 ]] ||
    fail 'new vendor unit has an unexpected effective source, drop-in or pending reload'
  owner=$(dpkg-query -S "$fragment" 2>/dev/null || dpkg-query -S \
    "/lib/systemd/system/strongswan.service" 2>/dev/null) ||
    fail 'new vendor unit is not owned by an installed distro package'
  [[ $owner == "charon-systemd: "* ]] ||
    fail 'vendor unit belongs to a foreign package; no service modified'
  # Validate the new vendor alias itself as well as all systemd drop-in
  # identities. A package-created alias is permitted only when it resolves to
  # the already attested distro-owned fragment; a regular/foreign unit is not.
  ipsec_reject_applicable_dropins
  local dir alias meta_alias alias_fragment
  for dir in "${ipsec_system_unit_dirs[@]}"; do
    alias="$dir/strongswan-swanctl.service"
    if [[ -e $alias || -L $alias ]]; then
      [[ -L $alias && $(readlink -f -- "$alias") == "$(readlink -f -- "$fragment")" ]] ||
        fail 'vendor alias does not target the verified distro unit'
    fi
  done
  # Also ask systemd about the effective alias identity: it combines alias
  # drop-ins into the main unit and must not expose another loaded fragment.
  meta_alias=$(systemctl --system --no-pager show strongswan-swanctl.service \
    -p FragmentPath -p DropInPaths) ||
    fail 'new vendor alias cannot be inspected after APT'
  alias_fragment=$(sed -n 's/^FragmentPath=//p' <<< "$meta_alias")
  [[ -z $alias_fragment || "$(readlink -f -- "$alias_fragment")" == "$(readlink -f -- "$fragment")" ]] ||
    fail 'effective vendor alias points at a foreign service'
  [[ $(grep -c '^DropInPaths=$' <<< "$meta_alias") == 1 ]] ||
    fail 'effective vendor alias contains a foreign drop-in'
  # Reject unforeseen alternate identities rather than touching them.
  for item in strongswan-starter.service charon-systemd.service ipsec.service; do
    [[ ! -e /etc/systemd/system/$item && ! -L /etc/systemd/system/$item ]] ||
      fail 'a second vendor service identity appeared; reconciliation required'
  done
  active=$(systemctl --system --no-pager is-active "$unit" 2>/dev/null) || :
  enable=$(systemctl --system --no-pager is-enabled "$unit" 2>/dev/null) || :
  [[ $active == active || $active == inactive ]] ||
    fail 'new vendor runtime state is ambiguous after APT'
  [[ $enable == enabled || $enable == disabled ]] ||
    fail 'new vendor boot enablement state is ambiguous after APT'
  if [[ $active == active ]]; then
    systemctl --system stop "$unit" ||
      fail 'transaction-created vendor service could not be stopped; inspect persistent package effects'
  fi
  if [[ $enable == enabled ]]; then
    systemctl --system disable "$unit" ||
      fail 'transaction-created vendor service could not be disabled; inspect persistent package effects'
  fi
  [[ $(systemctl --system --no-pager is-active "$unit" 2>/dev/null || :) == inactive &&
     $(systemctl --system --no-pager is-enabled "$unit" 2>/dev/null || :) == disabled ]] ||
    fail 'new vendor service remains active or boot-enabled after preparation'
  for item in /proc/net/udp /proc/net/udp6; do
    awk 'NR>1 { split($2, a, ":"); p=a[length(a)]; if(p=="01F4" || p=="1194") exit 42 }' "$item" ||
      fail 'IKE UDP owner remains after vendor normalization'
  done
  printf '[OK] Transaction-created strongSwan vendor service inactive and disabled.\n' >&2
}

# APT can fail AFTER dpkg hooks have already installed/enabled/started the
# new vendor service. Never pretend those changes were rolled back or perform
# a blind retry. Only read dpkg/systemd identity and report the observed
# recovery boundary; in particular no service is stopped on an uncertain
# package transaction and STL-private service admission never begins.
ipsec_report_interrupted_apt() {
  local pkg_version pkg status audit audit_result vendor_active vendor_enabled fragment alias_state
  local installed=0 partial=0 absent=0 unknown=0
  audit_result=unknown
  if audit=$(dpkg --audit 2>/dev/null); then
    if [[ -z $audit ]]; then audit_result=clean; else audit_result=incomplete; fi
  fi
  for pkg_version in "${pinned_install[@]}"; do
    pkg=${pkg_version%%=*}
    status=$(dpkg-query -W -f='${Status}' -- "$pkg" 2>/dev/null) || status=
    case "$status" in
      'install ok installed') ((installed+=1)) ;;
      '') ((absent+=1)) ;;
      *'unpacked'*|*'half-configured'*|*'half-installed'*|*'triggers-'*) ((partial+=1)) ;;
      *) ((unknown+=1)) ;;
    esac
  done
  vendor_active=$(systemctl --system --no-pager is-active strongswan.service 2>/dev/null) || :
  vendor_enabled=$(systemctl --system --no-pager is-enabled strongswan.service 2>/dev/null) || :
  fragment=$(systemctl --system --no-pager show strongswan.service -p FragmentPath 2>/dev/null) || fragment=
  # A single /etc location cannot establish alias absence. The manager
  # might resolve the alias from an attached, transient or generated unit.
  # Failure to attest the complete load-path inventory means UNKNOWN.
  alias_state=unknown
  if ipsec_system_unit_paths; then
    alias_state=absent
    local dir
    for dir in "${ipsec_system_unit_dirs[@]}"; do
      if [[ -e "$dir/strongswan-swanctl.service" ||
            -L "$dir/strongswan-swanctl.service" ||
            -e "$dir/strongswan-swanctl.service.d" ||
            -L "$dir/strongswan-swanctl.service.d" ]]; then
        alias_state=present_unverified
        break
      fi
    done
  fi
  printf 'STL_IPSEC_APT_RECOVERY dpkg_audit=%s planned_installed=%s planned_partial=%s planned_absent=%s planned_unknown=%s\n' \
    "$audit_result" "$installed" "$partial" "$absent" "$unknown" >&2
  printf 'STL_IPSEC_APT_RECOVERY vendor_active=%s vendor_enabled=%s vendor_fragment=%s alias=%s\n' \
    "${vendor_active:-unknown}" "${vendor_enabled:-unknown}" \
    "${fragment#FragmentPath=}" "$alias_state" >&2
  printf 'STL_IPSEC_APT_RECOVERY result=RECONCILIATION_REQUIRED retry=BLOCKED private_service=NOT_STARTED link=NOT_CREATED\n' >&2
  printf 'STL next: run sudo stl doctor ipsec and reconcile dpkg/vendor state before a new PREPARE; no automatic retry or rollback.\n' >&2
}

ensure_packages() {
  local pkg missing_ipsec=0 before_plan partial_initial=0 refresh_status
  local -a missing=()
  select_kernel_extra_package
  for pkg in "${packages[@]}"; do
    prerequisite_satisfied "$pkg" && continue
    if package_installed "$pkg"; then
      fail "installed selected prerequisite $pkg is unusable; inspect/repair its actual tool or package without automatic reinstall/upgrade. No APT attempted."
    fi
    missing+=("$pkg")
  done
  if [[ $expected_missing_supplied == 1 && "${missing[*]}" != "$expected_missing" ]]; then
    fail 'selected package inventory changed since confirmation; no APT attempted'
  fi
  if (( ${#missing[@]} == 0 )); then
    [[ $expected_apt_plan_supplied == 0 || -z $expected_apt_plan ]] ||
      fail 'APT plan changed since confirmation; no APT attempted'
    [[ $expected_apt_plan_sha256_supplied == 0 ||
       $expected_apt_plan_sha256 == e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ]] ||
      fail 'APT plan changed since confirmation; no APT attempted'
    verify_selected_tun_artifact ||
      fail 'selected TUN kernel artifact is not verified; inspect exact kernel config, modinfo and module inventory'
    printf '[OK] STL prerequisites already available for %s %s (%s); no APT changes.\n' "$os_id" "$os_version" "$backends" >&2
    return
  fi
  # Do not require a package manager or usable repositories when the selected
  # backend's prerequisites already work. Only genuinely missing tools may
  # reach signed APT, with the existing exact-plan and no-upgrade guards.
  command -v apt-get >/dev/null && command -v dpkg-query >/dev/null ||
    fail 'selected prerequisites are missing; apt-get and dpkg-query are required for package installation'
  # Source-level trust bypasses must fail before even the first APT refresh.
  # This also covers native/WireGuard, without gating the already-installed path.
  apt_sources_must_be_authenticated
  if [[ $want_ipsec == 1 ]]; then
    for pkg in "${missing[@]}"; do
      case "$pkg" in charon-systemd|strongswan-swanctl|libstrongswan-standard-plugins) missing_ipsec=1 ;; esac
    done
  fi
  if [[ $missing_ipsec == 1 && ( $action != prepare ||
        $expected_missing_supplied != 1 ||
        ( $expected_apt_plan_supplied != 1 && $expected_apt_plan_sha256_supplied != 1 ) ) ]]; then
    fail 'automatic IPsec requires explicit exact-plan PREPARE consent'
  fi
  if [[ $missing_ipsec == 1 ]]; then
    # Even APT simulation must not run before a pre-existing vendor/service
    # conflict is excluded under the canonical installer maintenance lock.
    ipsec_clean_host_before_apt
  fi
  # The initial binary install can run on a fresh OS whose APT index is
  # deliberately empty. It has no menu dependency preview to preserve, so
  # initialize authenticated metadata BEFORE resolving ordinary dependencies.
  # Already-installed STL "prepare" must instead compare its prior read-only
  # exact plan, refresh indexes and refuse any changed plan.
  if [[ $action != prepare ]]; then
    if apt_update_indexes --initial-source-recovery; then
      :
    else
      refresh_status=$?
      (( refresh_status == 44 )) || exit "$refresh_status"
      partial_initial=1
    fi
  fi
  apt_resolve_plan
  before_plan=$apt_plan
  if [[ $expected_apt_plan_supplied == 1 && $before_plan != "$expected_apt_plan" ]]; then
    fail 'APT dependency plan changed since confirmation; no APT attempted'
  fi
  if [[ $expected_apt_plan_sha256_supplied == 1 && $apt_plan_sha256 != "$expected_apt_plan_sha256" ]]; then
    fail 'APT dependency plan digest changed since confirmation; no APT attempted'
  fi
  if [[ $missing_ipsec == 1 ]]; then
    ipsec_clean_host_before_apt
  fi
  printf '[INFO] Installing verified missing packages on %s %s: %s\n' "$os_id" "$os_version" "$before_plan" >&2
  if [[ $action == prepare || $partial_initial == 1 ]]; then
    apt_refresh_prepared_plan "$before_plan" "$partial_initial"
  fi
  if [[ $missing_ipsec == 1 ]]; then
    ipsec_clean_host_before_apt
  fi
  # Enforce the exact package=version transaction the operator reviewed.
  # Passing only the selected top-level names would let APT choose a newer
  # transitive candidate between preview and execution.
  local -a pinned_install=()
  read -r -a pinned_install <<< "$before_plan"
  [[ ${#pinned_install[@]} -gt 0 ]] ||
    fail 'approved APT install plan is empty; nothing installed'
  local apt_status=0
  DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none \
    apt-get "${apt_safety[@]}" -o DPkg::Lock::Timeout=60 install -y --no-install-recommends -- "${pinned_install[@]}" || apt_status=$?
  if (( apt_status != 0 )); then
    if [[ $missing_ipsec == 1 ]]; then
      ipsec_report_interrupted_apt
    fi
    fail "APT_PACKAGE_INSTALL failed; missing selected packages: ${missing[*]}. No automatic retry: partial dpkg/service effects are possible. Inspect dpkg --audit and active APT processes, reconcile first, and if sources were unreachable manually configure a trusted signed Debian/Ubuntu regional mirror; STL will not rewrite sources."
  fi
  for pkg in "${packages[@]}"; do
    prerequisite_satisfied "$pkg" || fail "selected prerequisite is still unusable after APT: $pkg; repair the actual tool or package before continuing"
    if [[ $pkg == linux-modules-extra-* ]]; then
      # Re-evaluate the actual selected module artifacts. A successful APT
      # exit is not proof that the running kernel's selected modules exist.
      verify_kernel_extra_modules ||
        fail "installed $kernel_target_scope-kernel module provider $pkg did not supply verified selected module artifacts; inspect kernel configuration, modinfo and package integrity"
    fi
  done
  verify_selected_tun_artifact ||
    fail 'selected TUN kernel artifact is not verified; inspect exact kernel config, modinfo and module inventory'
  if [[ $missing_ipsec == 1 ]]; then
    ipsec_normalize_new_vendor
  fi
}

select_packages
validate_selected_kernel_modules
if [[ $action == requirements ]]; then
  validate_os "${os_release_fixture:-/etc/os-release}"
  if [[ -z $os_release_fixture ]]; then select_kernel_extra_package; fi
  printf 'distribution=%s\nversion=%s\nselected_backends=%s\npackages=%s\n'     "$os_id" "$os_version" "$backends" "${packages[*]}"
  # Optional live-host, read-only observation for the binary-embedded menu
  # preparer. A caller-supplied OS fixture must not be mixed with host dpkg.
  # This is a preview, not proof that the installed package set cannot race.
  if [[ -z $os_release_fixture ]]; then
    missing=()
    for pkg in "${packages[@]}"; do
      prerequisite_satisfied "$pkg" && continue
      if package_installed "$pkg"; then
        fail "installed selected prerequisite $pkg is unusable; inspect/repair its actual tool or package without automatic reinstall/upgrade. No APT attempted."
      fi
      missing+=("$pkg")
    done
    printf 'missing_packages=%s\n' "${missing[*]}"
    if (( ${#missing[@]} == 0 )); then
      # Nothing to install: do not consult APT or require working repositories.
      # Keep the exact empty-plan contract used by the guided menu.
      apt_plan=
      apt_plan_sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    else
      command -v apt-get >/dev/null && command -v dpkg-query >/dev/null ||
        fail 'selected prerequisites are missing; cannot preview APT without apt-get and dpkg-query'
      apt_resolve_plan
    fi
    printf 'apt_install=%s\n' "$apt_plan"
    printf 'apt_install_sha256=%s\n' "$apt_plan_sha256"
    print_selected_kernel_inventory
  fi
  if [[ $want_ipsec == 1 ]]; then
    printf 'notice=IPsec PREPARE may briefly activate a new vendor strongSwan service; only transaction-owned service normalization is permitted\n'
  fi
  exit 0
fi
if [[ -n $version ]]; then
  [[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][a-zA-Z0-9.-]+)?$ ]] || usage
fi
[[ $(uname -s) == Linux ]] || fail 'STL installer supports Linux only'
[[ $prefix == /* && $prefix != / && -d $prefix && ! -L $prefix ]] || fail 'prefix must be an existing absolute non-symlink directory'
[[ "$(realpath -e -- "$prefix")" == "$prefix" ]] || fail 'prefix must be canonical (no symlinks or dot segments)'
# Nondefault prefixes are isolated/offline test or custom local installations.
[[ $prefix == /usr/local || -n $bundle || -n $release_base || $action == uninstall ]] || fail 'a nondefault prefix requires an offline --bundle or hash-pinned HTTPS mirror'
[[ $prefix != /usr/local || $EUID -eq 0 ]] || fail 'installation to /usr/local requires root'
if [[ $prefix == /usr/local && $action != uninstall ]]; then
  # Fail early, before installing files or packages, on unsupported systems.
  validate_os /etc/os-release
fi
bin_dir="$prefix/bin"
record_dir="$prefix/lib/simple-tun-link"
target="$bin_dir/stl"
alias="$bin_dir/stlink"
record="$record_dir/install-record"
lock="$record_dir/.maintenance.lock"
[[ -d $bin_dir && ! -L $bin_dir && -d $prefix/lib && ! -L $prefix/lib ]] || fail 'prefix must already contain safe bin and lib directories'

# Default system-wide install must not traverse a writable or unowned directory.
if [[ $prefix == /usr/local ]]; then
  for path in / /usr /usr/local "$bin_dir" "$prefix/lib"; do
    [[ ! -L $path && -d $path && $(stat -c %u -- "$path") == 0 ]] || fail "untrusted installation directory: $path"
    perms=$(stat -c %a -- "$path")
    [[ $perms =~ ^[0-7]{3,4}$ ]] && (( (8#$perms & 8#022) == 0 )) || fail "installation directory is writable by non-root: $path"
  done
fi

if [[ $action != install ]]; then
  [[ -d $record_dir && ! -L $record_dir ]] || fail 'no STL installer-owned installation found'
fi
if [[ ! -e $record_dir ]]; then
  mkdir -m 0700 -- "$record_dir" || fail 'cannot create installer-owned metadata directory'
fi
[[ -d $record_dir && ! -L $record_dir ]] || fail 'untrusted installer metadata directory'
if [[ $prefix == /usr/local ]]; then
  [[ $(stat -c %u -- "$record_dir") == 0 ]] || fail 'installer metadata must be root-owned'
  perms=$(stat -c %a -- "$record_dir")
  [[ $perms =~ ^[0-7]{3,4}$ ]] && (( (8#$perms & 8#077) == 0 )) || fail 'installer metadata directory must be private'
fi
[[ ! -L $lock && ( ! -e $lock || -f $lock ) ]] || fail 'unsafe installer lock identity'
exec 9>>"$lock"
flock -x -w 30 9 || fail 'another STL installer is running'
is_regular() { [[ -f $1 && ! -L $1 ]]; }
hash_file() { sha256sum -- "$1" | awk '{print $1}'; }
sync_paths() { sync -f -- "$@"; }
failpoint() {
  if [[ $prefix != /usr/local && ${STL_INSTALL_TEST_FAIL_AT:-} == "$1" ]]; then
    fail "injected $1 durability/transaction failure (isolated test only)"
  fi
}
# Preserve uncertain transactions and never replay them blindly. A prior
# durable COMMITTED journal may be retired only after verifying the recorded
# current installation identity under the exclusive maintenance gate.
shopt -s nullglob
recovery_dirs=("$bin_dir"/.stl-install.*)
shopt -u nullglob
for recovery in "${recovery_dirs[@]}"; do
  [[ -d $recovery && ! -L $recovery ]] || fail 'unsafe retained recovery identity'
  marker="$recovery/COMMITTED"
  is_regular "$marker" || fail 'unreconciled STL installer recovery directory exists; inspect it before retrying'
  saved_action=$(sed -n 's/^operation=//p' "$marker")
  saved_hash=$(sed -n 's/^sha256=//p' "$marker")
  [[ $saved_hash =~ ^[0-9a-f]{64}$ ]] || fail 'invalid committed recovery marker'
  [[ $saved_action == install || $saved_action == update || $saved_action == uninstall ]] || fail 'unknown committed recovery operation'
  # Journal v1 requires exactly three fields, in canonical order, with one
  # trailing newline. Incomplete/corrupt markers never authorize recovery.
  marker_body=$(cat -- "$marker") || fail 'cannot read committed recovery marker'
  marker_expected=$(printf 'status=committed\noperation=%s\nsha256=%s' "$saved_action" "$saved_hash")
  [[ $marker_body == "$marker_expected" && $(wc -c < "$marker") -eq $(( ${#marker_expected} + 1 )) ]] || fail 'invalid committed recovery journal structure'
  case "$saved_action" in
    install|update)
      is_regular "$record" && is_regular "$target" &&
        [[ -L $alias && $(readlink -- "$alias") == stl ]] &&
        [[ $(hash_file "$target") == "$saved_hash" ]] || fail 'committed installation differs; preserve recovery evidence'
      saved_record_version=$(sed -n 's/^version=//p' "$record")
      [[ $saved_record_version =~ ^(v[0-9]+\.[0-9]+\.[0-9]+([.-][a-zA-Z0-9.-]+)?|dev-[0-9a-f]{12})$ ]] || fail 'invalid committed recovery record version'
      record_body=$(cat -- "$record") || fail 'cannot read committed recovery record'
      record_expected=$(printf 'format=1\nproject=simple-tun-link\nversion=%s\nsha256=%s' "$saved_record_version" "$saved_hash")
      [[ $record_body == "$record_expected" && $(wc -c < "$record") -eq $(( ${#record_expected} + 1 )) ]] || fail 'committed recovery record identity is inconsistent'
      ;;
    uninstall)
      [[ ! -e $record && ! -L $record && ! -e $target && ! -L $target && ! -e $alias && ! -L $alias ]] || fail 'committed uninstall differs; preserve recovery evidence'
      ;;
    *) fail 'unknown committed recovery operation' ;;
  esac
  rm -rf -- "$recovery" || fail 'cannot retire verified committed recovery'
  sync_paths "$bin_dir" || fail 'cannot durably retire verified committed recovery'
done
read_record() {
  is_regular "$record" || fail 'STL ownership record is missing or not regular; update requires a completed installer-owned installation. If initial install failed, verify stl/stlink are absent and no recovery is pending before rerunning official install; never fabricate the record or overwrite foreign files.'
  grep -qx 'format=1' "$record" && grep -qx 'project=simple-tun-link' "$record" || fail 'invalid ownership record'
  prior_version=$(sed -n 's/^version=//p' "$record")
  prior_hash=$(sed -n 's/^sha256=//p' "$record")
  [[ $prior_hash =~ ^[0-9a-f]{64}$ && $prior_version =~ ^(v[0-9]+\.[0-9]+\.[0-9]+([.-][a-zA-Z0-9.-]+)?|dev-[0-9a-f]{12})$ ]] || fail 'invalid ownership record fields'
  is_regular "$target" || fail 'installed stl is missing or unsafe'
  [[ $(hash_file "$target") == "$prior_hash" ]] || fail 'installed stl differs from recorded owned binary; refusing overwrite'
  [[ -L $alias && $(readlink -- "$alias") == stl ]] || fail 'stlink alias missing or differs from installer-owned symlink'
  prior_record_hash=$(hash_file "$record")
}

# Repeating the SAME verified local release on a safely installer-owned
# installation is a no-op, not an attempted takeover. Reuse the existing
# identity/rollback checks of update; never interpret `install` as consent
# to silently replace an older or foreign STL release.
exact_reinstall=0
if [[ $action == install ]]; then
  if [[ -e $record || -L $record || -e $target || -L $target || -e $alias || -L $alias ]]; then
    read_record
    # Ordinary install never implicitly upgrades a different artifact.
    # A one-file --auto-stable caller instead uses the locked version policy
    # below, after the incoming artifact has been verified.
    if [[ $auto_stable == 0 ]]; then exact_reinstall=1; fi
    action=update
  fi
else
  read_record
fi
if [[ -n $signed_prior_version ]]; then
  # The actual installer-owned identity is obtained inside the existing
  # EXCLUSIVE .maintenance.lock, never from the prior Signed Update process.
  [[ $prior_version == "$signed_prior_version" ]] ||
    fail 'signed_forward_prior_identity_changed: installed version changed since signed authentication; no APT or binary changed'
  signed_installed_identity=$("$target" version --json) ||
    fail 'signed_forward_prior_identity_unverified: installed executable cannot report its source commit'
  [[ $signed_installed_identity == *\"version\":\"$signed_prior_version\"* &&
     $signed_installed_identity == *\"commit\":\"$signed_prior_commit\"* ]] ||
    fail 'signed_forward_prior_identity_changed: installed source commit changed since signed authentication'
  # Preserve deliberately explicit SHA-pinned/manual downgrade semantics;
  # only the signed path insists on strictly forward Stable progress.
  [[ $version == '' || $version =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
    fail 'signed_forward_target_invalid: signed Update requires a Stable version'
  signed_target=$version
  if [[ -n $bundle ]]; then
    signed_target=$(sed -n 's/^version=//p' "$bundle/BUILD-MANIFEST.txt") ||
      fail 'signed_forward_target_invalid: bundle manifest unavailable'
  fi
  [[ $signed_target =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ &&
     "${signed_prior_version%.*}" == "${signed_target%.*}" ]] &&
    dpkg --compare-versions "${signed_prior_version#v}" lt "${signed_target#v}" ||
    fail 'signed_forward_target_not_newer: target is not a compatible strictly newer Stable'
fi

# Only the existing installer-owned executable and record are admitted for
# post-install package provisioning; never change STL binary/Link State here.
# Runtime OS/package effects are not part of STL's binary rollback transaction.
if [[ $action == prepare ]]; then
  # Embedded callers pin their executing inode's digest. Compare the
  # installed ownership record under the canonical exclusive lock, so
  # a replaced old binary cannot prepare packages with a stale planner.
  [[ $expected_installed_sha256_supplied == 0 || $expected_installed_sha256 == "$prior_hash" ]] ||
    fail 'installed STL identity changed since embedded preparation; no APT attempted'
  if [[ $expected_missing_supplied == 1 ]]; then
    expected_missing_pattern='^([a-z0-9][a-z0-9.+-]*( [a-z0-9][a-z0-9.+-]*)*)?$'
    [[ $expected_missing =~ $expected_missing_pattern ]] || fail 'untrusted expected missing package set'
  fi
  if [[ $expected_apt_plan_supplied == 1 ]]; then
    expected_apt_pattern='^([a-z0-9.+:-]+=[0-9a-zA-Z:.+~_-]+( [a-z0-9.+:-]+=[0-9a-zA-Z:.+~_-]+)*)?$'
    [[ $expected_apt_plan =~ $expected_apt_pattern ]] || fail 'untrusted expected APT dependency plan'
  fi
  if [[ $expected_apt_plan_sha256_supplied == 1 ]]; then
    [[ $expected_apt_plan_sha256 =~ ^[a-f0-9]{64}$ ]] ||
      fail 'untrusted expected APT dependency plan digest'
  fi
  ensure_packages
  printf '[OK] Selected backend packages prepared; kernel readiness and private IPsec service admission (if selected) still need independent verification. No STL executable or Link was changed.\n'
  exit 0
fi

# A release operation is not a Link lifecycle. Only the explicit root
# UNINSTALL option can reconcile a verified STL-owned orphan restore unit.
# The same installed Engine and inherited exclusive maintenance lock own it.
if [[ $action == uninstall ]]; then
  if [[ $retire_owned_restore == 1 ]]; then
    [[ $prefix == /usr/local ]] || fail 'orphan restore retirement requires canonical installed STL'
    reconciled=$("$target" maintenance retire-orphan-restore --json) ||
      fail 'STL-owned orphan restore-unit retirement was not verified; no binary removed'
    [[ $reconciled == '{"schema_version":1,"ready":true}' ]] ||
      fail 'canonical restore-unit retirement did not verify completion'
  fi
  # Installer holds exclusive maintenance flock. The canonical Go preflight
  # is the single authority on durable state and systemd enablement.
  checked=$("$target" maintenance pre-uninstall --json) || fail 'canonical uninstall preflight failed; no files removed'
  [[ $checked == '{"schema_version":1,"ready":true}' ]] || fail 'canonical uninstall preflight did not prove safety'
  # Retire only the canonical lock-only footprint left by an attempt that
  # never committed State. Go rechecks every file identity under this exact
  # exclusive installer lock. Committed State/credentials are never deleted.
  if [[ $prefix == /usr/local ]]; then
    retired=$("$target" maintenance retire-empty-state --json) ||
      fail 'STL-owned orphan State locks could not be safely retired; no binary removed'
    [[ $retired == '{"schema_version":1,"ready":true}' ]] ||
      fail 'canonical orphan cleanup did not verify completion'
  fi
fi

stage=
record_tmp=
new_hash=
new_record_hash=
keep_recovery=0

# All failure compensation is identity-guarded. Keep previous recovery copies
# in stage (do not mv away the only copy) until the repaired canonical state
# and every applicable parent directory are durably synchronized.
finish() {
  local rc=$?
  trap - EXIT
  set +e
  # An EXIT trap can run while a called helper still has unassigned local
  # variables (e.g. the APT verifier's local 'target') in dynamic scope.
  # Rebind installer-owned identities in this trap's own function frame so
  # that cleanup cannot adopt or expand the caller's shadowed variables.
  local target="$bin_dir/stl" alias="$bin_dir/stlink" record="$record_dir/install-record"
  if [[ -n $stage && -d $stage ]]; then
    if (( rc == 0 )); then
      if [[ -f $stage/COMMITTED ]]; then
        # A deliberately retained, fsynced commit marker is reconciled and
        # retired by the next installer invocation, after verifying identity.
        :
      else
        rm -rf -- "$stage" || rc=1
        sync_paths "$bin_dir" || rc=1
      fi
    elif [[ -f $stage/COMMITTED ]]; then
      keep_recovery=1
    else
      if [[ $action == uninstall ]]; then
        if [[ ! -f $target || -L $target || $(hash_file "$target") != "$prior_hash" ]]; then
          if [[ ! -e $target && ! -L $target && -f $stage/previous-stl ]] &&
             [[ $(hash_file "$stage/previous-stl") == "$prior_hash" ]]; then
            cp -p -- "$stage/previous-stl" "$stage/recover-stl" &&
              sync_paths "$stage/recover-stl" "$stage" &&
              mv -T -- "$stage/recover-stl" "$target" || keep_recovery=1
          else
            keep_recovery=1
          fi
        fi
        if [[ ! -f $record || -L $record || $(hash_file "$record") != "$prior_record_hash" ]]; then
          if [[ ! -e $record && ! -L $record && -f $stage/previous-record ]] &&
             [[ $(hash_file "$stage/previous-record") == "$prior_record_hash" ]]; then
            cp -p -- "$stage/previous-record" "$record_dir/.stl-restore-record.$$" &&
              sync_paths "$record_dir/.stl-restore-record.$$" &&
              mv -T -- "$record_dir/.stl-restore-record.$$" "$record" || keep_recovery=1
          else
            keep_recovery=1
          fi
        fi
        if [[ ! -L $alias || $(readlink -- "$alias") != stl ]]; then
          if [[ ! -e $alias && ! -L $alias ]]; then
            ln -s stl "$alias" || keep_recovery=1
          else
            keep_recovery=1
          fi
        fi
      else
        if [[ -n $new_hash && -f $target && ! -L $target && $(hash_file "$target") == "$new_hash" ]]; then
          if [[ $action == update ]]; then
            if [[ $new_hash != "$prior_hash" ]]; then
              if [[ -f $stage/previous-stl && $(hash_file "$stage/previous-stl") == "$prior_hash" ]]; then
                cp -p -- "$stage/previous-stl" "$stage/recover-stl" &&
                  sync_paths "$stage/recover-stl" "$stage" &&
                  mv -T -- "$stage/recover-stl" "$target" || keep_recovery=1
              else
                keep_recovery=1
              fi
            fi
          else
            rm -- "$target" || keep_recovery=1
          fi
        elif [[ $action == install && ( -e $target || -L $target ) ]]; then
          keep_recovery=1
        elif [[ $action == update ]] &&
             [[ ! -f $target || -L $target || $(hash_file "$target") != "$prior_hash" ]]; then
          keep_recovery=1
        fi
        if [[ $action == install && -L $alias && $(readlink -- "$alias") == stl ]]; then
          rm -- "$alias" || keep_recovery=1
        elif [[ $action == install && ( -e $alias || -L $alias ) ]]; then
          keep_recovery=1
        fi
        if [[ -n $new_record_hash && -f $record && ! -L $record && $(hash_file "$record") == "$new_record_hash" ]]; then
          if [[ $action == update ]]; then
            if [[ -f $stage/previous-record && $(hash_file "$stage/previous-record") == "$prior_record_hash" ]]; then
              cp -p -- "$stage/previous-record" "$record_dir/.stl-restore-record.$$" &&
                sync_paths "$record_dir/.stl-restore-record.$$" &&
                mv -T -- "$record_dir/.stl-restore-record.$$" "$record" || keep_recovery=1
            else
              keep_recovery=1
            fi
          else
            rm -- "$record" || keep_recovery=1
          fi
        elif [[ $action == install && ( -e $record || -L $record ) ]]; then
          keep_recovery=1
        elif [[ $action == update ]] &&
             [[ ! -f $record || -L $record || $(hash_file "$record") != "$prior_record_hash" ]]; then
          keep_recovery=1
        fi
      fi
      # A successful apparent compensation is not a proven rollback until
      # all restored files, aliases and directory entries have been fsynced.
      if (( !keep_recovery )); then
        [[ ! -e $target || ( -f $target && ! -L $target ) ]] || keep_recovery=1
        if [[ -f $target ]]; then sync_paths "$target" || keep_recovery=1; fi
        if [[ -f $record ]]; then sync_paths "$record" || keep_recovery=1; fi
        sync_paths "$bin_dir" "$record_dir" "$stage" || keep_recovery=1
        if [[ $prefix != /usr/local && ${STL_INSTALL_TEST_FAIL_AT:-} == compensation-sync ]]; then
          keep_recovery=1
        fi
      fi
      if (( !keep_recovery )); then
        rm -rf -- "$stage" || keep_recovery=1
        sync_paths "$bin_dir" || keep_recovery=1
      fi
    fi
    if (( keep_recovery )); then
      printf 'stl installer [FAILED]: partial failure; inspect retained recovery directory: %s\n' "$stage" >&2
    fi
  fi
  if [[ -n $record_tmp ]]; then
    rm -f -- "$record_tmp" "$record_tmp.recover"
  fi
  exit "$rc"
}

# All source and record materials must be synced before the first canonical
# namespace mutation. COMMITTED is written only after both identities are
# verified and all canonical publication/directory syncs succeeded.
commit_marker() {
  local committed_hash=$1
  printf 'status=committed\noperation=%s\nsha256=%s\n' "$action" "$committed_hash" > "$stage/COMMITTED"
  chmod 0600 "$stage/COMMITTED"
  sync_paths "$stage/COMMITTED" "$stage" "$bin_dir" "$record_dir" || fail 'cannot durably publish committed transaction marker'
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
stage=$(mktemp -d "$bin_dir/.stl-install.XXXXXXXX")

if [[ $action == uninstall ]]; then
  cp -p -- "$target" "$stage/previous-stl"
  cp -p -- "$record" "$stage/previous-record"
  [[ $(hash_file "$target") == "$prior_hash" && $(hash_file "$record") == "$prior_record_hash" ]] || fail 'installed identity changed before uninstall'
  sync_paths "$stage/previous-stl" "$stage/previous-record" "$stage" "$bin_dir" || fail 'cannot durably preserve uninstall rollback source'
  failpoint prepublish-sync
  rm -- "$alias"
  sync_paths "$bin_dir" || fail 'cannot durably retire alias'
  # The durable previous-stl is a copy, not a hardlink. Unlink canonical
  # instead of moving its live inode into recovery: queued processes must see
  # /usr/local/bin/stl (deleted) after uninstall, not a recovery pathname.
  rm -- "$target"
  sync_paths "$bin_dir" "$stage" || fail 'cannot durably retire canonical executable'
  rm -- "$record"
  if [[ $prefix != /usr/local && ${STL_INSTALL_TEST_FAIL_AFTER_UNINSTALL_REMOVE:-} == 1 ]]; then
    fail 'injected uninstall failure (isolated test only)'
  fi
  sync_paths "$record_dir" || fail 'cannot durably retire ownership record'
  failpoint record-sync
  [[ ! -e $target && ! -L $target && ! -e $alias && ! -L $alias && ! -e $record && ! -L $record ]] || fail 'uninstall identities not fully retired'
  commit_marker "$prior_hash"
  printf '[OK] Uninstalled installer-owned stl/stlink only; Link state was left untouched.\n'
  exit 0
fi

arch=$(uname -m)
case "$arch" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) fail "unsupported architecture: $arch" ;; esac
if [[ -n $bundle ]]; then
  [[ -d $bundle && ! -L $bundle ]] || fail 'bundle must be a directory, not a symlink'
  bundle=$(realpath -e -- "$bundle")
  if [[ $prefix == /usr/local ]]; then
    # No untrusted ancestors can substitute source files between validation
    # and root-owned publication. /tmp with a root-owned sticky directory is
    # usable, but the final release folder itself must be root-private.
    path=/
    IFS='/' read -ra components <<< "${bundle#/}"
    for component in "${components[@]}"; do
      [[ -n $component ]] || fail 'invalid local bundle directory'
      path="${path%/}/$component"
      [[ -d $path && ! -L $path && $(stat -c %u -- "$path") == 0 ]] ||
        fail "untrusted local bundle directory owner or path: $path"
      perms=$(stat -c %a -- "$path")
      [[ $perms =~ ^[0-7]{3,4}$ ]] || fail 'invalid local bundle directory mode'
      if [[ $path == "$bundle" ]]; then
        (( (8#$perms & 8#077) == 0 )) || fail 'local release bundle must be root-private (0700)'
      elif (( (8#$perms & 8#022) != 0 && (8#$perms & 8#1000) == 0 )); then
        fail "untrusted writable local bundle ancestor: $path"
      fi
    done
  fi
  is_regular "$bundle/BUILD-MANIFEST.txt" || fail 'bundle manifest missing or unsafe'
  version=$(sed -n 's/^version=//p' "$bundle/BUILD-MANIFEST.txt")
  [[ $version =~ ^(v[0-9]+\.[0-9]+\.[0-9]+([.-][a-zA-Z0-9.-]+)?|dev-[0-9a-f]{12})$ ]] || fail 'invalid bundle version'
fi
asset="stl_${version}_linux_${arch}"
if [[ -z $bundle ]]; then
  download_timeout=${STL_DOWNLOAD_TIMEOUT_SECONDS:-120}
  # Match the Go duration range and decimal syntax. No arbitrary lower
  # operational limit; zero disables only curl's total transfer deadline.
  [[ $download_timeout =~ ^(0|[1-9][0-9]{0,9})$ ]] && (( download_timeout <= 9223372036 )) ||
    fail 'STL_DOWNLOAD_TIMEOUT_SECONDS must be nonnegative integer seconds (for example 900 or 0)'
fi
for file in SHA256SUMS BUILD-MANIFEST.txt LICENSE THIRD-PARTY-NOTICES.txt "$asset"; do
  if [[ -n $bundle ]]; then
    is_regular "$bundle/$file" || fail "bundle file missing or unsafe: $file"
    cp -- "$bundle/$file" "$stage/$file" || fail "cannot read bundle file: $file"
  else
    # Match the authenticated local archive's per-member bounds. In
    # particular, no untrusted Mirror response may fill root-owned
    # temporary storage before its SHA256 mismatch is detected.
    # --max-filesize rejects declared oversize early; head also caps
    # unknown-length/chunked streams on older supported curl versions.
    case "$file" in
      stl_*) transfer_limit=134217728 ;;
      *) transfer_limit=65536 ;;
    esac
    transfer_rc=0
    if [[ -n $release_base ]]; then
      url="$release_base/$file"
      curl -fsSs --proto '=https' --proto-redir '=https' --max-redirs 0 --tlsv1.2 --connect-timeout 10 --max-time "$download_timeout" --retry 2 --max-filesize "$transfer_limit" "$url" |
        head -c "$((transfer_limit + 1))" > "$stage/$file" || transfer_rc=$?
    else
      url="https://github.com/ach1992/simple-tun-link/releases/download/${version}/${file}"
      curl -fLSs --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 10 --max-time "$download_timeout" --retry 2 --max-filesize "$transfer_limit" "$url" |
        head -c "$((transfer_limit + 1))" > "$stage/$file" || transfer_rc=$?
    fi
    transfer_bytes=$(wc -c < "$stage/$file") || fail "cannot inspect downloaded size for $file"
    if (( transfer_bytes > transfer_limit )); then
      if [[ -n $release_base ]]; then
        fail "mirror_download_oversized: $file exceeds verified release transfer limit; no fallback to GitHub"
      fi
      fail "official release file exceeds verified transfer limit: $file"
    fi
    if (( transfer_rc != 0 || transfer_bytes == 0 )); then
      if [[ -n $release_base ]]; then
        fail "mirror_download_failed: $file unavailable, incomplete or oversized; no fallback to GitHub"
      fi
      fail "cannot download complete bounded official release file: $file"
    fi
  fi
done
if [[ -n $release_base ]]; then
  [[ $(hash_file "$stage/SHA256SUMS") == "$release_sums_sha256" ]] ||
    fail 'mirror_checksum_mismatch: release SHA256SUMS differs from independently pinned digest; nothing published'
fi
for file in BUILD-MANIFEST.txt LICENSE THIRD-PARTY-NOTICES.txt "$asset"; do
  expected=$(awk -v name="$file" '$2 == name {print $1}' "$stage/SHA256SUMS")
  [[ $expected =~ ^[0-9a-f]{64}$ ]] || fail "missing/duplicate or malformed SHA256 entry for $file"
  [[ $(hash_file "$stage/$file") == "$expected" ]] || fail "checksum mismatch for $file"
done
manifest="$stage/BUILD-MANIFEST.txt"
grep -qx 'project=simple-tun-link' "$manifest" && grep -qx 'executable=stl' "$manifest" && grep -qx 'license=AGPL-3.0-only' "$manifest" && grep -qx "version=$version" "$manifest" || fail 'release manifest does not describe the intended STL build'
if [[ -z $bundle ]]; then grep -qx 'mode=tag' "$manifest" || fail 'remote release must be built from a tag'; fi
commit=$(sed -n 's/^commit=//p' "$manifest")
[[ $commit =~ ^[0-9a-f]{40}$ ]] || fail 'invalid release commit metadata'
[[ $(sed -n '1p' "$stage/LICENSE" | sed 's/^[[:space:]]*//') == 'GNU AFFERO GENERAL PUBLIC LICENSE' ]] || fail 'release LICENSE is not GNU AGPLv3'
install -m 0755 -- "$stage/$asset" "$stage/incoming"
metadata=$("$stage/incoming" version --json) || fail 'downloaded binary cannot report version metadata'
[[ $metadata == *\"version\":\"$version\"* && $metadata == *\"commit\":\"$commit\"* ]] || fail 'release executable and manifest identity disagree'
incoming_hash=$(hash_file "$stage/incoming")
# Evaluate one-file automatic-update policy ONLY after read_record and the
# incoming manifest/binary have been authenticated, while holding the same
# canonical maintenance lock as the eventual publication. Two concurrent
# launchers cannot both authorize against a stale install record.
if [[ $auto_stable == 1 && $action == update && $prior_version != "$version" ]]; then
  if [[ ! $prior_version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ||
        ! $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
     ! dpkg --compare-versions "${prior_version#v}" lt "${version#v}"; then
    fail "refusing automatic downgrade/channel change ($prior_version -> $version); use an explicit verified canonical update only when authorized"
  fi
fi
if [[ $action == update ]]; then
  if [[ $exact_reinstall == 1 ]]; then
    [[ $prior_version == "$version" && $prior_hash == "$incoming_hash" ]] ||
      fail "installed_version_mismatch: prior=$prior_version target=$version; install cannot replace a different installer-owned release; use an explicit update"
  elif [[ $prior_version == "$version" ]]; then
    [[ $prior_hash == "$incoming_hash" ]] ||
      fail 'same release version has different executable bytes; refusing mutable/repacked tag'
  fi
fi
# A requested downgrade is not a blind binary replacement. The CURRENT
# installed Engine must prove an empty, non-journaled, restore-unit-free State
# and prepare only the known lossless empty v4->v3 representation if required.
# This runs under the SAME exclusive maintenance lock as the later binary
# swap; the old target installer never owns this new safety/migration logic.
if [[ $action == update && $prior_version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ &&
      $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] &&
   dpkg --compare-versions "${version#v}" lt "${prior_version#v}"; then
  if [[ $prefix == /usr/local ]]; then
    case "$prior_version" in
      v0.1.8|v0.1.9|v0.1.10|v0.1.11|v0.1.12)
        fail 'legacy_binary_bridge_required: the currently installed Stable cannot perform the new guarded downgrade. First UPDATE to the next published official Stable using its permanent installer (no old tag suffix); then choose the older verified Stable from that new installed menu. No binary or State was changed.'
        ;;
    esac
    staged=$("$target" maintenance stage-downgrade --target "$version" --json) ||
      fail 'STL State/Link compatibility check blocked requested downgrade; no binary replaced'
    [[ $staged == '{"schema_version":1,"ready":true}' ]] ||
      fail 'canonical downgrade State stage did not verify completion'
  fi
fi

# Install only missing distro-native prerequisites, after authenticating the
# exact candidate artifact and BEFORE touching the canonical STL executable.
# Package installations are not part of the STL binary rollback transaction;
# do not auto-remove/undo administrator-owned APT state on any failure.
if [[ $prefix == /usr/local ]]; then ensure_packages; fi
new_hash=$(hash_file "$stage/incoming")
record_tmp=$(mktemp "$record_dir/.install-record.XXXXXXXX")
printf 'format=1\nproject=simple-tun-link\nversion=%s\nsha256=%s\n' "$version" "$new_hash" > "$record_tmp"
chmod 0600 "$record_tmp"
new_record_hash=$(hash_file "$record_tmp")
# The incoming executable and prepared metadata must be durable before the
# first destructive rename. A directory sync records the recovery namespace.
sync_paths "$stage/incoming" "$record_tmp" "$stage" "$record_dir" "$bin_dir" || fail 'cannot durably prepare incoming install transaction'

if [[ $action == update ]]; then
  cp -p -- "$target" "$stage/previous-stl"
  cp -p -- "$record" "$stage/previous-record"
  [[ $(hash_file "$target") == "$prior_hash" && $(hash_file "$record") == "$prior_record_hash" ]] || fail 'installed binary or record changed before update'
  sync_paths "$stage/previous-stl" "$stage/previous-record" "$stage" "$bin_dir" || fail 'cannot durably preserve update rollback sources'
  if [[ $prior_hash == "$new_hash" ]]; then
    printf '[INFO] stl is already installed from this exact artifact (%s).\n' "$version"
    exit 0
  fi
fi
failpoint prepublish-sync
# Incoming and canonical executable are in the same directory/filesystem.
# mv -T is an atomic rename: the old executable is never truncated in place.
mv -T -- "$stage/incoming" "$target"
if [[ -n $bundle && $prefix != /usr/local && ${STL_INSTALL_TEST_FAIL_AFTER_SWAP:-} == 1 ]]; then
  fail 'injected after-swap failure (offline isolated test only)'
fi
if [[ $action == update && -n $bundle && $prefix != /usr/local && ${STL_INSTALL_TEST_CORRUPT_BACKUP:-} == 1 ]]; then
  printf 'damaged\n' >> "$stage/previous-stl"
  fail 'injected damaged recovery source (offline isolated test only)'
fi
sync_paths "$target" "$bin_dir" || fail 'binary publication sync failed'
failpoint post-executable-sync
if [[ $action == install ]]; then
  ln -s stl "$alias"
  sync_paths "$bin_dir" || fail 'alias publication sync failed'
fi
if [[ $action == update ]]; then
  [[ $(hash_file "$record") == "$prior_record_hash" ]] || fail 'install record changed during binary update; reconciliation required'
else
  [[ ! -e $record && ! -L $record ]] || fail 'install record appeared during installation; refusing overwrite'
fi
mv -T -- "$record_tmp" "$record"
sync_paths "$record" "$record_dir" || fail 'ownership record publication sync failed'
failpoint record-sync
[[ $(hash_file "$record") == "$new_record_hash" && $(hash_file "$target") == "$new_hash" && -L $alias && $(readlink -- "$alias") == stl ]] || fail 'post-publication identity check failed'
commit_marker "$new_hash"
printf '[OK] %s stl %s for linux/%s; stlink resolves to the same executable.\n' "${action^}" "$version" "$arch"
