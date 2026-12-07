#!/usr/bin/env bash
# Generated single-file local entrypoint. The builder replaces the @...@ fields
# and appends the verified architecture-specific local archive after 'exit'.
# This is only a bootstrap: scripts/install.sh owns the installation transaction.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

fail() { printf 'stl local install [FAILED]: %s\n' "$*" >&2; exit 1; }
version='@VERSION@'
commit='@COMMIT@'
architecture='@ARCH@'
archive_name='@ARCHIVE@'
archive_sha256='@DIGEST@'
archive_bytes=@BYTES@

prefix=/usr/local
prefix_set=0
enable_wss=0
enable_quic=0
explicit_update=0
# An optional archive alone never consents to Carrier installation.
while (( $# > 0 )); do
  case "$1" in
    --prefix)
      [[ $# -ge 2 && $prefix_set == 0 ]] ||
        fail 'provide --prefix once with an absolute path'
      prefix=$2
      prefix_set=1
      shift 2
      ;;
    --with-wss)
      [[ $enable_wss == 0 ]] || fail 'duplicate --with-wss'
      enable_wss=1
      shift
      ;;
    --with-quic)
      [[ $enable_quic == 0 ]] || fail 'duplicate --with-quic'
      enable_quic=1
      shift
      ;;
    --update)
      [[ $explicit_update == 0 ]] || fail 'duplicate --update'
      explicit_update=1
      shift
      ;;
    *) fail 'usage: bash stl_<version>_linux_<arch>_local-install.sh [--prefix /existing/isolated/prefix] [--update] [--with-wss] [--with-quic]' ;;
  esac
done
[[ $(uname -s) == Linux ]] || fail 'Linux required'
case $(uname -m) in
  x86_64) actual_arch=amd64 ;;
  aarch64) actual_arch=arm64 ;;
  *) fail 'unsupported CPU architecture (requires x86_64 or aarch64)' ;;
esac
[[ $actual_arch == "$architecture" ]] ||
  fail "wrong file for $(uname -m); download the official linux/$actual_arch local installer"
[[ $prefix != /usr/local || $EUID == 0 ]] ||
  fail 'system installation requires root; use sudo bash ...'
[[ $prefix == /* && $prefix != / ]] || fail 'prefix must be an absolute directory'

source=${BASH_SOURCE[0]}
[[ $source == /* && -f $source && ! -L $source &&
   $(realpath -e -- "$source") == "$source" ]] ||
  fail 'run the transferred file by its canonical absolute path (no symlinks)'
source_name=$(basename -- "$source")
[[ $source_name == "stl_${version}_linux_${architecture}_local-install.sh" ]] ||
  fail 'unexpected installer filename; transfer the official file unchanged'
[[ $(stat -c %u -- "$source") == "$EUID" ]] ||
  fail 'transferred file must belong to the executing administrator'
mode=$(stat -c %a -- "$source")
[[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) ||
  fail 'transferred file is writable by other users; re-transfer into a private administrator-owned directory'
# Root must not execute a local file through replaceable parent components.
if [[ $EUID == 0 ]]; then
  path=/
  IFS=/ read -ra components <<< "${source%/*}"
  for component in "${components[@]}"; do
    [[ -z $component ]] && continue
    path="${path%/}/$component"
    [[ -d $path && ! -L $path && $(stat -c %u -- "$path") == 0 ]] ||
      fail "untrusted source directory ownership or symlink: $path"
    mode=$(stat -c %a -- "$path")
    [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) ||
      fail "transferred file is in a writable source directory: $path"
  done
fi
source_bytes=$(stat -c %s -- "$source")
(( source_bytes > archive_bytes && source_bytes <= 134250000 )) ||
  fail 'local installer has an invalid or oversized payload'

# The operator may copy the verified one-file entrypoint into a root-private
# /root/.stl-preflight.* directory before authenticating/executing it. When
# invoked from that precise protected location, selected companion transfers
# remain in /root/stl. A trusted entrypoint (not the tiny first-hop command)
# validates and privately snapshots each explicit companion before use.
transfer_dir=${source%/*}
if [[ $EUID == 0 && $transfer_dir =~ ^/root/\.stl-preflight\.[A-Za-z0-9]{8,12}$ ]]; then
  transfer_dir=/root/stl
  [[ -d $transfer_dir && ! -L $transfer_dir &&
     $(stat -c %u:%a -- "$transfer_dir") == 0:700 ]] ||
    fail 'untrusted /root/stl transfer directory; require root ownership and mode 0700'
  original="$transfer_dir/$source_name"
  [[ -f $original && ! -L $original &&
     $(stat -c %u:%a -- "$original") =~ ^0:(600|644)$ &&
     $(stat -c %h -- "$original") == 1 ]] ||
    fail 'transferred installer source must be root-owned, regular, single-linked and mode 0600/0644'
fi

# For direct source calls and for the verified short first hop alike, stage
# the source and every explicitly selected companion inside root-private
# storage. The authenticated snapshot is the ONLY optional-helper input used
# by the canonical installer, so later original-file substitution is harmless.
if [[ $EUID == 0 ]]; then
  stage=$(mktemp -d /root/.stl-local-install.XXXXXXXX) || fail 'private root staging failed'
else
  stage=$(mktemp -d "${TMPDIR:-/var/tmp}/.stl-local-install.XXXXXXXX") || fail 'private staging failed'
fi
cleanup() { [[ -d $stage && ! -L $stage ]] && rm -rf --one-file-system -- "$stage"; }
trap cleanup EXIT
head -c 134250001 -- "$source" > "$stage/entrypoint" ||
  fail 'cannot snapshot local installer'
chmod 0600 -- "$stage/entrypoint"
[[ $(stat -c %s -- "$stage/entrypoint") == "$source_bytes" ]] ||
  fail 'transferred file changed while copying; transfer the official artifact again'

snapshot_companion() {
  local original_path=$1 name=$2 min_bytes=$3 max_bytes=$4 label=$5
  [[ -f $original_path && ! -L $original_path ]] ||
    fail "$label selected but official $name absent, not regular or symlinked; core unchanged"
  local uid mode size
  uid=$(stat -c %u -- "$original_path") ||
    fail "cannot inspect selected optional $name owner"
  mode=$(stat -c %a -- "$original_path") ||
    fail "cannot inspect selected optional $name permissions"
  if [[ $EUID == 0 ]]; then
    [[ $uid == 0 && ( $mode == 600 || $mode == 644 ) ]] ||
      fail "selected optional $name must be root-owned and mode 0600/0644; core unchanged"
  else
    [[ $uid == "$EUID" && $mode =~ ^[0-7]{3,4}$ ]] &&
      (( (8#$mode & 8#022) == 0 )) ||
      fail "selected optional $name must be admin-owned and not group/other-writable; core unchanged"
  fi
  size=$(stat -c %s -- "$original_path") ||
    fail "cannot inspect selected optional $name size"
  [[ $size =~ ^[0-9]+$ ]] &&
    (( size >= min_bytes && size <= max_bytes )) ||
    fail "selected optional $name size is unsafe; core unchanged"
  # A selected source may grow after stat; bound the private write.
  head -c "$((max_bytes + 1))" -- "$original_path" > "$stage/$name" ||
    fail "cannot snapshot selected optional $name"
  chmod 0600 -- "$stage/$name"
  [[ $(stat -c %s -- "$stage/$name") == "$size" ]] ||
    fail "selected optional $name changed while copying; core unchanged"
}

companion="$stage/wstunnel_11.0.0_linux_${architecture}.tar.gz"
if [[ $enable_wss == 1 ]]; then
  snapshot_companion "$transfer_dir/wstunnel_11.0.0_linux_${architecture}.tar.gz" \
    "wstunnel_11.0.0_linux_${architecture}.tar.gz" 1 100000000 WSS
  case $architecture in
    amd64) expected_companion_sha=9708a99717b5a951453c2ff7c14c25d3418d02ca7fcb96fdb382a8f2083bab5e ;;
    arm64) expected_companion_sha=b86abf73e340ed0c3ff9a77a5458aa27213784920ec65513132b36def45edc94 ;;
    *) fail 'unsupported optional WSS companion architecture' ;;
  esac
  actual_sha=$(sha256sum < "$companion")
  [[ ${actual_sha%% *} == "$expected_companion_sha" ]] ||
    fail 'selected optional WSS archive SHA-256 mismatch; core unchanged'
fi

# QUIC is independently selected and never downloaded as a side effect.
quic_companion="$stage/hysteria-linux-${architecture}"
if [[ $enable_quic == 1 ]]; then
  snapshot_companion "$transfer_dir/hysteria-linux-${architecture}" \
    "hysteria-linux-${architecture}" 1025 99999999 QUIC
  case $architecture in
    amd64) expected_quic_sha=907ba8c9693edb104b20582681fb7dc15639d5b64a9cbb616a7b539190a86691 ;;
    arm64) expected_quic_sha=a68a61a84452ca250ce0368202521965ca9cc9d801a404f1dc9008ac6cf677a7 ;;
    *) fail 'unsupported optional QUIC companion architecture' ;;
  esac
  actual_sha=$(sha256sum < "$quic_companion")
  [[ ${actual_sha%% *} == "$expected_quic_sha" ]] ||
    fail 'selected optional QUIC binary SHA-256 mismatch; core unchanged'
fi

archive="$stage/$archive_name"
tail -c "$archive_bytes" -- "$stage/entrypoint" > "$archive" ||
  fail 'cannot read embedded archive'
[[ $(sha256sum -- "$archive" | awk '{print $1}') == "$archive_sha256" ]] ||
  fail 'embedded archive SHA256 mismatch; re-download from the verified official release'
# Only after the complete embedded archive hash matches the build-bound digest
# may any archive script bytes be executed. Extraction itself is delegated to
# the single canonical installer 'unpack' safety boundary.
tar -xOzf "$archive" install.sh > "$stage/canonical.sh" ||
  fail 'cannot recover the canonical installer from the verified archive'
bash -n "$stage/canonical.sh" || fail 'canonical installer syntax invalid'
bash "$stage/canonical.sh" unpack --archive "$archive" \
  --destination "$stage/bundle" --sha256 "$archive_sha256"
cmp -s -- "$stage/canonical.sh" "$stage/bundle/install.sh" ||
  fail 'extracted canonical installer identity changed'
grep -Fxq -- "version=$version" "$stage/bundle/BUILD-MANIFEST.txt" &&
  grep -Fxq -- "commit=$commit" "$stage/bundle/BUILD-MANIFEST.txt" ||
  fail 'embedded bundle version or source commit mismatch'

# Fresh Install and explicit Update use the SAME canonical lock, ownership,
# bundle checks and rollback. No out-of-lock probe of the existing record,
# and no silent replacement of a different installed Stable.
core_backends=native,wireguard
[[ $enable_wss == 0 ]] || core_backends=native,wss
[[ $enable_quic == 0 ]] || core_backends=native,quic
if [[ $enable_wss == 1 && $enable_quic == 1 ]]; then core_backends=native,wss,quic; fi
operation=install
[[ $explicit_update == 0 ]] || operation=update
bash "$stage/bundle/install.sh" "$operation" --bundle "$stage/bundle" \
  --prefix "$prefix" --backends "$core_backends"
"$prefix/bin/stl" version --json || fail 'installed executable identity check failed'
# Only --with-wss selects optional WSS; file presence is not consent.
if [[ $enable_wss == 1 ]]; then
  if ! bash "$stage/bundle/install.sh" companion-wss --archive "$companion" --prefix "$prefix"; then
    fail 'core installed but selected WSS companion admission failed; no WSS Link created'
  fi
  printf '[OK] Selected pinned WSS helper installed; explicit Link setup is still required.
'
fi
if [[ $enable_quic == 1 ]]; then
  if ! bash "$stage/bundle/install.sh" companion-quic --binary "$quic_companion" --prefix "$prefix"; then
    fail 'core installed but selected QUIC companion admission failed; no QUIC Link created'
  fi
  printf '[OK] Selected pinned Hysteria helper installed; explicit QUIC Link setup is still required.\n'
fi
if [[ $prefix == /usr/local ]]; then
  if [[ -t 0 && -t 1 ]]; then
    "$prefix/bin/stl" menu
  else
    printf '[OK] Run sudo stl menu to create or manage tunnels.\n'
  fi
fi
exit 0
# Opaque archive bytes appended by scripts/build-artifacts.sh follow this line.
