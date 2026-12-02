#!/usr/bin/env bash
# The literal documentation contract: no artifact build, network or install.
# Also sourced by the full bootstrap regression to use the same commands.
set -Eeuo pipefail
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# Stable release bumps must keep the permanent first-hop install/update text.
mapfile -t published_commands < <(grep '^/usr/bin/env -i HOME=/ .*stl-bootstrap\.sh' "$repo/docs/INSTALL.md")
[[ ${#published_commands[@]} -eq 3 ]] || {
  echo 'INSTALL.md must contain three verified official commands (latest, exact, update).' >&2
  exit 1
}
# README exposes both complete Latest Stable Install and Update commands.
# Keep them byte-identical to the corresponding canonical INSTALL.md commands.
# All three canonical commands below remain independently tested.
mapfile -t readme_commands < <(grep '^/usr/bin/env -i HOME=/ .*stl-bootstrap\.sh' "$repo/README.md")
[[ ${#readme_commands[@]} -eq 2 ]] || {
  echo 'README must contain exactly two tested Latest Stable commands (install, update).' >&2
  exit 1
}
[[ ${readme_commands[0]} == "${published_commands[0]}" ]] || {
  echo 'README Install command differs from the tested INSTALL.md command.' >&2
  exit 1
}
[[ ${readme_commands[1]} == "${published_commands[2]}" ]] || {
  echo 'README Update command differs from the tested INSTALL.md command.' >&2
  exit 1
}
# Public commands must NEVER need a changing tag, branch or token.
# The immutable Stable asset itself pins the exact release tag.
stable_url='https://github.com/ach1992/simple-tun-link/releases/latest/download/stl-bootstrap.sh'
# The first-hop command substitution must finish with curl exit 0 and
# valid Bash syntax before it executes any part of the downloaded script.
for line in "${published_commands[@]}"; do
  [[ "$line" == '/usr/bin/env -i HOME=/ PATH=/usr/sbin:/usr/bin:/sbin:/bin TERM="${TERM-}" ${NO_COLOR+NO_COLOR=1} STL_NO_CLEAR="$([ "${STL_NO_CLEAR:-}" = 1 ] && printf 1)" /bin/bash -c '* &&
     "$line" == *'set -eo pipefail; umask 077; f=$(/usr/bin/mktemp); trap '* &&
     "$line" == *'/usr/bin/curl -q -fLSs --proto "=https" --proto-redir "=https" --connect-timeout 10 --max-time 45 '* &&
     "$line" == *' | /usr/bin/head -c 131073 > "$f"; [ -s "$f" ] && [ "$(/usr/bin/wc -c < "$f")" -le 131072 ] && /bin/bash -n "$f" && /bin/bash "$f" "$@"'* &&
     "$line" != *' | bash'* ]] || {
    echo 'Public installer must finish its bounded download before execution.' >&2
    exit 1
  }
done
for idx in 0 1 2; do
  public_cmd="${published_commands[$idx]}"
  if [[ "$idx" != 1 && "$public_cmd" =~ v[0-9]+\.[0-9]+\.[0-9]+ ]] ||
     [[ "$idx" == 1 && "$public_cmd" != *' stl v0.1.9' ]] ||
     [[ "$public_cmd" == *raw.githubusercontent.com* ]]; then
    echo 'Only the exact-version example may append an immutable release tag.' >&2
    exit 1
  fi
done
for line in "${published_commands[@]}"; do
  printf '%s\n' "$line" | bash -n
  [[ "$line" == *"$stable_url"* ]] || exit 1
done
root_line=$(grep '^/usr/bin/env -i HOME=/root .*fail SHA256_MISMATCH' "$repo/docs/INSTALL.md")
sudo_line=$(grep '^/usr/bin/sudo /usr/bin/env -i HOME=/root .*fail SHA256_MISMATCH' "$repo/docs/INSTALL.md")
[[ -n $root_line && $sudo_line == "/usr/bin/sudo $root_line" ]]
printf '%s\n' "$root_line" "$sudo_line" | bash -n
mirror_line=$(grep -m1 '^/usr/bin/env -i HOME=/ .*stl\.example\.com/install\.sh' "$repo/docs/MIRROR.md")
[[ -n $mirror_line ]]
printf '%s\n' "$mirror_line" | bash -n
echo 'DOCUMENTED_INSTALL_COMMANDS=PASS'
