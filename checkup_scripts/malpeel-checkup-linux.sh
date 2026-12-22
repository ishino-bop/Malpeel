#!/bin/bash
# malpeel checkup for Linux. Read it before you run it.
# It ONLY LOOKS. It changes nothing, deletes nothing and sends nothing anywhere.
# It writes one text file next to where you run it. Drop that file on the malpeel page to read the results.
# The file lists program names, folders and your user name, so treat it as private.
#
# To run:  bash malpeel-checkup-linux.sh        (with sudo in front, it sees more)

out="malpeel-checkup.txt"
T=$'\t'
row() { local s="" a; for a in "$@"; do a=${a//[$'\t\r\n']/ }; s+="${s:+$T}$a"; done; printf '%s\n' "$s"; }
hash_of() { [ -f "$1" ] && sha256sum -- "$1" 2>/dev/null | cut -c1-64; }
owner_of() {   # does the system's package manager know this file?
  [ -e "$1" ] || { echo missing; return; }
  case "$1" in /lib/*|/bin/*|/sbin/*|/lib64/*) [ -L "/$(printf %s "$1" | cut -d/ -f2)" ] && set -- "/usr$1" ;; esac
  if command -v dpkg-query >/dev/null; then dpkg-query -S "$1" >/dev/null 2>&1 || dpkg-query -S "${1#/usr}" >/dev/null 2>&1 && echo package || echo unowned
  elif command -v rpm >/dev/null; then rpm -qf "$1" >/dev/null 2>&1 && echo package || echo unowned
  elif command -v pacman >/dev/null; then pacman -Qo "$1" >/dev/null 2>&1 && echo package || echo unowned
  else echo unknown; fi
}
lines() { grep -vE '^[[:space:]]*(#|$)' "$1" 2>/dev/null | head -n 200; }

echo "Looking around. This takes a minute..." >&2
{
row MALPEEL-CHECKUP 1 linux
row info system "$( (. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME") )"
row info when "$(date +%Y-%m-%dT%H:%M:%S)"
row info admin "$([ "$(id -u)" = 0 ] && echo True || echo False)"

# Things that start by themselves
crontab -l 2>/dev/null | grep -vE '^[[:space:]]*(#|$)' | while IFS= read -r l; do row cron "your crontab" "$l"; done
for f in /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/*; do [ -f "$f" ] && lines "$f" | while IFS= read -r l; do row cron "$f" "$l"; done; done
for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/init.d/* /etc/profile.d/*; do [ -f "$f" ] && [ "$(owner_of "$f")" = unowned ] && row startup "$f" "$(lines "$f" | head -n 5 | tr '\n' ';')" "$f" "$(hash_of "$f")" unowned; done
for f in /etc/systemd/system/*.service /usr/lib/systemd/system/*.service /lib/systemd/system/*.service "$HOME"/.config/systemd/user/*.service; do
  [ -f "$f" ] || continue
  case "$f" in /lib/*) [ -L /lib ] && continue ;; esac
  own=$(owner_of "$f"); [ "$own" = package ] && continue
  c=$(sed -n 's/^ExecStart=[-@:+!]*//p' "$f" | head -n 1); p=${c%% *}
  row service "$f" "$c" "$p" "$(hash_of "$p")" "$(owner_of "$p")"
done
for f in "$HOME"/.config/autostart/*.desktop /etc/xdg/autostart/*.desktop; do [ -f "$f" ] && [ "$(owner_of "$f")" != package ] && row startup "$f" "$(sed -n 's/^Exec=//p' "$f" | head -n 1)"; done
for f in "$HOME"/.bashrc "$HOME"/.profile "$HOME"/.bash_profile "$HOME"/.zshrc /etc/rc.local; do lines "$f" | grep -E 'curl|wget|/tmp/|/dev/shm|base64|nohup|/dev/tcp|python[0-9.]* -c' | while IFS= read -r l; do row "shell startup" "$f" "$l"; done; done
[ -s /etc/ld.so.preload ] && row preload /etc/ld.so.preload "$(tr '\n' ' ' < /etc/ld.so.preload)"

# Running programs from odd places, or deleted after starting
for d in /proc/[0-9]*; do
  e=$(readlink "$d/exe" 2>/dev/null) || continue
  [ -n "$e" ] || continue
  case "$e" in
    /usr/*|/bin/*|/sbin/*|/lib*|/snap/*|/opt/*|/nix/*) case "$e" in *" (deleted)") ;; *) continue ;; esac ;;
  esac
  h=$(sha256sum "$d/exe" 2>/dev/null | cut -c1-64)
  row process "$(cat "$d/comm" 2>/dev/null)" "$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null | cut -c1-400)" "$e" "$h" ""
done
command -v ss >/dev/null && ss -Htnp state established 2>/dev/null | awk '{print $4 "\t" $5}' | sort -u | while IFS=$T read -r r p; do row connection "$(printf %s "$p" | sed -n 's/.*(("\([^"]*\)".*/\1/p')" "${r%:*}" "${r##*:}"; done

# Accounts and settings
awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd | while IFS= read -r u; do row "root account" "$u"; done
for f in "$HOME"/.ssh/authorized_keys /root/.ssh/authorized_keys; do lines "$f" | while IFS= read -r l; do row "ssh key" "$f" "$(printf %s "$l" | awk '{print $NF}')"; done; done
lines /etc/hosts | while IFS= read -r l; do row hosts "$l"; done
for f in /tmp/* /tmp/.[!.]* /var/tmp/* /dev/shm/* /dev/shm/.[!.]*; do [ -f "$f" ] && [ -x "$f" ] && row "temp program" "$f" "$(head -c 4 "$f" 2>/dev/null | tr -cd 'A-Z#!')" "$f" "$(hash_of "$f")" ""; done
row end
} > "$out" 2>/dev/null
echo "Done. Saved to $PWD/$out" >&2
echo "Drop that file on the malpeel page to read the results." >&2
