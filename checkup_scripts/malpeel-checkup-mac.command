#!/bin/bash
# malpeel checkup for Mac. Read it before you run it.
# It ONLY LOOKS. It changes nothing, deletes nothing and sends nothing anywhere.
# It never asks for your password. If something claiming to be this asks for one, close it.
# It writes one text file to your Desktop. Drop that file on the malpeel page to read the results.
# The file lists program names, folders and your user name, so treat it as private.
#
# To run: open Terminal, type "bash " (with a space), drag this file in, then press Return.

out="$HOME/Desktop/malpeel-checkup.txt"
T=$'\t'
row() { local s="" a; for a in "$@"; do a=${a//[$'\t\r\n']/ }; s="$s${s:+$T}$a"; done; printf '%s\n' "$s"; }
hash_of() { [ -f "$1" ] && shasum -a 256 "$1" 2>/dev/null | cut -c1-64; }
sign_of() {
  [ -e "$1" ] || { echo missing; return; }
  local s; s=$(codesign -dvv "$1" 2>&1)
  if ! codesign --verify "$1" 2>/dev/null; then echo "unsigned or changed"
  elif printf '%s' "$s" | grep -q 'Authority='; then printf '%s' "$s" | sed -n 's/^Authority=/Valid /p' | head -n 1
  else echo "self-made signature"; fi
}
key() { /usr/libexec/PlistBuddy -c "Print :$2" "$1" 2>/dev/null; }

echo "Looking around. This takes a minute..." >&2
{
row MALPEEL-CHECKUP 1 mac
row info system "macOS $(sw_vers -productVersion)"
row info when "$(date +%Y-%m-%dT%H:%M:%S)"
row info admin "$([ "$(id -u)" = 0 ] && echo True || echo False)"

# Things that start by themselves
for f in "$HOME"/Library/LaunchAgents/*.plist /Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist; do
  [ -f "$f" ] || continue
  p=$(key "$f" Program); c="$p"; i=0
  while a=$(key "$f" "ProgramArguments:$i") && [ $i -lt 12 ]; do [ -z "$p" ] && p="$a"; c="$c $a"; i=$((i+1)); done
  row startup "$f" "$c" "$p" "$(hash_of "$p")" "$(sign_of "$p")"
done
crontab -l 2>/dev/null | grep -vE '^[[:space:]]*(#|$)' | while IFS= read -r l; do row cron "your crontab" "$l"; done
for f in "$HOME"/.zshrc "$HOME"/.zprofile "$HOME"/.zshenv "$HOME"/.bash_profile "$HOME"/.bashrc; do [ -f "$f" ] && grep -vE '^[[:space:]]*#' "$f" | grep -E 'curl|osascript|/tmp/|base64|nohup|/dev/tcp|python[0-9.]* -c' | while IFS= read -r l; do row "shell startup" "$f" "$l"; done; done

# Running programs outside the usual places
ps -axo comm= | sort -u | while IFS= read -r e; do
  case "$e" in /System/*|/usr/bin/*|/usr/sbin/*|/usr/libexec/*|/sbin/*|/bin/*|/Library/Apple/*|-*) continue ;; /*) row process "${e##*/}" "$e" "$e" "$(hash_of "$e")" "$(sign_of "$e")" ;; esac
done
lsof -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null | awk 'NR>1 {print $1 "\t" $9}' | sort -u | while IFS=$T read -r n a; do r=${a##*->}; row connection "$n" "${r%:*}" "${r##*:}"; done

# Settings malware likes to change
row setting "Gatekeeper" "$(spctl --status 2>&1 | head -n 1)"
row setting "System Integrity Protection" "$(csrutil status 2>&1 | head -n 1)"
profiles list 2>/dev/null | grep -i 'profileIdentifier' | while IFS= read -r l; do row profile "$l"; done
dscl . -list /Users UniqueID 2>/dev/null | awk '$2==0 && $1!="root" {print $1}' | while IFS= read -r u; do row "root account" "$u"; done
grep -vE '^[[:space:]]*(#|$)' /etc/hosts | while IFS= read -r l; do row hosts "$l"; done
for f in /tmp/* /tmp/.[!.]* /Users/Shared/* /Users/Shared/.[!.]* "$HOME"/.[!.]*; do [ -f "$f" ] && [ -x "$f" ] && row "temp program" "$f" "" "$f" "$(hash_of "$f")" "$(sign_of "$f")"; done
row end
} > "$out" 2>/dev/null
echo "Done. Saved to your Desktop as malpeel-checkup.txt" >&2
echo "Drop that file on the malpeel page to read the results." >&2
