#!/usr/bin/env bash
# Verify a SIGNED xpi installs PERMANENTLY (survives a restart), headlessly.
set -u
ROOT="/home/nerdy-prince/Documents/Default Project/anti-sanction-guard-firefox"
XPI="$ROOT/dist/anti-sanction-guard-firefox-3.3.0-signed.xpi"
ID="anti-sanction-guard@nerdy-prince"
PROF="/home/nerdy-prince/snap/firefox/common/asg-perm-test"
FF="/snap/firefox/current/usr/lib/firefox/firefox"

rm -rf "$PROF"; mkdir -p "$PROF/extensions"
cp "$XPI" "$PROF/extensions/$ID.xpi"
cat > "$PROF/user.js" <<EOF
user_pref("extensions.autoDisableScopes", 0);
user_pref("extensions.enabledScopes", 15);
user_pref("extensions.sideloadScopes", 15);
EOF

run_once () {
  DISPLAY=:0.0 timeout 18 "$FF" -no-remote -profile "$PROF" -headless >/dev/null 2>&1
  echo "ran ($1)"
}

echo "=== first launch (installs from the sideloaded signed xpi) ==="
run_once first
sleep 1
echo "=== second launch (proves it persisted across a restart) ==="
run_once second
sleep 1

echo "=== addon state from the profile (extensions.json) ==="
python3 - "$PROF" "$ID" <<'PY'
import json, sys, os
prof, aid = sys.argv[1], sys.argv[2]
ej = os.path.join(prof, "extensions.json")
if not os.path.exists(ej):
    print("NO extensions.json — could not confirm"); raise SystemExit
d = json.load(open(ej, encoding="utf-8"))
for a in d.get("addons", []):
    if a.get("id") == aid:
        print("id        :", a.get("id"))
        print("name      :", a.get("defaultLocale", {}).get("name"))
        print("version   :", a.get("version"))
        print("type      :", a.get("type"))
        print("active    :", a.get("active"))
        print("location  :", a.get("location"))   # app-profile/app-system = PERMANENT
        print("seen      :", a.get("seen"))
        print("signedState:", a.get("signedState"))  # 2 = signed
        print("hasSignedSig correct:", a.get("signedState") == 2)
        break
else:
    print("addon not found in extensions.json")
PY
echo "=== also confirm it wrote storage (ran for real) ==="
ls -d "$PROF"/storage/default/moz-extension* 2>/dev/null | head -1 || echo "(no storage yet)"
