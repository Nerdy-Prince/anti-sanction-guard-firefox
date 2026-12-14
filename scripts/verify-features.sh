#!/usr/bin/env bash
# Headless feature verification: launches the extension in a throwaway
# Firefox (no GUI window), waits for the background to inject, then reads
# the extension's own storage.local and prints the debug + identity fields.
set -u
ROOT="/home/nerdy-prince/Documents/Default Project/anti-sanction-guard-firefox"
WEBEXT="/home/nerdy-prince/.local/asg-tools/node_modules/.bin/web-ext"
PROF="$(mktemp -d /home/nerdy-prince/snap/firefox/common/asg-verify-XXXX)"
SECS="${1:-26}"

cd "$ROOT"
DISPLAY=:0.0 timeout "$SECS" "$WEBEXT" run \
  --source-dir . --firefox-profile "$PROF" --keep-profile-changes \
  --no-reload --no-input --args=-headless \
  --start-url "http://127.0.0.1:8002/" > /tmp/asg-verify-run.txt 2>&1

echo "=== install ==="
grep -aE "Installed .* as a temporary add-on" /tmp/asg-verify-run.txt | head -1

python3 - "$PROF" <<'PY'
import sqlite3, glob, sys, os, shutil, tempfile, re
prof=sys.argv[1]
fs=glob.glob(prof+"/storage/default/moz-extension*/idb/*.sqlite")
if not fs:
    print("NO STORAGE — background may not have run"); raise SystemExit
f=fs[0]; t=tempfile.mkdtemp()
shutil.copy(f, t+"/x.sqlite")
for e in ("-wal","-shm"):
    if os.path.exists(f+e): shutil.copy(f+e, t+"/x.sqlite"+e)
con=sqlite3.connect(t+"/x.sqlite"); con.text_factory=bytes
blobs=[r[0] for r in con.execute("select data from object_data")]
for idx,b in enumerate(blobs):
    runs=[x for x in re.findall(rb'[\x20-\x7e]{3,}', b)]
    joined=b" | ".join(runs).decode("latin-1")
    print("### row", idx, "###")
    print(joined[:2500])
PY
echo "=== done ==="
