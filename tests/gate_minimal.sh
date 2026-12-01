#!/bin/sh
# Minimal-scope reviews (prepare --minimal): the changed-line map, the recorded scope, the refusal with
# --full, and that a minimal review unlocks the push like any other.
# Pushes only to throwaway bare remotes under $T.
set -u
RW=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/rwtestmin.XXXXXX")
# Test a private copy of the plugin, so the results never depend on this checkout's state.
mkdir -p "$T/plugin" && cp -R "$RW/scripts" "$RW/hooks" "$T/plugin/"
RW="$T/plugin"
RV="$RW/scripts/ravenwatch.py"
unset RAVENWATCH_DISABLE RAVENWATCH_CHECKS_RUNNING XDG_CONFIG_HOME GIT_DIR GIT_WORK_TREE CDPATH
export GIT_CONFIG_NOSYSTEM=1
trap 'rm -rf "$T"' EXIT
export HOME="$T/home"; mkdir -p "$HOME"
P=push
cd "$T"
git init -q --bare -b main remote.git
git init -q -b main r && cd r
git config user.email t@example.com; git config user.name t
printf 'a\nb\nc\nd\ne\n' > x.py
printf 'gone\n' > old.py
git add .; git commit -qm one
git remote add origin "$T/remote.git"
git $P -q -u origin main
python3 "$RV" install-hook >/dev/null

okn=0; failn=0
ok() { okn=$((okn+1)); }
bad() { failn=$((failn+1)); echo "FAIL: $*"; }
latest_run() { echo ".git/ravenwatch/runs/$(cat .git/ravenwatch/runs/latest)"; }
map_has() { # expected-line
  grep -qxF "$1" "$(latest_run)/lines.txt" && ok || bad "lines.txt lacks [$1]: $(cat "$(latest_run)/lines.txt")"
}

# A change, a deletion, additions, a removed file, names git quotes or pads, and added lines that look
# like diff headers.
printf 'a\nB\nc\ne\nf\ng\n' > x.py
git rm -q old.py
printf '+++ b/fake.py\n@@ -1 +99,3 @@\ndiff --git a/z b/z\n' > 'sp ace.py'
printf 'q\n' > "$(printf 'ta\tb.py')"
git add .; git commit -qm two

python3 "$RV" prepare --minimal > "$T/ctx" 2>&1 || bad "prepare --minimal failed: $(cat "$T/ctx")"
map_has "$(printf 'x.py\t2,del@3,5-6')"
map_has "$(printf 'old.py\tdeleted')"
map_has "$(printf 'sp ace.py\t1-3')"
map_has "$(printf '"ta\\tb.py"\t1')"
grep -q 'fake.py\|^z' "$(latest_run)/lines.txt" && bad "header-like content read as a file" || ok
grep -q '^- scope: minimal .*lines.txt' "$T/ctx" && ok || bad "context lacks the minimal scope line"
grep -qx 'scope=minimal' "$(latest_run)/prepared" && ok || bad "prepared lacks scope=minimal"

# A minimal review unlocks the push, and the verdict says it was minimal.
python3 "$RV" mark --verdict pass > "$T/out" 2>&1 && ok || bad "mark after --minimal refused: $(cat "$T/out")"
grep -q 'changed lines only' "$T/out" && ok || bad "mark output doesn't say changed lines only: $(cat "$T/out")"
python3 "$RV" status > "$T/st" 2>&1
grep -qx 'scope: minimal' "$T/st" && ok || bad "status lacks scope: minimal: $(cat "$T/st")"
git $P -q origin main 2>"$T/err" && ok || bad "push after a minimal pass refused: $(cat "$T/err")"

# --since-last builds on a minimal review; the map only holds the new commit's lines.
printf 'a\nB\nc\ne\nf\ng\nh\n' > x.py
git commit -qam three
python3 "$RV" prepare --since-last --minimal > "$T/ctx" 2>&1 || bad "prepare --since-last --minimal failed"
[ "$(cat "$(latest_run)/lines.txt")" = "$(printf 'x.py\t7')" ] && ok \
  || bad "since-last map: $(cat "$(latest_run)/lines.txt")"

# A standard review records the standard scope and writes no map.
python3 "$RV" prepare > "$T/ctx" 2>&1
grep -qx -- '- scope: standard' "$T/ctx" && ok || bad "standard context lacks scope: standard"
[ ! -e "$(latest_run)/lines.txt" ] && ok || bad "standard review wrote a line map"
grep -qx 'scope=standard' "$(latest_run)/prepared" && ok || bad "prepared lacks scope=standard"

# --full has no diff to take lines from.
python3 "$RV" prepare --full --minimal > "$T/out" 2>&1
[ $? -eq 2 ] && grep -q -- '--minimal' "$T/out" && ok || bad "--full --minimal not refused: $(cat "$T/out")"

# Worktree: the map covers the uncommitted changes.
printf 'top\n' | cat - x.py > "$T/x" && cp "$T/x" x.py
python3 "$RV" prepare --worktree --minimal > "$T/ctx" 2>&1 || bad "prepare --worktree --minimal failed"
map_has "$(printf 'x.py\t1')"
git checkout -q -- x.py

# A file with very many changed ranges is collapsed to "whole diff".
python3 -c 'print("\n".join(str(i) for i in range(1000)))' > many.py
git add many.py; git commit -qm many
python3 -c 'print("\n".join(("x" if i % 3 == 0 else str(i)) for i in range(1000)))' > many.py
git commit -qam many2
python3 "$RV" prepare --base HEAD~1 --minimal > "$T/ctx" 2>&1
grep -q "$(printf '^many.py\tmany (334 ranges)')" "$(latest_run)/lines.txt" && ok \
  || bad "many ranges not collapsed: $(head -c 300 "$(latest_run)/lines.txt")"

echo "gate_minimal: passed=$okn failed=$failn"
[ "$failn" -eq 0 ]
