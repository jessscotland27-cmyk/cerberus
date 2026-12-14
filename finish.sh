#!/usr/bin/env bash
set -Eeuo pipefail
cd "$HOME/cerberus"
OWNER="$(gh api user --jq .login)"
REPO="cerberus"

echo "[1/6] visibility -> public"
gh repo edit "$OWNER/$REPO" --visibility public --accept-visibility-change-consequences || true

echo "[2/6] Cargo profile -> thin LTO"
python3 - <<'PY'
import re
s = open("Cargo.toml").read()
new = '[profile.release]\nopt-level = 2\nlto = "thin"\ncodegen-units = 4\nstrip = "symbols"\n'
if "[profile.release]" in s:
    s = re.sub(r"\[profile\.release\][^\[]*", new, s, flags=re.S)
else:
    s += "\n" + new
open("Cargo.toml", "w").write(s)
PY

echo "[3/6] docs owner"
sed -i "s|REPLACE_OWNER|$OWNER|g; s|REPLACE_REPO|$REPO|g" docs/index.html

echo "[4/6] release permission"
python3 - <<'PY'
s = open(".github/workflows/build.yml").read()
if "contents: write" not in s:
    s = s.replace("  linux:\n    runs-on: ubuntu-latest\n",
                  "  linux:\n    runs-on: ubuntu-latest\n    permissions: { contents: write }\n")
open(".github/workflows/build.yml", "w").write(s)
PY

echo "[5/6] commit + push"
git add -A
git -c user.name=cerberus -c user.email=cerberus@localhost commit -m "ci: public, thin lto, pages enable" || echo "nothing to commit"
git push

echo "[6/6] enable Pages"
sleep 3
gh api -X POST "repos/$OWNER/$REPO/pages" -f build_type=workflow 2>/dev/null \
  || gh api -X PUT "repos/$OWNER/$REPO/pages" -f build_type=workflow 2>/dev/null \
  || echo "[warn] Pages refused again — enable in Settings -> Pages -> Source: GitHub Actions"

echo
echo "repo:  https://github.com/$OWNER/$REPO"
echo "pages: https://$OWNER.github.io/$REPO/"
