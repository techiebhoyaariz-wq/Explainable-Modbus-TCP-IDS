#!/usr/bin/env bash
# Publish this project to GitHub with the right folder layout and file permissions.
#
#   ./publish.sh                       build /tmp/modbus-ids-publish, show what changed, ask before pushing
#   ./publish.sh --yes                 same, without asking
#
# What it does, in order:
#   1. clones your GitHub repository into /tmp (local disk, not the H-drive)
#   2. replaces its contents with the files that belong in git, keeping their folders
#      (no dataset, no work/, no installed packages; see FILES below)
#   3. sets permissions: 644 for files, 755 only for the scripts you run
#      (the H-drive marks every file executable, which is why git said "mode change 100644 => 100755")
#   4. commits, shows the summary, and pushes. GitHub asks for a username and a TOKEN, not your password.

set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_URL="${REPO_URL:-https://github.com/techiebhoyaariz-wq/Explainable-Modbus-TCP-IDS.git}"
WORK="/tmp/modbus-ids-publish"
# shellcheck source=scripts/env.sh
source "$ROOT/scripts/env.sh"

FILES=(run.py README.md requirements.txt requirements-lock.txt pytest.ini setup.sh demo.sh modbus-ids publish.sh .gitignore
       modbus_ids/*.py config/frozen_config.json config/experiment.json config/rule_metadata.json
       tests/*.py scripts/*.py scripts/env.sh suricata
       ml_experiments/*.py ml_experiments/results ml_experiments/test_run
       evidence demo/expected original_code)
EXECUTABLE=(setup.sh demo.sh modbus-ids publish.sh)
# Kept on your H-drive but not published: superseded or duplicate files.
# (docs/PAUL_REVIEW.md and ied_response_eval.py are simply not in FILES above.)
NOT_PUBLISHED=(scripts/show_alerts.py ml_experiments/test_run/decision_tree_rules.txt)

step "Cloning" "$REPO_URL"
rm -rf "$WORK"
git clone -q "$REPO_URL" "$WORK" || { fail "clone failed"; exit 1; }
cd "$WORK" && git rm -r -q --ignore-unmatch . >/dev/null

step "Copying" "project files with their folders"
cd "$ROOT" || exit 1
present=()
for f in "${FILES[@]}"; do [ -e "$f" ] && present+=("$f") || warn "not found, skipped: $f"; done
cp --parents -r "${present[@]}" "$WORK/"
cd "$WORK" || exit 1
rm -f "${NOT_PUBLISHED[@]}"
find . -path ./.git -prune -o -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null
find . -path ./.git -prune -o -type d -exec chmod 755 {} + -o -type f -exec chmod 644 {} +
chmod 755 "${EXECUTABLE[@]}" 2>/dev/null
big=$(find . -path ./.git -prune -o -type f -size +20M -print)
[ -n "$big" ] && { fail "files over 20 MB would be published: $big"; exit 1; }
git add -A
ok "$(git status --short | wc -l) changes, $(du -sh --exclude=.git . | cut -f1) in total"
git status --short | head -40 | sed 's/^/              /'

if [ -z "$(git config user.name)" ] || [ -z "$(git config user.email)" ]; then
    git config user.name "${GIT_NAME:-Aariz}"
    git config user.email "${GIT_EMAIL:-techiebhoyaariz-wq@users.noreply.github.com}"
fi
git commit -q -m "${MESSAGE:-Package layout, CLI, demo, Suricata rules and evidence}" || { ok "nothing to commit"; exit 0; }
if [ "${1:-}" != "--yes" ]; then
    printf '%14s' ""; read -r -p "Push this to GitHub now? [y/N] " ans
    [ "$ans" = y ] || [ "$ans" = Y ] || { say "Not pushed. It's ready in $WORK; run: cd $WORK && git push"; exit 0; }
fi
step "Pushing" "username: your GitHub username; password: paste a personal access token (it stays invisible)"
git push || { fail "push failed: GitHub needs a personal access token as the password, not your account password"; exit 1; }
ok "published: ${REPO_URL%.git}"
