#!/usr/bin/env bash
# puts the project on GitHub
#
# the H-drive marks every file as executable, so instead of pushing from here this copies
# the files into a fresh clone in /tmp, fixes the permissions, commits and pushes.
# GitHub wants a personal access token as the password, not the account password.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_URL="${REPO_URL:-https://github.com/techiebhoyaariz-wq/Explainable-Modbus-TCP-IDS.git}"
WORK="/tmp/modbus-ids-publish"
source "$ROOT/scripts/env.sh"

# what goes on GitHub (no dataset, no work/, no installed packages)
FILES=(README.md run.py setup.sh demo.sh reproduce.sh modbus-ids publish.sh
       requirements.txt requirements-lock.txt pytest.ini .gitignore
       modbus_ids/*.py config/*.json tests/*.py scripts/*.py scripts/env.sh suricata
       ml_experiments/*.py ml_experiments/results ml_experiments/test_run
       evidence demo/expected original_code)
EXECUTABLE=(setup.sh demo.sh reproduce.sh modbus-ids publish.sh)

# old files I still have on the H-drive but don't want on GitHub
NOT_PUBLISHED=(scripts/show_alerts.py scripts/check_everything.py scripts/finalize_outputs.py
               scripts/make_report.py scripts/reproduce_and_verify.py
               ml_experiments/test_run/decision_tree_rules.txt demo/expected/alerts)

step "Copying the project into $WORK"
rm -rf "$WORK"
git clone -q "$REPO_URL" "$WORK" || { fail "couldn't clone $REPO_URL"; exit 1; }
cd "$WORK" && git rm -r -q . > /dev/null

cd "$ROOT" || exit 1
cp --parents -r "${FILES[@]}" "$WORK/" 2>/dev/null

cd "$WORK" || exit 1
rm -rf "${NOT_PUBLISHED[@]}"
find . -name __pycache__ -prune -exec rm -rf {} +
find . -path ./.git -prune -o -type d -exec chmod 755 {} + -o -type f -exec chmod 644 {} +
chmod 755 "${EXECUTABLE[@]}"

git add -A
git status --short
if [ -z "$(git config user.name)" ]; then
    git config user.name "Aariz"
    git config user.email "techiebhoyaariz-wq@users.noreply.github.com"
fi
git commit -q -m "${MESSAGE:-Update project}" || { ok "nothing has changed"; exit 0; }

read -r -p "Push this to GitHub now? [y/N] " answer
if [ "$answer" != "y" ]; then
    say "not pushed, it's ready in $WORK (cd $WORK && git push)"
    exit 0
fi
git push && ok "done"
