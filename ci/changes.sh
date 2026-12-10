#!/usr/bin/env bash
# Picks what CI runs, from the files a run changes. Writes to $GITHUB_OUTPUT:
#   code=true        any change that is not docs-only: format, analyze,
#                    publish checks and the publish dry run run
#   auth=true        run the dox_auth tests
#   permission=true  run the dox_permission tests and the "Generated models
#                    are up to date" check
# Docs-only files (*.md, LICENSE, skills/, example/) run nothing.
# A change in packages/dox-auth runs the tests of dox_auth and of
# dox_permission (it depends on dox_auth). A change only in
# packages/dox-permission runs the dox_permission tests. A change in
# .github/, ci/, bin/, the root pubspec.yaml, or any file not listed here,
# runs everything. A tag (a release) and a push to main run everything.
# A PR is compared with main.
#
# Env: GITHUB_REF_TYPE, GITHUB_REF and GITHUB_OUTPUT (set by GitHub
# Actions). Needs the full git history.
# Test the rules: printf 'a\nb\n' | ci/changes.sh --files
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "${1:-}" = "--files" ]; then
  files=$(cat)
  all=0
elif [ "${GITHUB_REF_TYPE:-}" = "tag" ] || [ "${GITHUB_REF:-}" = "refs/heads/main" ]; then
  files=""
  all=1
else
  files=$(git diff --name-only "$(git merge-base origin/main HEAD)" HEAD)
  all=0
fi

code=false auth=false permission=false
if [ "$all" = 1 ]; then
  code=true auth=true permission=true
fi
while IFS= read -r f; do
  case "$f" in
    '') ;;
    *.md | LICENSE | packages/*/LICENSE | packages/*/skills/* | packages/*/example/*) ;;
    packages/dox-auth/*) code=true auth=true permission=true ;;
    packages/dox-permission/*) code=true permission=true ;;
    *) code=true auth=true permission=true ;;
  esac
done <<< "$files"

echo "code=$code auth=$auth permission=$permission"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "code=$code"
    echo "auth=$auth"
    echo "permission=$permission"
  } >> "$GITHUB_OUTPUT"
fi
