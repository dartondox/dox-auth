#!/usr/bin/env bash
# Finds the package of a release tag. Each package has its own version and
# its own tags: <package>-v<version>, eg. dox_auth-v3.2.4 or
# dox_permission-v0.0.1. The version must be the one in
# packages/<folder>/pubspec.yaml.
# Saves PACKAGES (folder:package, only this package) and VERSION in
# $GITHUB_ENV, so the next steps of the job can use them.
#
# Env: GITHUB_REF_NAME (the tag) and GITHUB_ENV (set by GitHub Actions).
set -euo pipefail
cd "$(dirname "$0")/.."

tag=${GITHUB_REF_NAME:?GITHUB_REF_NAME is empty}
package=${tag%%-v*}
version=${tag#*-v}
entry=$(python3 bin/publish_order.py | grep -E ":${package}\$") || {
  echo "::error::tag $tag: no package $package in packages/"
  exit 1
}
folder=${entry%%:*}
v=$(sed -nE 's/^version:[[:space:]]*([^[:space:]]+).*/\1/p' "packages/$folder/pubspec.yaml")
if [ "$v" != "$version" ]; then
  echo "::error::tag $tag, but packages/$folder/pubspec.yaml has version $v"
  exit 1
fi
echo "$entry $version"
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "PACKAGES=$entry" >> "$GITHUB_ENV"
  echo "VERSION=$version" >> "$GITHUB_ENV"
fi
