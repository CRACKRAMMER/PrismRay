#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build and publish jobs run on separate runners. Only the observed base crosses jobs.
set -euo pipefail

operation=${1:?expected snapshot or publish}
remote=${2:?missing remote}
site=${3:?missing site directory}
ref=refs/heads/gh-pages
export GIT_TERMINAL_PROMPT=0

remote_git() {
  git -c credential.helper= -c 'credential.https://github.com.helper=!gh auth git-credential' "$@"
}

valid_commit() {
  [[ "$1" =~ ^[0-9a-f]{40}$ && ! "$1" =~ ^0+$ ]]
}

case "$operation" in
  snapshot)
    mkdir "$site"
    if listing="$(remote_git ls-remote --exit-code --refs "$remote" "$ref")"; then
      base="${listing%%$'\t'*}"
      if ! valid_commit "$base" || [[ "$listing" != "$base"$'\t'"$ref" ]]; then
        echo "Unexpected gh-pages reference" >&2
        exit 1
      fi
      remote_git clone --quiet --no-tags --depth 1 --branch gh-pages -- "$remote" "$site"
      if [[ "$(git -C "$site" rev-parse --verify HEAD)" != "$base" ]]; then
        echo "gh-pages changed during checkout. Rebuild from a fresh snapshot." >&2
        exit 1
      fi
      printf '%s\n' "$base"
    else
      status=$?
      # An unreachable repository must never authorize an empty site.
      if [[ "$status" != 2 ]]; then exit "$status"; fi
      echo absent
    fi
    ;;
  publish)
    base=${4:?missing build snapshot}
    message=${5:?missing commit message}
    if [[ "$base" == absent ]]; then
      base=''
    elif ! valid_commit "$base"; then
      echo "Invalid gh-pages build snapshot" >&2
      exit 1
    fi
    cd "$site"
    test ! -e .git
    git init -q -b gh-pages
    git add -A
    git -c user.name='github-actions[bot]' \
      -c user.email='41898282+github-actions[bot]@users.noreply.github.com' commit -q -m "$message"
    if ! remote_git push "--force-with-lease=refs/heads/gh-pages:$base" "$remote" HEAD:refs/heads/gh-pages; then
      # A retry can follow a successful push and a failed asset upload.
      remote_git fetch --quiet --no-tags --depth 1 "$remote" "$ref"
      actual="$(git rev-parse --verify FETCH_HEAD)"
      remote_tree="$(git rev-parse --verify 'FETCH_HEAD^{tree}')"
      local_tree="$(git rev-parse --verify 'HEAD^{tree}')"
      if [[ "$actual" == "$base" || "$remote_tree" != "$local_tree" ]]; then
        echo "Cannot publish this snapshot. Re-run all jobs to merge the latest gh-pages." >&2
        exit 1
      fi
      echo "The identical site is already published. Continuing with release assets."
    fi
    ;;
  *)
    echo "Expected snapshot or publish" >&2
    exit 1
    ;;
esac
