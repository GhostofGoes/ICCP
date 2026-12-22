#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Fails when a change edits CHANGELOG.md by hand. Releasaurus writes that file
# on its release branch (releasaurus-release-*), and this script permits that
# branch.
set -euo pipefail

branch="${GITHUB_HEAD_REF:-$(git symbolic-ref --quiet --short HEAD 2> /dev/null || true)}"
if [[ "$branch" == releasaurus-release-* ]]; then
    exit 0
fi

fail() {
    echo "error: Releasaurus writes CHANGELOG.md. Do not edit it by hand." >&2
    echo "       The changelog comes from the commit subjects." >&2
    exit 1
}

# A pull request in CI: the checkout is the merge commit, and its first parent
# is the base branch. lint.yml fetches two commits for this comparison.
if [[ "${GITHUB_EVENT_NAME:-}" == "pull_request" ]] && git rev-parse --verify --quiet 'HEAD^2' > /dev/null; then
    if [[ -n "$(git diff --name-only 'HEAD^1' HEAD -- CHANGELOG.md)" ]]; then
        fail
    fi
    exit 0
fi

# A merge: the staged file is the file of the merged commit, so the merge
# itself adds no edit by hand.
if git rev-parse --verify --quiet MERGE_HEAD > /dev/null \
    && git diff --cached --quiet MERGE_HEAD -- CHANGELOG.md \
    && git diff --quiet -- CHANGELOG.md \
    && [[ -z "$(git ls-files --others -- CHANGELOG.md)" ]]; then
    exit 0
fi

# A local commit, or a run on all files: the index and the working tree.
if [[ -n "$(git status --porcelain -- CHANGELOG.md)" ]]; then
    fail
fi
