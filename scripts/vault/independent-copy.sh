#!/usr/bin/env bash
set -euo pipefail

UPSTREAM_URL="${1:?upstream git URL required}"
SOURCE_SHA="${2:?pinned source commit required}"
DEST_REPO="${3:?destination owner/repository required}"
VISIBILITY="${4:-private}"
DEFAULT_BRANCH="${5:?source default branch required}"

if [[ ! "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo "Invalid source commit SHA" >&2
  exit 2
fi
if [[ ! "$UPSTREAM_URL" =~ ^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.git$ ]]; then
  echo "Only public GitHub HTTPS repositories are supported by this worker" >&2
  exit 2
fi
if [[ ! "$DEST_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "Invalid destination owner/repository" >&2
  exit 2
fi
if [[ "$VISIBILITY" != "private" && "$VISIBILITY" != "public" ]]; then
  echo "Visibility must be private or public" >&2
  exit 2
fi

command -v gh >/dev/null
command -v git >/dev/null
: "${GH_TOKEN:?Set GH_TOKEN to an authorized GitHub token}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
SOURCE_DIR="$WORK_DIR/source.git"
DEST_URL="https://github.com/$DEST_REPO.git"

git clone --mirror "$UPSTREAM_URL" "$SOURCE_DIR"
git -C "$SOURCE_DIR" cat-file -e "${SOURCE_SHA}^{commit}"
ACTUAL_DEFAULT_SHA="$(git -C "$SOURCE_DIR" rev-parse "refs/heads/$DEFAULT_BRANCH")"
if [[ "$ACTUAL_DEFAULT_SHA" != "$SOURCE_SHA" ]]; then
  echo "Upstream default branch moved since catalog capture; refresh and re-review the pin before copying." >&2
  exit 7
fi

# Refuse to call a snapshot complete when submodules have not been preserved separately.
if git -C "$SOURCE_DIR" cat-file -e "${SOURCE_SHA}:.gitmodules" 2>/dev/null; then
  echo "Source revision contains submodules; separate submodule preservation is required." >&2
  exit 6
fi

ARCHIVE_SHA256="$(git -C "$SOURCE_DIR" archive --format=tar "$SOURCE_SHA" | sha256sum | awk '{print $1}')"
LFS_PRESENT=false
while IFS= read -r attributes_path; do
  if git -C "$SOURCE_DIR" show "${SOURCE_SHA}:$attributes_path" | grep -Eq 'filter=lfs'; then
    LFS_PRESENT=true
    break
  fi
done < <(git -C "$SOURCE_DIR" ls-tree -r --name-only "$SOURCE_SHA" | grep -E '(^|/)\.gitattributes

# Refuse to overwrite an existing destination.
if gh repo view "$DEST_REPO" >/dev/null 2>&1; then
  echo "Destination already exists; refusing to overwrite: $DEST_REPO" >&2
  exit 3
fi

gh repo create "$DEST_REPO" "--$VISIBILITY" \
  --description "OMEGA independent frozen source snapshot; upstream sync disabled."

# Copy all branches and tags as they existed at the pinned capture point.
# The new repository is standalone; no upstream remote or sync job is configured.
git -C "$SOURCE_DIR" push --mirror "$DEST_URL"

# Preserve Git LFS objects when the captured repository contains LFS files.
if [[ "$LFS_PRESENT" == "true" ]]; then
  git lfs version >/dev/null
  git -C "$SOURCE_DIR" lfs fetch --all origin
  git -C "$SOURCE_DIR" lfs push --all "$DEST_URL"
fi

gh repo edit "$DEST_REPO" --default-branch "$DEFAULT_BRANCH"

DEST_META="$(gh api "repos/$DEST_REPO")"
if [[ "$(printf '%s' "$DEST_META" | jq -r '.fork')" != "false" ]]; then
  echo "Destination is unexpectedly marked as a fork" >&2
  exit 4
fi
REMOTE_SHA="$(git ls-remote "$DEST_URL" "refs/heads/$DEFAULT_BRANCH" | awk '{print $1}')"
if [[ "$REMOTE_SHA" != "$SOURCE_SHA" ]]; then
  echo "Destination default-branch verification failed: expected $SOURCE_SHA, got $REMOTE_SHA" >&2
  exit 5
fi
SOURCE_REFS="$(git -C "$SOURCE_DIR" for-each-ref --format='%(objectname) %(refname)' refs/heads refs/tags | sort)"
DEST_REFS="$(git ls-remote "$DEST_URL" 'refs/heads/*' 'refs/tags/*' | awk '{print $1" "$2}' | sort)"
if [[ "$SOURCE_REFS" != "$DEST_REFS" ]]; then
  echo "Destination branch/tag refs do not match the captured source refs." >&2
  exit 8
fi

printf 'VERIFIED\nsource=%s\ncommit=%s\ndestination=%s\nvisibility=%s\narchive_sha256=%s\nlfs_objects_copied=%s\ndefault_branch=%s\n' \
  "$UPSTREAM_URL" "$SOURCE_SHA" "$DEST_REPO" "$VISIBILITY" "$ARCHIVE_SHA256" "$LFS_PRESENT" "$DEFAULT_BRANCH"
 || true)

# Refuse to overwrite an existing destination.
if gh repo view "$DEST_REPO" >/dev/null 2>&1; then
  echo "Destination already exists; refusing to overwrite: $DEST_REPO" >&2
  exit 3
fi

gh repo create "$DEST_REPO" "--$VISIBILITY" \
  --description "OMEGA independent frozen source snapshot; upstream sync disabled."

# Copy only the pinned commit to a dedicated branch; do not mirror moving upstream refs.
git -C "$SOURCE_DIR" push "$DEST_URL" \
  "${SOURCE_SHA}:refs/heads/omega-snapshot"

# Preserve Git LFS objects when the pinned source tree declares LFS files.
if [[ "$LFS_PRESENT" == "true" ]]; then
  git lfs version >/dev/null
  git -C "$SOURCE_DIR" lfs fetch origin "$SOURCE_SHA"
  git -C "$SOURCE_DIR" lfs push --all "$DEST_URL"
fi

gh repo edit "$DEST_REPO" --default-branch omega-snapshot

DEST_META="$(gh api "repos/$DEST_REPO")"
if [[ "$(printf '%s' "$DEST_META" | jq -r '.fork')" != "false" ]]; then
  echo "Destination is unexpectedly marked as a fork" >&2
  exit 4
fi
REMOTE_SHA="$(git ls-remote "$DEST_URL" refs/heads/omega-snapshot | awk '{print $1}')"
if [[ "$REMOTE_SHA" != "$SOURCE_SHA" ]]; then
  echo "Destination verification failed: expected $SOURCE_SHA, got $REMOTE_SHA" >&2
  exit 5
fi

printf 'VERIFIED\nsource=%s\ncommit=%s\ndestination=%s\nvisibility=%s\narchive_sha256=%s\nlfs_objects_copied=%s\n' \
  "$UPSTREAM_URL" "$SOURCE_SHA" "$DEST_REPO" "$VISIBILITY" "$ARCHIVE_SHA256" "$LFS_PRESENT"
