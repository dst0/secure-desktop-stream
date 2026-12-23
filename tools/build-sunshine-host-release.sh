#!/usr/bin/env bash
# Builds the Sunshine host release of one commit of this repository and prints its SHA-256.
# Runs on a disposable Linux machine: .github/workflows/sunshine-host-release.yml.
# `sds-installer fleet-install-release` installs the result by that commit and SHA-256.
# Usage: build-sunshine-host-release.sh <full commit id> <new output directory>
set -euo pipefail

BASE_IMAGE='ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd'
ARCHIVE_NAME='sunshine-host-release.tar.gz'

die() { echo "error: $*" >&2; exit 1; }

commit=${1-}
out=${2-}
[[ $commit =~ ^[0-9a-f]{40}$ ]] || die "a full 40-character commit id is required, got '$commit'"
[[ -n $out ]] || die "an output directory is required"
[[ ! -e $out ]] || die "output directory $out already exists"

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
sunshine=$root/sunshine
head=$(git -C "$root" rev-parse HEAD)
[[ $head == "$commit" ]] || die "the checkout is at $head, not at $commit"
# Also lists a submodule that is at another commit than the pinned one, or has changed files.
changes=$(git -C "$root" status --porcelain --ignore-submodules=none)
[[ -z $changes ]] || die "the checkout has uncommitted changes: $changes"
sunshine_commit=$(git -C "$root" rev-parse --verify "$commit:sunshine")
sunshine_head=$(git -C "$sunshine" rev-parse HEAD)
[[ $(git -C "$sunshine" rev-parse --show-toplevel) != "$root" && $sunshine_head == "$sunshine_commit" ]] ||
  die "the sunshine submodule is not checked out at $sunshine_commit"
version=$(git -C "$sunshine" show "$sunshine_commit:VERSION.txt" | tr -d '[:space:]')
version=${version#[vV]}
[[ $version =~ ^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$ ]] || die "invalid version in sunshine/VERSION.txt: '$version'"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
src=$work/src
pkg=$work/pkg
mkdir -- "$src" "$pkg"
# Only tracked files enter the build, without any .git directory.
git -C "$sunshine" ls-files --recurse-submodules -z |
  tar -C "$sunshine" --null --verbatim-files-from -T - -cf - | tar -C "$src" -xf -

image=sds-sunshine-host-release:$sunshine_commit
docker build --pull -t "$image" -f - "$src" <<DOCKERFILE
FROM $BASE_IMAGE
COPY . /src
RUN cd /src && bash scripts/linux_build.sh --step=deps --skip-cuda --sudo-off && rm -rf /src
DOCKERFILE

cpus=$(nproc 2>/dev/null || echo 2)
in_container() {
  docker run --rm --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt=no-new-privileges \
    -v "$src:/src" -w /src -e HOME=/tmp "$@"
}
in_container "$image" npm ci --ignore-scripts
in_container -e BUILD_VERSION="$version" -e BRANCH=main \
  -e SDS_BUILD_COMMIT="$sunshine_commit" -e SDS_BUILD_VERSION="$version" \
  -e SDS_CPUS="$cpus" -e CARGO_BUILD_JOBS="$cpus" -e SDS_RUN_TESTS=0 \
  "$image" bash -c "$(cat -- "$root/tools/sunshine-container-build.sh")"

stage=$src/build/stage-release
install -m 0755 "$stage/usr/bin/sunshine" "$pkg/sunshine"
cp -RP "$stage/usr/share/sunshine" "$pkg/assets"
[[ -z $(find "$pkg/assets" -type l -print -quit) ]] || die "refusing a symlink inside the assets"
grep -qaF -- "$sunshine_commit" "$pkg/sunshine" || die "the binary does not carry commit $sunshine_commit"

sha256() { sha256sum "$@" | awk '{print $1}'; }
bin_sha=$(sha256 "$pkg/sunshine")
assets_sha=$(cd -- "$pkg/assets" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256)
printf '%s  sunshine\n%s  assets-manifest\n' "$bin_sha" "$assets_sha" > "$pkg/SHA256SUMS"

mkdir -p -- "$out"
tar -C "$pkg" --sort=name --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX \
  --mtime="@$(git -C "$root" show -s --format=%ct "$commit")" -cf - sunshine assets SHA256SUMS |
  gzip -n > "$out/$ARCHIVE_NAME"
sha=$(sha256 "$out/$ARCHIVE_NAME")

printf 'commit=%s\nsunshine_commit=%s\nversion=%s\nsha256=%s\n' "$commit" "$sunshine_commit" "$version" "$sha" |
  tee -a "${GITHUB_OUTPUT:-/dev/null}"
