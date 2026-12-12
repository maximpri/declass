#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Record a local qualification run. Compare the commit across native hosts.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
commit=$(git rev-parse HEAD)
clean() { [ "$(git rev-parse HEAD)" = "$commit" ] && [ -z "$(git status --porcelain)" ]; }
clean || { echo "qualification requires a clean, committed checkout" >&2; exit 1; }
host=$(rustc -vV | sed -n 's/^host: //p')
case "$host" in
    aarch64-apple-darwin|x86_64-apple-darwin|aarch64-unknown-linux-gnu|x86_64-unknown-linux-gnu) ;;
    *) echo "Unsupported host: $host" >&2; exit 1 ;;
esac
root="$PWD/dist/qualification/$commit"
mkdir -p "$root"
out=$(mktemp -d "$root/$host.XXXXXXXX")
echo "Qualification evidence in $out"
{ printf 'commit %s\n' "$commit"; date -u; uname -smr; rustc -vV; } >"$out/host.txt"
printf 'check\texit\tseconds\tcommand\n' >"$out/results.tsv"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/qualification}"
step() {
    local name=$1 start=$SECONDS status=0
    shift
    printf '== %s\n' "$name"
    "$@" >"$out/$name.log" 2>&1 || status=$?
    {
        printf '%s\t%d\t%d\t' "$name" "$status" "$((SECONDS-start))"
        printf '%q ' "$@"
        printf '\n'
    } >>"$out/results.tsv"
    [ "$status" -eq 0 ] || { echo "$name failed, see $out/$name.log" >&2; exit "$status"; }
    clean || { echo "checkout changed during $name" >&2; exit 1; }
}
step gate tools/gate.sh
step fuzz tools/fuzz.sh 60
step linux tools/linux-check.sh
for arch in amd64 arm64; do
    step "linux-$arch" tools/release-platform-check.sh --platform "linux/$arch" \
        --rust 1.90.0 --target-dir "$PWD/target/qualification-linux-$arch"
done
step package ./cicd.sh build --targets host --out "$out/unsigned"
printf '%s %s\n' "$commit" "$host" >"$out/passed"
echo "Host checks passed for $host. Require matching native evidence for each release target."
