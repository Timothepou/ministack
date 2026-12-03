#!/usr/bin/env bash
# Régénère les sorties de référence (expected.*) à partir des binaires C.
#
# ATTENTION : les références définissent le comportement attendu. Ne lancer ce script
# qu'avec les binaires de l'implémentation C d'origine, jamais avec un portage.
#
# usage : validation/regen.sh [FILTRE...]
set -u
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

check_bin_dir || exit 2
echo "regenerating references with binaries from $BIN_DIR" >&2
tmp="$VALIDATION_DIR/.out/regen"
n=0
for name in $(list_cases "$@"); do
    dir="$CASES_DIR/$name"
    run_case "$name" "$tmp"
    cp "$tmp/stdout" "$dir/expected.stdout"
    cp "$tmp/stderr" "$dir/expected.stderr"
    cp "$tmp/status" "$dir/expected.status"
    rm -rf "$dir/expected.files"
    if [ -n "$(ls -A "$tmp/out")" ]; then
        mkdir -p "$dir/expected.files"
        cp "$tmp/out"/* "$dir/expected.files/"
    fi
    printf '  %-40s status %s\n' "$name" "$(cat "$tmp/status")"
    n=$((n + 1))
done
rm -rf "$VALIDATION_DIR/.out"
echo "$n case(s) regenerated"
