#!/usr/bin/env bash
# Tests de validation boîte noire : lance les binaires sur chaque cas de cases/ et compare
# stdout, stderr, code de retour et fichiers produits aux références.
#
# usage : validation/run.sh [-v] [-k] [FILTRE...]
#   -v  affiche les différences
#   -k  conserve les sorties dans validation/.out/
#   BIN_DIR=/chemin/vers/binaires (défaut : build/bin)
set -u
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

VERBOSE=0
KEEP=0
while getopts "vkh" o; do
    case "$o" in
    v) VERBOSE=1 ;;
    k) KEEP=1 ;;
    *)
        sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
        exit 1
        ;;
    esac
done
shift $((OPTIND - 1))

check_bin_dir || exit 2
OUT_ROOT="$VALIDATION_DIR/.out"
mkdir -p "$OUT_ROOT"
pass=0
fail=0
failed=""
for name in $(list_cases "$@"); do
    work="$OUT_ROOT/$name"
    run_case "$name" "$work"
    if compare_case "$name" "$work" "$VERBOSE" >"$OUT_ROOT/$name.report"; then
        pass=$((pass + 1))
        printf '  %-40s ok\n' "$name"
        [ $KEEP -eq 1 ] || rm -rf "$work"
    else
        fail=$((fail + 1))
        failed="$failed $name"
        printf '  %-40s FAIL\n' "$name"
        cat "$OUT_ROOT/$name.report"
    fi
    rm -f "$OUT_ROOT/$name.report"
done
[ $KEEP -eq 1 ] || rmdir "$OUT_ROOT" 2>/dev/null
echo
echo "$pass passed, $fail failed"
if [ $((pass + fail)) -eq 0 ]; then
    echo "no test case matched" >&2
    exit 2
fi
[ $fail -eq 0 ] || {
    echo "failed:$failed"
    exit 1
}
exit 0
