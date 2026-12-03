# Fonctions communes aux scripts de validation (sourcé par run.sh et regen.sh).
# Compatible bash 3.2 (macOS) et bash 5 (Linux).

VALIDATION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASES_DIR="$VALIDATION_DIR/cases"
INPUTS_DIR="$VALIDATION_DIR/inputs"
BIN_DIR="${BIN_DIR:-$VALIDATION_DIR/../build/bin}"
TOOLS="pktdump pktgen stacksim routecalc ipfrag"

check_bin_dir() {
    local t
    if [ ! -d "$BIN_DIR" ]; then
        echo "error: BIN_DIR '$BIN_DIR' does not exist (run 'make' first)" >&2
        return 1
    fi
    BIN_DIR="$(cd "$BIN_DIR" && pwd)"
    for t in $TOOLS; do
        if [ ! -x "$BIN_DIR/$t" ]; then
            echo "error: missing executable $BIN_DIR/$t" >&2
            return 1
        fi
    done
}

# Liste des cas, éventuellement filtrés par sous-chaîne (arguments).
list_cases() {
    local d name f keep
    for d in "$CASES_DIR"/*/; do
        name="$(basename "$d")"
        [ -f "$d/cmd" ] || continue
        if [ $# -eq 0 ]; then
            echo "$name"
            continue
        fi
        keep=0
        for f in "$@"; do
            case "$name" in *"$f"*) keep=1 ;; esac
        done
        [ $keep -eq 1 ] && echo "$name"
    done
}

# Remplace les chemins absolus variables par $IN et $OUT.
normalize() { # fichier, répertoire de travail
    local file="$1" work="$2"
    sed -e "s#$INPUTS_DIR#\$IN#g" -e "s#$work/out#\$OUT#g" "$file" >"$file.norm"
    mv "$file.norm" "$file"
}

# Exécute un cas dans work/ : work/stdout, work/stderr, work/status, work/out/*.
run_case() { # nom du cas, répertoire de travail
    local name="$1" work="$2" dir="$CASES_DIR/$1" stdin=/dev/null status
    rm -rf "$work"
    mkdir -p "$work/out"
    [ -f "$dir/stdin" ] && stdin="$dir/stdin"
    (
        cd "$work/out" &&
            env PATH="$BIN_DIR:$PATH" IN="$INPUTS_DIR" OUT="$work/out" LC_ALL=C \
                bash -c "$(cat "$dir/cmd")"
    ) <"$stdin" >"$work/stdout" 2>"$work/stderr"
    status=$?
    echo "$status" >"$work/status"
    normalize "$work/stdout" "$work"
    normalize "$work/stderr" "$work"
}

# Compare les résultats de work/ aux références ; affiche les écarts. 0 si identique.
compare_case() { # nom du cas, répertoire de travail, verbeux (0/1)
    local name="$1" work="$2" verbose="$3" dir="$CASES_DIR/$1" ok=0 part f base
    for part in stdout stderr status; do
        if ! cmp -s "$dir/expected.$part" "$work/$part"; then
            ok=1
            echo "    $part differs"
            if [ "$verbose" -eq 1 ]; then
                diff -u "$dir/expected.$part" "$work/$part" | sed 's/^/      /' | head -60
            fi
        fi
    done
    if [ -d "$dir/expected.files" ]; then
        for f in "$dir/expected.files"/*; do
            [ -e "$f" ] || continue
            base="$(basename "$f")"
            if [ ! -f "$work/out/$base" ]; then
                ok=1
                echo "    file $base missing"
            elif ! cmp -s "$f" "$work/out/$base"; then
                ok=1
                echo "    file $base differs"
                if [ "$verbose" -eq 1 ]; then
                    cmp -l "$f" "$work/out/$base" 2>&1 | head -10 | sed 's/^/      /'
                fi
            fi
        done
    fi
    for f in "$work/out"/*; do
        [ -e "$f" ] || continue
        base="$(basename "$f")"
        if [ ! -f "$dir/expected.files/$base" ]; then
            ok=1
            echo "    unexpected file $base"
        fi
    done
    return $ok
}
