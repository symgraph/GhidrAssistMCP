#!/bin/bash
# Build once per case, then remove symbols without recompiling.
set -euo pipefail
out=${1:-bin}
mkdir -p "$out"
export CCACHE_DISABLE=1
for mode in simple moderate; do
    flags=()
    if [[ $mode == moderate ]]; then flags=(-DMODERATE); fi
    common=(-g -gdwarf-4 -O1 -fno-inline -fno-pie -no-pie "${flags[@]}")
    gcc "${common[@]}" src/meter.c -o "$out/c-$mode"
    g++ "${common[@]}" src/meter.cpp -o "$out/cpp-$mode"
    CGO_ENABLED=0 go build -trimpath -gcflags=-l -o "$out/go-$mode" src/meter.go src/"$mode".go
    rustc -g -C opt-level=1 -C relocation-model=static --cfg "$mode" src/meter.rs -o "$out/rust-$mode"
    for lang in c cpp go rust; do
        file="$out/$lang-$mode"
        strip --strip-all -o "$file-stripped" "$file"
        original=$("$file" 2>&1)
        stripped=$("$file-stripped" 2>&1)
        case "$lang-$mode" in
            cpp-simple) expected=60 ;;
            cpp-moderate) expected=94 ;;
            c-moderate) expected=69 ;;
            *-moderate) expected=80 ;;
            *) expected=61 ;;
        esac
        if [[ "$original" != "$stripped" || ! "$original" =~ invoice[=\ ]$expected$ ]]; then
            printf 'Unexpected output from %s\n%s\n%s\n' "$file" "$original" "$stripped" >&2
            exit 1
        fi
        printf '%s and stripped twin passed (invoice %s)\n' "$file" "$expected"
    done
done
