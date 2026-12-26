#!/bin/sh
# Fail when phylax declares a top-level name that the cyrius library or one of
# phylax's dependencies declares too (docs/adr/0002-untrusted-input-contract.md,
# rule 3). A second `const` of a name does not compile, and of two `var`s or `fn`s
# the last one wins in the whole program.
#
# Usage: scripts/check-names.sh [folder ...]
# Without arguments it reads lib/ and the library of the cyrius version that
# cyrius.cyml pins. The second is the wider one: it holds the modules a consumer may
# add that phylax does not use.
set -eu
cd "$(dirname "$0")/.."

if [ $# -eq 0 ]; then
    pin=$(sed -n 's/^cyrius = "\(.*\)"$/\1/p' cyrius.cyml)
    set -- lib "$HOME/.cyrius/versions/$pin/lib"
fi
for dir in "$@"; do
    if [ ! -d "$dir" ]; then
        echo "check-names: no folder $dir" >&2
        exit 1
    fi
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The top-level names of the .cyr files listed on standard input: functions, variables,
# constants, structs, unions, enums, traits, and the members of each enum. What looks like
# a declaration and is none of these goes to the file "$tmp/unread", with its place: a
# form this script does not know must stop it, not slip through.
names() {
    xargs awk -v unread="$tmp/unread" '
        function member(text,    parts, n, i) {
            sub(/[}].*/, "", text)
            n = split(text, parts, /[;,]/)
            for (i = 1; i <= n; i++)
                if (match(parts[i], /[A-Za-z_][A-Za-z_0-9]*/) && parts[i] ~ /^[ \t]*[A-Za-z_]/)
                    print substr(parts[i], RSTART, RLENGTH)
        }
        FNR == 1 { inside = 0 }
        { sub(/#.*/, "") }
        inside { member($0); if ($0 ~ /[}]/) inside = 0; next }
        /^[a-z]+[ \t]+[A-Za-z_]/ {
            line = $0
            while (sub(/^(pub|public|private|async)[ \t]+/, "", line)) { }
            if (line ~ /^impl[ \t]/) next  # what it declares starts with the name of its type
            is_enum = (line ~ /^enum[ \t]/)
            if (!sub(/^(const[ \t]+fn|fn|var|const|struct|union|enum|trait)[ \t]+/, "", line)) {
                print FILENAME ":" FNR ": " $0 >> unread
                next
            }
            match(line, /^[A-Za-z_][A-Za-z_0-9]*/)
            print substr(line, 1, RLENGTH)
            if (is_enum) {
                inside = 1
                if (sub(/^[^{]*[{]/, "", line)) { member(line); if (line ~ /[}]/) inside = 0 }
            }
        }
    ' | LC_ALL=C sort -u
}

find src -name '*.cyr' | names > "$tmp/phylax"
find "$@" -name '*.cyr' | names > "$tmp/others"

if [ -s "$tmp/unread" ]; then
    echo "check-names: declarations this script cannot read:" >&2
    sed 's/^/  /' "$tmp/unread" >&2
    exit 1
fi

# A scan that found nothing to compare would pass for the wrong reason.
if [ ! -s "$tmp/phylax" ] || [ ! -s "$tmp/others" ]; then
    echo "check-names: found no names to compare" >&2
    exit 1
fi

LC_ALL=C comm -12 "$tmp/phylax" "$tmp/others" > "$tmp/both"
if [ -s "$tmp/both" ]; then
    echo "check-names: declared by phylax and by the library or a dependency:" >&2
    while read -r name; do
        echo "  $name" >&2
        find "$@" -name '*.cyr' -exec grep -lw -- "$name" {} + | sed 's/^/      /' >&2
    done < "$tmp/both"
    exit 1
fi
echo "check-names: $(wc -l < "$tmp/phylax") names of phylax, none of the $(wc -l < "$tmp/others") others"
