#!/bin/sh
set -eu

commit=80391fd7d402f81a642ec71f10ed7cc1745bbc14
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mkdir -p "$root/build/zsmith" "$root/build/classes"
if [ -n "${ZSMITH_SOURCE:-}" ]; then
    git -C "$ZSMITH_SOURCE" cat-file -e "$commit^{commit}"
    git -C "$ZSMITH_SOURCE" archive "$commit" zsmith/src/main | tar -x -C "$root/build/zsmith"
else
    mkdir -p "$root/build/zsmith-repo"
    git -C "$root/build/zsmith-repo" init -q
    git -C "$root/build/zsmith-repo" fetch -q --depth=1 https://github.com/AdamBien/zsmith.git "$commit"
    git -C "$root/build/zsmith-repo" archive FETCH_HEAD zsmith/src/main | tar -x -C "$root/build/zsmith"
fi
find "$root/build/zsmith/zsmith/src/main/java" "$root/src/main/java" -name '*.java' > "$root/build/sources"
javac --release 25 -d "$root/build/classes" @"$root/build/sources"
cp -R "$root/build/zsmith/zsmith/src/main/resources/." "$root/build/classes/"
jar --create --file "$root/build/clusterguard.jar" --main-class net.blackteam.clusterguard.boundary.Main -C "$root/build/classes" .
echo "Built build/clusterguard.jar"
