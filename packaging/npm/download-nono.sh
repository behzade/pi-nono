#!/usr/bin/env bash
set -euo pipefail

target=$1
out=$2
read -r version triple digest < <(node -e '
  const { version, targets } = require("./nix/nono.json");
  const { triple, sha256 } = targets[process.argv[1]];
  console.log(version, triple, sha256);
' "$target")
mkdir -p "$out"
curl -fsSLo "$out/nono.tar.gz" "https://github.com/nolabs-ai/nono/releases/download/v$version/nono-v$version-$triple.tar.gz"
echo "$digest  $out/nono.tar.gz" | shasum -a 256 -c
tar -xzf "$out/nono.tar.gz" -C "$out" nono
curl -fsSLo "$out/NONO-LICENSE" "https://raw.githubusercontent.com/nolabs-ai/nono/v$version/LICENSE"
