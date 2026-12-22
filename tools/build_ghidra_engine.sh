#!/usr/bin/env bash
# Build ONLY Ghidra's decompiler engine (C++) from a Ghidra source zip.
# Needs: g++ make bison flex unzip zlib headers. No Java, Gradle or internet.
# Usage: tools/build_ghidra_engine.sh ghidra-master.zip
set -euo pipefail
zip=$(realpath "$1"); here=$(cd "$(dirname "$0")/.." && pwd); out="$here/engine"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
unzip -qo "$zip" '*/Ghidra/Features/Decompiler/src/decompile/*' '*/Ghidra/Processors/x86/data/languages/*' '*/Ghidra/Processors/AARCH64/data/languages/*' '*/LICENSE' '*/NOTICE' -d "$work"
root=$(echo "$work"/*/); cpp="$root/Ghidra/Features/Decompiler/src/decompile/cpp"; cd "$cpp"
# Skip the parts that need libbfd: malpeel hands the engine bytes directly.
skip=$(grep -l -E '#include.*bfd' *.cc | sed 's/\.cc$//' | grep -v -E '^consolemain$' | tr '\n' ' ')
rm -f loadimage_bfd.* bfd_arch.*
for s in $skip; do rm -f "$s.cc"; done
make -j"$(nproc)" sleigh_opt decomp_opt BFDLIB= > "$work/make.log" 2>&1 || { tail -20 "$work/make.log"; exit 1; }
lang="$out/Ghidra/Processors/x86/data/languages"; mkdir -p "$lang"
cp "$root"/Ghidra/Processors/x86/data/languages/*.{ldefs,pspec,cspec} "$lang"/
for s in x86 x86-64; do ./sleigh_opt "$root/Ghidra/Processors/x86/data/languages/$s.slaspec" "$lang/$s.sla" > "$work/sla.log" 2>&1 || { tail "$work/sla.log"; exit 1; }; done
arm="$out/Ghidra/Processors/AARCH64/data/languages"; mkdir -p "$arm"
cp "$root"/Ghidra/Processors/AARCH64/data/languages/{AARCH64.ldefs,AARCH64.pspec,*.cspec} "$arm"/
for s in AARCH64; do ./sleigh_opt "$root/Ghidra/Processors/AARCH64/data/languages/$s.slaspec" "$arm/$s.sla" > "$work/sla.log" 2>&1 || { tail "$work/sla.log"; exit 1; }; done
cp decomp_opt "$out/ghidra-decompile"; cp "$root/LICENSE" "$out/GHIDRA-LICENSE"; [ -f "$root/NOTICE" ] && cp "$root/NOTICE" "$out/GHIDRA-NOTICE"
echo "Built $out/ghidra-decompile"
