#!/bin/sh
# Builds the Mach-O test binaries of tests/binaries/macho. Needs macOS with the Xcode command line tools.
# usage: build_macho_fixtures.sh <output directory>
set -eux

out=$1
mkdir -p "$out"
src=$(mktemp -d)

cat > "$src/t.c" <<'EOF'
#include <stdio.h>
#include <string.h>

static void copy(const char *s) {
    char buf[64];
    strcpy(buf, s);
    puts(buf);
}

int main(int argc, char **argv) {
    copy(argv[0]);
    return 0;
}
EOF

cat > "$src/t.m" <<'EOF'
#import <Foundation/Foundation.h>

int main(void) {
    NSMutableArray *a = [NSMutableArray new];
    [a addObject:[NSString stringWithFormat:@"%d", 42]];
    NSLog(@"%@", a);
    return 0;
}
EOF

cc="clang -arch x86_64 -mmacosx-version-min=10.13"

# for the flags that recent linkers refuse to set: overwrite the third byte of the Mach-O header flags (offset 26),
# 0x20 (MH_PIE) in the default build
set_flags_byte() {
    cp "$out/default" "$1"
    printf "$2" | dd of="$1" bs=1 seek=26 conv=notrunc
}

$cc "$src/t.c" -o "$out/default"
for name in nx_enabled pie_enabled canary_enabled rpath_disabled symbols_enabled; do
    cp "$out/default" "$out/$name"
done
# MH_PIE | MH_ALLOW_STACK_EXECUTION
$cc "$src/t.c" -Wl,-allow_stack_execute -o "$out/nx_disabled" || set_flags_byte "$out/nx_disabled" '\042'
$cc "$src/t.c" -Wl,-no_pie -o "$out/pie_disabled" || set_flags_byte "$out/pie_disabled" '\000'
$cc "$src/t.c" -fno-stack-protector -o "$out/canary_disabled"
$cc "$src/t.c" -Wl,-rpath,@executable_path/lib -o "$out/rpath_enabled"
cp "$out/default" "$out/symbols_disabled"
strip "$out/symbols_disabled"

clang -arch x86_64 -arch arm64 "$src/t.c" -o "$out/fat"
$cc -dynamiclib "$src/t.c" -o "$out/lib.dylib"
cp "$out/lib.dylib" "$out/lib_stripped.dylib"
strip -x "$out/lib_stripped.dylib"

# binaries for the checks to come
$cc "$src/t.c" -D_FORTIFY_SOURCE=2 -O2 -o "$out/fortify_enabled"
$cc "$src/t.c" -D_FORTIFY_SOURCE=0 -O2 -o "$out/fortify_disabled"
$cc "$src/t.m" -fobjc-arc -framework Foundation -o "$out/arc_enabled"
$cc "$src/t.m" -fno-objc-arc -framework Foundation -o "$out/arc_disabled"
$cc "$src/t.c" -Wl,-sectcreate,__RESTRICT,__restrict,/dev/null -o "$out/restrict_enabled"
cp "$out/default" "$out/restrict_disabled"
cp "$out/default" "$out/code_signature_enabled"
codesign -f -s - "$out/code_signature_enabled"
cp "$out/default" "$out/code_signature_disabled"
codesign --remove-signature "$out/code_signature_disabled" || true
