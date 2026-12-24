#!/bin/bash
# Builds everything on Linux with mingw-w64 and Rust. Output: dist/PortableCreator.exe
set -e
cd "$(dirname "$0")"; O=build; mkdir -p $O dist
CF="-Os -s -Wall -Wextra -Wno-cast-function-type -Wno-unused-variable -Wno-missing-field-initializers -DPC_NO_FREEZE -fno-builtin -fno-tree-loop-distribute-patterns -fno-stack-protector -fno-asynchronous-unwind-tables -fno-ident -ffunction-sections -nostdlib -Wl,--gc-sections,--dynamicbase,--nxcompat"
MH="runtime/minhook/hook.c runtime/minhook/buffer.c runtime/minhook/trampoline.c"
rt() { # arch-prefix suffix entry-decoration hde
  $1-gcc $CF -shared -o $O/pc$2.dll runtime/hook.c runtime/mini.c $MH runtime/minhook/hde/hde$2.c -e "$3" -lkernel32 -lgcc
  $1-windres -DPC_BITS=$2 runtime/launcher.rc $O/launcher$2.o
  $1-gcc $CF -mwindows -o $O/pc$2.exe runtime/launcher.c runtime/mini.c $O/launcher$2.o -e "$4" -lkernel32 -luser32 -ladvapi32 -lshell32 -lgdi32 -lgcc
}
rt i686-w64-mingw32 32 _DllEntry@12 _Entry & A=$!
rt x86_64-w64-mingw32 64 DllEntry Entry & B=$!
wait $A; wait $B
ls -l $O/pc*.*
(cd app && cargo build --release --target i686-pc-windows-gnu ${PC_QUIET:+-q})
cp app/target/i686-pc-windows-gnu/release/PortableCreator.exe dist/
ls -l dist
