#!/bin/sh
# Builds dav1d (the AV1 decoder) as a static library into third_party/dav1d, for the FFmpeg build to link in (`build-lib-dav1d`). `cargo build` runs it (the patched
# ffmpeg-sys-next in third_party does, before FFmpeg's configure); it does nothing when the library is there already. Delete third_party/dav1d to build it again. Needs git, meson, ninja and nasm on the machine that builds; nothing from it is needed to run the app.
set -eu
version="1.5.1"
root=$(cd "$(dirname "$0")/.." && pwd)
src="$root/third_party/dav1d-src"
prefix="$root/third_party/dav1d"
mkdir -p "$root/third_party"
if [ -f "$prefix/lib/libdav1d.a" ]; then
    exit 0
fi
if [ ! -d "$src" ]; then
    git clone --depth 1 --branch "$version" https://code.videolan.org/videolan/dav1d.git "$src"
fi
rm -rf "$src/build"
meson setup "$src/build" "$src" --prefix "$prefix" --libdir lib --buildtype release --default-library static -Db_staticpic=true -Denable_tools=false -Denable_tests=false -Denable_examples=false
ninja -C "$src/build" install
echo "dav1d $version installed in $prefix"
