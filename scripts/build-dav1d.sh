#!/bin/sh
# Builds dav1d (the AV1 decoder) as a static library into third_party/dav1d, for the FFmpeg build to link in (`build-lib-dav1d`). `cargo build` runs it (the patched
# ffmpeg-sys-next in third_party does, before FFmpeg's configure); it does nothing when the library is there already. Delete third_party/dav1d to build it again. Needs git, meson, ninja and nasm on the machine that builds; nothing from it is needed to run the app.
set -eu
version="1.5.1"
root=$(cd "$(dirname "$0")/.." && pwd)
src="$root/third_party/dav1d-src"
prefix="$root/third_party/dav1d"
mkdir -p "$root/third_party"
# On Windows (MSVC), FFmpeg's configure links `-ldav1d` as `dav1d.lib`, but meson names the static library `libdav1d.a` everywhere; a copy under the MSVC name
# is made next to it.
msvc_name() {
    case "$(uname -s)" in
        MINGW* | MSYS* | CYGWIN*) cp "$prefix/lib/libdav1d.a" "$prefix/lib/dav1d.lib" ;;
    esac
}
if [ -f "$prefix/lib/libdav1d.a" ]; then
    msvc_name
    exit 0
fi
if [ ! -d "$src" ]; then
    git clone --depth 1 --branch "$version" https://code.videolan.org/videolan/dav1d.git "$src"
fi
rm -rf "$src/build"
# On Windows (MSVC) the C runtime must match FFmpeg's and Rust's; the build script says which in CRYPTIOM_DAV1D_VSCRT (md: the DLL one, Rust's default).
set --
case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) set -- "-Db_vscrt=${CRYPTIOM_DAV1D_VSCRT:-md}" ;;
esac
meson setup "$src/build" "$src" --prefix "$prefix" --libdir lib --buildtype release --default-library static -Db_staticpic=true -Denable_tools=false -Denable_tests=false -Denable_examples=false "$@"
ninja -C "$src/build" install
msvc_name
echo "dav1d $version installed in $prefix"
