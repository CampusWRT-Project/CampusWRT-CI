#!/bin/bash
# SPDX-License-Identifier: MIT
# Private native test prefix, never install the test daemon into /usr.
set -euo pipefail
prefix=${1:?absolute private prefix}
mkdir -p "$prefix"/{src,lib}
export C_INCLUDE_PATH="/usr/include/json-c:$prefix/include:${C_INCLUDE_PATH:-}"
export CMAKE_PREFIX_PATH="$prefix"
export LD_LIBRARY_PATH="$prefix/lib:${LD_LIBRARY_PATH:-}"
cd "$prefix/src"
build() {
    local name=${1##*/}
    mkdir -p "$name"
    curl --retry 3 -fsSL "https://codeload.github.com/$1/tar.gz/$2" |
        tar -xz --strip-components=1 -C "$name"
    cmake -S "$name" -B "$name/build" -DCMAKE_INSTALL_PREFIX="$prefix" \
        -DBUILD_LUA=OFF -DBUILD_EXAMPLES=OFF -DLUAPATH=/dev/null \
        -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_STATIC=OFF -DCMAKE_BUILD_TYPE=Release
    cmake --build "$name/build" -j4
    cmake --install "$name/build"
}
build openwrt/libubox c21ce7944b896140582be55c58739e8febc50341
build openwrt/uci 74f6277aabffc943d026f406df57c22595134c42
build openwrt/ubus faa929a7e720815e972768ce1bb04c4e572a1332
build jow-/ucode c26214c683b6b1ff3d2b1ec1a37a4796b456d7db
"$prefix/bin/ucode" -e '
    import * as uci from "uci";
    import * as ubus from "ubus";
    import * as fs from "fs";
    import * as resolv from "resolv";
    import * as uloop from "uloop";
'
