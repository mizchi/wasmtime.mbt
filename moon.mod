name = "mizchi/wasmtime"

version = "0.1.7"

readme = "README.mbt.md"

repository = "https://github.com/mizchi/wasmtime.mbt"

license = "Apache-2.0"

keywords = [ "wasmtime", "wasm", "ffi", "native" ]

description = "Wasmtime C API bindings for MoonBit (native target)"

source = "src"

preferred_target = "native"

supported_targets = "native"

import {
  "moonbitlang/x@0.5.9",
  "moonbitlang/async@0.22.11",
}

options(
  "--moonbit-unstable-prebuild": "scripts/native-link.py",
)
