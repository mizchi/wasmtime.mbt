# mizchi/wasmtime.mbt

MoonBit bindings to the Wasmtime C API (native target). This repo starts with a minimal
bridge that verifies native linking and exposes `version()` plus basic engine lifecycle.

## Status

- native target only
- requires Wasmtime C API headers and library at build time

## Build Requirements

The native build requires Git, Bash, Python 3, and a Rust toolchain with Cargo.

Moon builds the Wasmtime C API from the commit pinned in `deps/wasmtime.rev`
and supplies the native link flags. The first build checks out the pinned code
if needed. The build script records the revision and library path in
`src/build-stamps/wasmtime_build.stamp`.

Applications can import `mizchi/wasmtime` in `moon.pkg` and build with
`moon build --target native`.

## Quick Commands

```bash
just           # check + test (native target)
just fmt       # format code
just check     # type check
just test      # run tests
just run       # run main
just info      # generate type definition files
just prebuild-log # show pre-build log
```

Note: `just test` uses `--release` to avoid crashes in debug builds when
linking against the Wasmtime C API.

## Example

```mbt
fn main {
  println(@wasmtime.version())
}
```

## Async Result Example (native)

```mbt
let (engine, store, context) = @wasmtime.async_context_new(4 * 1024 * 1024)
let args = @wasmtime.make_val_buffer(0)
let results = @wasmtime.make_val_buffer(0)
let trap_ptr = @wasmtime.make_ptr_buffer()
let err_ptr = @wasmtime.make_ptr_buffer()

let params : Bytes = []
let results_sig : Bytes = []
let ty = @wasmtime.functype_new_from_valkinds_or_raise(params, results_sig)
let cb_ptr = @wasmtime.func_noop_callback_ptr()
let func_bytes = @wasmtime.func_buffer_new_with_ptr(context, ty, cb_ptr, 0, 0)

let future_result =
  @wasmtime.func_call_async_result_autoclean(context, func_bytes, args, results, trap_ptr, err_ptr)
match future_result {
  Ok(future) => {
    while not(@wasmtime.call_future_poll(future)) { () }
    @wasmtime.call_future_delete(future)
  }
  Err(_err) => {
    // trap/error pointers are already deleted
  }
}
// Error example: "func_call_async failed (error=true, trap=false)"
@wasmtime.functype_delete(ty)
@wasmtime.async_context_delete(engine, store)
```
