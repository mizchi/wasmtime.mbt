///|
test "version" {
  let ver = @wasmtime.version()
  assert_true(ver.length() > 0)
}

///|
test "engine_new/delete" {
  let engine = @wasmtime.engine_new()
  @wasmtime.engine_delete(engine)
}

///|
test "store_new/delete" {
  let engine = @wasmtime.engine_new()
  let store = @wasmtime.store_new(engine)
  @wasmtime.store_delete(store)
  @wasmtime.engine_delete(engine)
}

///|
test "config_new/engine_new_with_config" {
  let config = @wasmtime.config_new()
  @wasmtime.config_debug_info_set(config, true)
  @wasmtime.config_consume_fuel_set(config, true)
  @wasmtime.config_wasm_simd_set(config, true)
  let engine = @wasmtime.engine_new_with_config(config)
  @wasmtime.engine_delete(engine)
}
