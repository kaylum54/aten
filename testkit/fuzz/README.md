# Fuzz targets

For CI or a machine with more than 8 GB of memory only. `-rss_limit_mb` is not an address-space cap, so AGENTS.md forbids these runs on the shared WSL host.

Both targets check arbitrary bytes as a proof under every base fixture's statement and parameters (`tests/fixtures/wide_fib_{small,cairo_log5,cairo_defaults}`). Each distinct panic location is printed once to stderr and its input saved in `fixtures/crashes/`.

- `verify_native`: raw upstream, with the transcript bound by `aten_verifier::bind_transcript` and no other check. A caught panic counts as a rejection. Crash if it accepts bytes that differ from a fixture outside its `config` field, which upstream ignores (a known finding).
- `verify_strict`: the sound core (`aten_verifier::verify`, or `verify_test_small` for the small fixture). Crash if it accepts anything but a fixture's exact bytes, or panics.

Ten-minute run of each, from `testkit/`, seeded with the base fixtures (needs `cargo install cargo-fuzz`; the toolchain comes from `testkit/rust-toolchain.toml`). `wide_fib_cairo_defaults` is 72,220 bytes, so `-max_len` must be at least that or the seed is cut short:

```sh
for t in verify_native verify_strict; do mkdir -p fuzz/corpus/$t ../fixtures/crashes && cp ../tests/fixtures/wide_fib_small.bincode ../tests/fixtures/wide_fib_cairo_log5.bincode ../tests/fixtures/wide_fib_cairo_defaults.bincode fuzz/corpus/$t/ && CARGO_BUILD_JOBS=2 cargo fuzz run $t -- -max_total_time=600 -rss_limit_mb=1024 -max_len=81920 -fork=1 -ignore_crashes=1 -artifact_prefix="$PWD/../fixtures/crashes/$t-"; done
```

The final `#... DONE` line of each run gives the execution count.
