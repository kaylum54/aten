# Fuzz targets

For CI or a machine with more than 8 GB of memory only. `-rss_limit_mb` is not an address-space cap, so AGENTS.md forbids these runs on the shared WSL host.

Both targets check arbitrary bytes as a proof under every fixture's statement and parameters. A panic that `verify_native` catches counts as a rejection; each distinct panic location is printed once to stderr. The only crash is an accepted proof that should not be accepted.

- `verify_native`: the bare oracle. Crash if it accepts bytes that differ from a fixture outside its `config` field, which upstream ignores (a known finding).
- `verify_strict`: `precheck` (the D1 byte-level rules) and then the oracle. Crash if it accepts anything but a fixture's exact bytes.

Ten-minute run of each, from `testkit/`, seeded with the fixtures (needs `cargo install cargo-fuzz`; the toolchain comes from `testkit/rust-toolchain.toml`):

```sh
for t in verify_native verify_strict; do mkdir -p fuzz/corpus/$t ../fixtures/crashes && cp ../fixtures/*.proof fuzz/corpus/$t/ && CARGO_BUILD_JOBS=2 cargo fuzz run $t -- -max_total_time=600 -rss_limit_mb=1024 -max_len=65536 -fork=1 -ignore_crashes=1 -artifact_prefix="$PWD/../fixtures/crashes/$t-"; done
```

The final `#... DONE` line of each run gives the execution count.
