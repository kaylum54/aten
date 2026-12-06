# Fuzz target: `verify_native`

Arbitrary bytes are checked as a proof under every fixture's statement and parameters. Any upstream panic is a crash, and so is any accepted input that differs from a fixture outside its ignored `config` field. Crashing inputs land in `fixtures/crashes/`.

Ten-minute run, from `testkit/`, seeded with the fixtures (needs `cargo install cargo-fuzz`; the toolchain comes from `testkit/rust-toolchain.toml`):

```sh
mkdir -p fuzz/corpus/verify_native ../fixtures/crashes && cp ../fixtures/*.proof fuzz/corpus/verify_native/ && cargo fuzz run verify_native -- -max_total_time=600 -rss_limit_mb=1024 -max_len=65536 -fork=1 -ignore_crashes=1 -artifact_prefix="$PWD/../fixtures/crashes/"
```

`-fork=1 -ignore_crashes=1` keeps fuzzing after a crash, so one run collects every distinct crash. The final `#... DONE` line gives the execution count.
