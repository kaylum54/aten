//! Shared by the fuzz targets: the fixtures, the panic hook and the crash path.

use std::collections::BTreeSet;
use std::sync::{Mutex, OnceLock};

use aten_testkit::mutate::regions;
use aten_testkit::{Statement, decode, load_fixtures};
use stwo::core::fri::FriParams;

pub struct Target {
    pub statement: Statement,
    pub fri_params: FriParams,
    pub proof: Vec<u8>,
    /// End of the proof's `config` field, which `verify` ignores (a known finding).
    pub config_end: usize,
}

/// The fixtures, loaded on the first input. That is after libfuzzer-sys installed its
/// abort-on-panic hook, so this replaces it: a panic that `verify_native` catches is a rejection,
/// not a crash. Each distinct panic location is printed once to stderr.
pub fn targets() -> &'static [Target] {
    static TARGETS: OnceLock<Vec<Target>> = OnceLock::new();
    TARGETS.get_or_init(|| {
        static SEEN: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
        std::panic::set_hook(Box::new(|info| {
            let at = info.location().map(|l| l.to_string()).unwrap_or_default();
            if SEEN.lock().is_ok_and(|mut seen| seen.insert(at.clone())) {
                eprintln!("caught upstream panic (first time at this location): {info}");
            }
        }));
        load_fixtures()
            .into_iter()
            .map(|f| Target {
                config_end: regions(&decode(&f.proof).unwrap())[0].1.end,
                statement: f.meta.statement,
                fri_params: f.meta.fri_params,
                proof: f.proof,
            })
            .collect()
    })
}

/// A crash for libFuzzer. Panics no longer abort (see [`targets`]), so abort directly.
pub fn finding(msg: &str) -> ! {
    eprintln!("FINDING: {msg}");
    std::process::abort()
}
