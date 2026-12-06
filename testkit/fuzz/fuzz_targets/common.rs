//! Shared by the fuzz targets: the fixtures, the panic hook and the crash path.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::sync::{Mutex, OnceLock};

use aten_testkit::mutate::regions;
use aten_testkit::{Statement, decode, fixtures_dir, load_fixtures};
use stwo::core::fri::FriParams;

pub struct Target {
    pub statement: Statement,
    pub fri_params: FriParams,
    pub proof: Vec<u8>,
    /// End of the proof's `config` field, which `verify` ignores (a known finding).
    pub config_end: usize,
}

thread_local! {
    static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// The fixtures, loaded on the first input. That is after libfuzzer-sys installed its
/// abort-on-panic hook, so this replaces it: a panic that `verify_native` catches is a rejection,
/// not a crash. The first time a location is seen, it is printed to stderr and the input is saved
/// as `fixtures/crashes/panic-<file>-<line>.bin`, so each location has a reproducer.
pub fn targets(input: &[u8]) -> &'static [Target] {
    INPUT.with(|i| {
        let mut i = i.borrow_mut();
        i.clear();
        i.extend_from_slice(input);
    });
    static TARGETS: OnceLock<Vec<Target>> = OnceLock::new();
    TARGETS.get_or_init(|| {
        static SEEN: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
        std::panic::set_hook(Box::new(|info| {
            let Some(l) = info.location() else { return };
            let at = format!("{}:{}", l.file(), l.line());
            if !SEEN.lock().is_ok_and(|mut seen| seen.insert(at.clone())) {
                return;
            }
            let file = l.file().rsplit("/src/").next().unwrap().replace('/', "_");
            let path = fixtures_dir().join("crashes").join(format!("panic-{file}-{}.bin", l.line()));
            let saved = std::fs::create_dir_all(path.parent().unwrap())
                .and_then(|_| INPUT.with(|i| std::fs::write(&path, &*i.borrow())));
            eprintln!("caught upstream panic (first time at {at}), input saved to {}: {saved:?}: {info}", path.display());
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
