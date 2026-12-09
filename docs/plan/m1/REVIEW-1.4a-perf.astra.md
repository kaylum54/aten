# Review Q: constraint interpreter performance
Branch: `t3/m1-constraints-perf`; head `48aaf81e3d19d9468ec938500ad0edf9365f97db`; base main `48d6c0b2939a8046b79bbd7b38c6bb11ee6f2618`.
Scope: `git diff main..48aaf81`, the two changed Rust files; only this report written. No reachable arithmetic or decoder defect found.
Read AGENTS, ROADMAP, the step brief, DECISIONS, NOTES-1.4a and both earlier reviews; milestone BRIEF.md and FACTS.md are absent.

## 1. Field equivalence and bounds
[Field implementation](crates/aten-constraints/src/field.rs): equivalence holds for every reachable value, including all unreduced scalar intermediates.
QM31's limbs are private; ZERO/ONE/Default are canonical; both public constructors reject every limb >= P. Constants use that constructor; callbacks return QM31. Every operation below preserves limbs < P.
For canonical a,b, the new subtraction returns a-b when a>=b, otherwise a+P-b. Both are the unique canonical residue of the old add(a,neg(b)); each result is < P.
Addition's unreduced sum is <= 2P-2 < 2^32, and one subtraction suffices. Negation produces zero or P-a. Thus Karatsuba never feeds an unreduced sum to multiplication.
For the unchanged multiplication reduction, put B=2^31, P=B-1 and v=ab=qB+r. Here v<2^62, q<=B-4, 0<=r<B.
The expression adds q+c to v, where c=floor((q+r+1)/B). Its masked result is q+r when q+r<P, otherwise q+r-P. Since q+r<2P, the result is canonical and congruent to v modulo P.
Both u64 additions remain below 2^62 on this domain. Truncation to u32 followed by masking retains exactly the low 31 bits; no checked or unchecked overflow changes the result.
CM31: with p0=ac, p1=bd and p2=(a+b)(c+d), the new pair (p0-p1,p2-p0-p1) equals (ac-bd,ad+bc), since i^2=-1.
Multiplication by R: (2+i)(x+yi)=(2x-y)+(x+2y)i. Nested reduced additions implement doubling exactly, including near P.
QM31: (a+bu)(c+du)=(ac+Rbd)+(ad+bc)u; (a+b)(c+d)-ac-bd=ad+bc. All CM31 operations above are canonical, so this is limb-for-limb equality.
The inverse denominator remains a^2-Rb^2; the remaining inverse algorithm and zero check are unchanged. Its result and None case therefore match.
[Partial evaluations](crates/aten-constraints/src/field.rs:148) also changed: multiplying c+du by i, u and iu yields ic+idu, Rd+cu and R(id)+(ic)u respectively, exactly the new rotations and mul_r calls.
Literal equality on arbitrary noncanonical private-helper arguments is false: old sub(P,0)=0, new sub(P,0)=P. This is outside the enforced representation invariant, not a reachable regression. P and larger public limbs are rejected before arithmetic.

## 2. Decoder equivalence
[Header and run](crates/aten-constraints/src/lib.rs:129): the header and exact total-length check are unchanged and run before allocation or callbacks. Empty/truncated/overlong byte strings retain their errors; register overflow retains TooManyRegisters before the length check.
Input/constant counts are u16; their maximum combined base offset is 1,572,856 bytes. Operation size multiplication and addition are checked. No unchecked offset can overflow on the supported host/SBPF targets.
The new op slice has exactly 12*ops bytes. chunks_exact(12) therefore cannot silently discard a remainder; each direct byte index is within its chunk.
Reserved op byte, unknown opcode, destination, unused operands and each source index are still checked. Input/constant slice decoding retains every input-kind/reserved-field and canonical-limb check.
Validation order internally differs: reserved byte precedes opcode dispatch, and destination precedes unused operands. These checks all return Malformed and precede any callback or inversion, so observable errors and callback order are unchanged.
MissingInput still follows a valid input record and one callback; malformed destinations/unused fields still precede MissingInput or ZeroInverse. Accumulate still requires destination zero and checks its source register.
All source reads and destination writes use get/get_mut. Zero-register/zero-op programs still return the incoming accumulator; this private interpreter behavior is unchanged and is not proof acceptance.
No new panic, out-of-bounds access, skipped op, error variant or externally supplied-program route was found.

## 3. Equality test and outstanding evidence
[Test](crates/aten-constraints/src/field.rs:295): eight edge values include zero, P-2/P-1 and both sides of 2^30; 4,096 ordered CM31 pairs and 64 direct R cases are checked.
There are 43 QM31 edge entries, 1,849 ordered edge pairs for multiplication/subtraction and 43 edge inverse checks. Both operand orderings occur in the edge Cartesian products.
The deterministic random loop checks 100,000 QM31/CM31 multiplies and subtractions, 25,000 partial evaluations and 10,000 inverses. It does not explicitly reverse each random pair or exhaust every mixed QM31 edge vector.
The reference preserves the old schoolbook formulas and old scalar helpers. Reference inversion shares only the unchanged scalar exponentiation helper. The expected multiplication and partial-evaluation values do not call the optimized extension operations.
Coverage is substantial when combined with the algebra above; it is not an exhaustive proof. Direct R and CM31 assertions exercise their changed terms; random partial-evaluation/inverse checks exercise those additional rewrites.
**Severity 3: required bite evidence is absent from the reviewed worktree.** This is a verification-record finding, not a demonstrated runtime defect.
Steps: inspect the commit and [notes](docs/plan/m1/NOTES-1.4a.md), and search tracked documentation for the new test name, Karatsuba and performance bite evidence.
Expected: the exact deliberate mutation, this test's failing assertion/output and a passing restored run, as required by AGENTS.
Actual: the commit adds the test and parser cases but no bite record; the notes describe older program/generator bites. The supplied claim does not identify the mutation or assertion, so whether the actual bite exercised a changed term is UNVERIFIED.
Named fix: supply and record that evidence for the new arithmetic test. A compile failure or unrelated failing test is insufficient; decoder mutation coverage would also strengthen the expanded parser checks.

## 4. Validation and scope
Source review confirms only field.rs and lib.rs changed; programs, generated.rs, format, generator and Error variants are unchanged. Constructor/negation inlining and unrolling preserve behavior.
Attempted host command in the crate: `CARGO_TARGET_DIR=$HOME/.cache/aten/target-m1-constraints-crate flock -E 75 -w 30 $HOME/.cache/aten/build.lock prlimit --as=1800000000 -- cargo +nightly-2026-11-25 -Z unstable-options test --release --offline --lockfile-path $HOME/.cache/aten/review-q/Cargo.lock -j 2`.
Actual: lock timeout, exit 75 from flock; no build/test started. The wrapper reported exit 1. The earlier --locked attempt stopped because the crate has no Cargo.lock; none was created in the worktree.
Host test results are UNVERIFIED independently; rerun the command when the shared lock is free. Test counts above were computed from the test source, not inferred from a passing run.
Skipped heavy builds, SBF/frame checks, full-proof/upstream differential execution and independent VM measurement. The supplied CU reduction and D9 compliance remain UNVERIFIED; confirm with the step 1.4c VM ceiling test and stack-frame gate.
Open risk: missing mutation evidence and unverified runtime/performance results; no code fix is requested on the evidence reviewed.
Verdict: merge after named fixes: record the intended arithmetic bite and restored passing result.
