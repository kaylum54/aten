# Review O fixes: milestone 1, step 1.4a
Branch: t3/m1-constraints at 0fd94d626ab910674879a9f46109cfabe2bb5d56; reviewed 5a31b0a..0fd94d6.
Scope: read-only source/binary review; only this report written. No new executable soundness defect found.

**1. Earlier findings**
- **Severity 1, missing memory-range offset: fixed.** [generator:517](tools/gen-constraints/src/main.rs:517) adds ranges; [generator:642](tools/gen-constraints/src/main.rs:642) groups every instance; [generator:181](tools/gen-constraints/src/main.rs:181) identifies constant occurrences before deduplication; [generated.rs:164](crates/aten-constraints/src/generated.rs:164) pins the replacement.
  Recheck: inspect the new binary and compare its expression graph with 5a31b0a. Expected: Offset affects constraints and zero offset preserves the original expression.
  Actual: one Offset input among 100 inputs; it reaches accumulation; all 8 accumulated expressions exactly match the old graph when Offset is substituted with zero.
  The altered-claim differential gate now visits each range ([generator:804](tools/gen-constraints/src/main.rs:804)). The supplied CI evidence reports zero mismatches at the stated nonzero offsets.
- **Severity 3, bites passing for unrelated failures: fixed.** [CI:65](scripts/ci-constraints.sh:65) checks restores; [CI:75](scripts/ci-constraints.sh:75) checks the precise diff; [CI:81](scripts/ci-constraints.sh:81) requires the named failing hash test and its result; [CI:88](scripts/ci-constraints.sh:88) checks rebuilds, the named equality mismatch, and the restored gate.
  Recheck: inspect compilation/rebuild failure paths. Expected: fail CI without a successful named bite. Actual: missing diagnostics set persistent failure; rebuild/restore failures exit immediately.
- **Earlier coverage observation: partly fixed.** [generator:524](tools/gen-constraints/src/main.rs:524) now shifts existing public numeric leaves, including registers, program/output words, segment endpoints and safe-call IDs. Remaining coverage limits are below; they are not demonstrated wrong programs.

**2. Traversal-position lowering**
The pinned expression evaluator appends constraints and names intermediates in call order; its arithmetic operators build unsimplified expression trees. Lowering follows the constraint vector, visits operands left to right, and looks up maps by key ([generator:205](tools/gen-constraints/src/main.rs:205), [generator:233](tools/gen-constraints/src/main.rs:233), [generator:454](tools/gen-constraints/src/main.rs:454)).
Constant occurrences are recorded before value-based node sharing ([generator:181](tools/gen-constraints/src/main.rs:181)). Repeated genuine zero constants therefore do not inherit the offset substitution merely because their values match.
Source inspection of the pinned components found fixed evaluation structure: claim-dependent literals are the memory-range offset, builtin start and memory-address row-count multiples; size-specific Seq is already an input. No claim-controlled traversal reorder was found.
Generation fails loudly on unequal constant counts ([generator:475](tools/gen-constraints/src/main.rs:475)), an unrecognised varying value ([generator:488](tools/gen-constraints/src/main.rs:488)), or unequal final program bytes ([generator:497](tools/gen-constraints/src/main.rs:497)); [generator:650](tools/gen-constraints/src/main.rs:650) records failure and main exits nonzero.
This is not a complete raw-tree shape check: different trees that normalize to identical programs pass, and untested claims are not examined. Coincidental sample agreement cannot prove a general formula. With this pinned upstream, no concrete constant-to-input misclassification or real-claim divergence was found.

**3. Values and shapes still not varied**
[generator:533](tools/gen-constraints/src/main.rs:533) retains existing interaction claimed sums and copies the last sum for new ranges. ClaimedSum is a symbolic input ([generator:214](tools/gen-constraints/src/main.rs:214)), so this is a test gap rather than an observed baked-in constant.
The transformations retain component/segment Option presence and program/output lengths. Moving all numeric leaves by the same amount also preserves many differences, such as segment lengths without wraparound ([generator:539](tools/gen-constraints/src/main.rs:539)); it does not establish independence from every derived public quantity.
The preprocessed trace variant and its column ordering remain fixed ([generator:584](tools/gen-constraints/src/main.rs:584)). Channel salt and PCS configuration are also retained; random equality runs do vary lookup challenges, points and coefficients ([generator:809](tools/gen-constraints/src/main.rs:809)).
No additional unshifted existing numeric CairoClaim leaf was identified. Upstream component constructors use public segment starts; no dependence on the unvaried public lengths/differences was found. D2 must keep the generated programs tied to canonical_small and its pinned preprocessing/configuration.

**4. Severity 3: integration contract omits caller-controlled evaluation arguments**
Location: [notes:101](docs/plan/m1/NOTES-1.4a.md:101) and [notes:102](docs/plan/m1/NOTES-1.4a.md:102) compared with [interpreter:98](crates/aten-constraints/src/lib.rs:98).
Steps: enumerate every argument and Input variant of evaluate, then map each to the integration rules.
Expected: an explicit trusted source and validation rule for every value, including carried state and proof sample values.
Actual: the rules bind component selection and most inputs, but omit denom_inverse and acc; they describe mask spans/Seq selection without specifying the source/authentication of their values or generic Preprocessed inputs.
This is a documentation defect for the next builder, not evidence of a currently reachable false-proof acceptance path.
Named fix: complete the rules with the following obligations before handing them to steps 1.4b/1.4c:
- Derive denom_inverse from the transcript OODS point and validated global max_log_degree_bound, using upstream's canonical coset vanishing inverse ([generator:767](tools/gen-constraints/src/main.rs:767)); reject zero denominator. Do not substitute the component's own log size.
- Start acc at zero and carry only the verifier's previous result, with the cursor bound to the same sealed proof and immutable verification context. Evaluate every required instance exactly once in upstream order; reject unsupported components instead of omitting them.
- Read Mask, Seq and Preprocessed values from that proof's sampled values at the derived offsets, with canonical field encoding and exact shape checks. Pin preprocessing root/variant/column order per D2 and complete their transcript, commitment and FRI checks before acceptance.
- Preserve the full verifier's public-data/interaction-sum check and final composition comparison. A successful evaluate call is not a proof verdict. Existing rejection rules for every interpreter Error are correct ([notes:103](docs/plan/m1/NOTES-1.4a.md:103)).

Validation: git diff/status and pinned upstream source inspection; memory-capped Python binary/graph inspection exited 0.
Measured directly: 42 programs, 194,580 bytes; memory_id_to_big 5,028 bytes, 100 inputs, one Offset; zero-offset graph equality true.
Only file changed: this report. BRIEF.md/FACTS.md are absent in this worktree; the step-specific brief and DECISIONS.md were read.
UNVERIFIED independently: CI logs and runtime/full-proof outcomes; the supplied green run 48238768769 and differential/bite evidence from 48236057102 were accepted as supplied. No builds, fuzzing, proof execution or deployments run.
Open risk: the next integration must enforce the completed binding contract and demonstrate it with rejection tests.
Verdict: merge after named fixes: complete the NOTES-1.4a.md integration contract listed in item 4.
