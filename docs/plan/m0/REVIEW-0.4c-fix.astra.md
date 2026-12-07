# Review K: the fix round for review I (partial)

Reviewer: GPT Astra, read-only, 7 December 2026. Branch `t3/s-two-vm-spike` at `753a74b`, compared against `e7ff3ad`. The reviewer's runner cut the review short three times, so there is no final report. What follows is everything it stated before stopping, quoted from its three attempts. Nothing in it was executed; the reviewer marks its reproductions UNVERIFIED at runtime.

Advisor's handling: see `DECISIONS.md` D11. The finding is true of the library used on its own and is a limit of any design that keeps its progress in caller-held bytes. The program does not have the weakness: the payload is in an account only the program writes, the proof is a sealed buffer bound to the state, and the last step compares the verdict's proof hash with the sealed hash. The untraced panic route stays open as a follow-up.

## What the reviewer established

- "The new counter blocks both original call sequences, but it lives in the attacker-controlled payload."
- "The counter blocks both original call sequences, but it does not authenticate the payload. A valid proof's saved pre-final payload can be reused after corrupting its trace witness: the final step never rechecks that witness or binds the payload to the full proof bytes."
- "I found a false-acceptance route in the source: supply the payload saved just before the valid log5 proof's final step, then call that step with byte 2792 flipped. The final step checks the FRI tail but never rereads that trace witness, and it hashes the altered proof into the verdict."
- "The new final-layer tests do appear to cover the missing comparison."

## What it had not finished

- "I'm also tracing an offset-controlled polynomial decoder for a remaining panic." No field, line or reproduction was given.
- Questions 3 to 5 of the task (other unchecked payload fields, whether the bad-last-layer fixture reaches `decommit_last_layer` with everything else valid, and anything the fix broke) have no answer from the reviewer. The builder's bite record in `NOTES-0.4c.md` and CI run 47735736900 cover the fixture and the regression suites; the open part is the panic search.
