# W29.1 - kill identity in the guard sweep (answer to the K7 veto on #11)

Research tooling, not a release gate. Answers cross-family 1208 UDX-R6-01/02
(`classify` accepted `FAILED (failures=1)` without a test header; the re-run
accepted any failure of any class) and 1216 R1 (bind test/subtest id, failure
fingerprint, class, mutant/environment digest and baseline scope; no kill by
timeout or unrelated failure; native re-campaign).

## Rule

A mutant is `KILLED` only if all of these hold:

1. a named test (test id, subtest description, `#n` for a repeated identical
   description) ends `FAIL` with an exception raised by the test itself or the
   unittest assert helpers it called (`origin: test`; an `assert` in code under
   test is `origin: code`);
2. the baseline of the same selection had exactly that key `PASS`;
3. a re-run of exactly the candidates' tests (no test missing, none extra)
   reproduces the SHA-256 fingerprint: key, outcome, exception class, origin,
   site (file:line:function) and normalized reason;
4. a control run of the reproduced witnesses on the restored source, in the
   same work copy, passes.

Everything else has its own status and is never a kill: `SURVIVED`,
`STRUCTURAL` (fixture/import errors, or no record at all: a crashed or forged
run), `ERROR_IN_TEST` (pin class `ERROR_ONLY`), `UNVERIFIED`, `UNRELIABLE`,
`UNCONFIRMED` (`--no-confirm`); `TIMEOUT` and `BASELINE_RED` block.

Runs are recorded by `tools/guard_sweep_runner.py`, a `unittest.TestResult`
adapter. Its JSON record is written atomically after the run completed and must
match the interpreter and platform of the sweep. Each case carries the SHA-256
of the original and the mutated source, the module's baseline digest and the
environment digest (platform, OS, Python, head SHA, tree dirty, tool and
runner SHA-256). An `EQUIVALENT` pin's witness must have passed in this run.

`ERROR_IN_TEST` cases are re-run as well, for the record only:
`error_replay` (REPRODUCED / UNRELIABLE / ...) and `error_matches_guard`
(UNTYPED: the handler's own type escaped; REFUSE of a raise guard: the guard's
own exception was raised on a positive path).

## Known limits

* Reason normalization replaces UUIDs, addresses, long hex, decimals and
  integers of four or more digits. A cause that differs only in such a token is
  the same fingerprint; a message carrying other run-specific text (a random
  short number, a timestamp format not covered) turns a real kill UNRELIABLE
  (fail-closed).
* Identical subtest descriptions are told apart by position (`#n`), the
  fingerprint's site binds the line, not the iteration.
* Test selection is still by import reachability of the module name
  (`tests_for`); the record proves the swept module was imported in the
  baseline (`NOT_REACHED` otherwise), not that a guard line was executed.
* The control proves the witness passes on the restored source at that moment;
  it does not prove the mutated line was executed.
