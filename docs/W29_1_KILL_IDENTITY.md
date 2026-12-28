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

The worker's exit code must agree with its record (0 if tests ran and nothing
failed, else 1). The record is written before the process ends, so an `atexit`
hook or a native crash during shutdown is visible only in the exit code. A
baseline with any other exit code than 0 is `RED`; a mutant run that disagrees
is `INCOMPLETE` (`STRUCTURAL`), a re-run or control that disagrees leaves the
candidate `UNVERIFIED`. The result JSON carries the exit codes
(`baseline_exit_code`, `exit_codes`).

`ERROR_IN_TEST` cases are re-run as well, for the record only, except that a
`TIMEOUT` of this re-run blocks (no `ERROR_ONLY` pin covers it):
`error_replay` (REPRODUCED / UNRELIABLE / ...) and `error_matches_guard`
(UNTYPED: the handler's own type escaped; REFUSE of a raise guard: the guard's
own exception was raised on a positive path).

## Local measurement (Windows 11 laptop, Python 3.14.4, not the CI runner)

Same call as the `windows-guard-sweep` job (`--jobs 4 --timeout 420`).
Raw JSON stays out of the repository (it carries local account SIDs).

| run | head | mutants | KILLED | ERROR_IN_TEST | TIMEOUT | UNRELIABLE |
|---|---|---|---|---|---|---|
| R7 artifact, CI run 47789410024, Python 3.13.17, text classifier | 519d34f (merge ref) | 135 | 135 (123 ASSERTION + 12 ERROR_IN_TEST) | - | 0 | 0 |
| v1 strict, no control | 3f4c551 | 135 | 123 | 12 | 0 | 0 |
| v2 strict + control | 705e26f | 135 | 119 (control CLEAN 119/119) | 11 | 4 | 1 |
| re-measure of the 5 deviating v2 mutants | 705e26f | 5 | 4 | 1 | 0 | 0 |

Per mutant, v1 equals the R7 artifact: the 123 assertion kills are KILLED
under the strict rule, the 12 error kills are ERROR_IN_TEST. The four v2
timeouts hit all four lanes at the same moment (a machine-wide stall, no
sleep event logged) and were KILLED when re-measured; the v2 UNRELIABLE was a
timing assertion that failed under load and did not reproduce (correctly not a
kill), and is ERROR_IN_TEST when re-measured. That v2 case also showed that a
pin named a mutant, not a verdict; `pin_class_mismatches` now blocks it.

## W29.2 - the worker must survive the test it records

The ubuntu sweep of run 50289200046 reported 513 of 515 mutants `BASELINE_RED`:
12 of 13 module baselines were `INCOMPLETE`, exit code 1, no record. Exactly
those selections contain `tests/test_w27_negative_controls.py` and
`tests/test_w8_fd_handoff.py`, whose `setUp` stores a request id in `self.id` and
thereby shadows `unittest.TestCase.id`. The worker called `test.id()` after the
test and died with `TypeError: 'str' object is not callable`. `python -m unittest`
does not call `id()`, so the plain suite stayed green, and both files are skipped
on Windows, so the Windows sweep did not see it. The guards and the pins are not
involved; the pins are unchanged.

* The worker reads the id in `startTest`, before `setUp`.
* **Every collected test is executed exactly once or stopped by a reported
  fixture of its own class or module** (`_accounted`); anything else is no
  evidence. Before, an empty event list with a positive count was `PASS`.
* A baseline in which every test was skipped is `NO_TESTS`.
* A mutant run that collected another selection than the baseline is
  `INCOMPLETE`.
* `baseline_diagnostics` names why a baseline has no record (`MISSING`,
  `INVALID_JSON`, ... and the exception class from a closed list, `OTHER`
  otherwise). It never influences a verdict.

Discriminated by `evidence/w29_2_dk_spec.json`. Verified on Windows only; the
Linux sweep is evidenced by CI, not here.

## W29.3 - witnesses that compare, and witnesses that run

The ubuntu sweep of run 50782389773 left 95 unpinned non-kills, 94 of them
`ERROR_IN_TEST`: the tests noticed the mutant, but let the exception escape
instead of comparing it. The rules above are unchanged; the tests are.

* `tests/_outcome.py` (`refused`, `accepted`, `outcome`) turns an unexpected
  outcome into a failure that names the observed type. `AssertionError`,
  `SkipTest` and non-`Exception`s pass through untouched.
* **The witness a pin names is part of the selection of the pinned module**
  (`with_pinned_tests`), also if `tests_for` does not find it. A name that cannot
  be selected (malformed, or an excluded module) stops the sweep before the first
  work copy with `WITNESS_NOT_SELECTABLE: <pin> -> <witness>`. A skipped, failing
  or non-existent witness ends the run with exit code 1.
* The `SIZE_LIMIT` pin of `send_readonly_request` named the envelope witness of
  `fd_handoff`, which never calls `credentialed_handoff`. Its witness is now
  `tests/test_w28_credentialed_length.py`, which reads what the real sender put on
  a real `SO_PASSCRED` channel. It runs on **Linux only**; a portable class checks
  the same bytes without the kernel.
* The `SIZE_LIMIT` pin of `send_approved_fd` named a witness that rebuilt the
  envelope. Its witness is now `tests/test_w29_fd_handoff_length.py`, which calls
  the real sender on every platform.
* **Sample and general statement are separate.** The ids these witnesses send are
  a sample. That no accepted id reaches the limit follows from the canonical UUID
  form (36 bytes) and the constant frame (50 bytes): 86 < 128. A change of the id
  rule, the constants or the serialization needs a new argument; the tests hold
  all three and turn red.

Discriminated by `evidence/w29_3_dk_spec.json`; the two Linux-only classes that
use a real socket pair are not mutated there. Verified on Windows only. How many of the 95 are killed now is decided by the
Linux sweep in CI, not here.

## W29.4 - a test that reads the source is not a witness

The follow-up review of CI run 51570766017 found a kill (ADMIT of `info is None`
in `_verify_pipe_label`) whose only witness searched the source text. Such a test
fails for the mutant whatever the code does.

* **Observed, not declared.** The runner marks an event `reads_source` when its test
  opened the swept module as data: `read_text`, `inspect.getsource`, a helper or
  tool, a class fixture, a constant of the test module. Importing the module and
  printing a traceback line are not reads. A marked failure is never a kill
  candidate; alone it leaves the mutant `UNVERIFIED`, which needs a decision.
* **The name list stays** (`INTEGRITY_ONLY_TESTS`) for reviewed text tests; a
  mutant that only they notice is `SURVIVED`. Readers that are not listed appear
  per module as `unlisted_source_readers`. They mix text and calls, e.g. the W14
  gate audit, and lose their vote as well.
* **Evidence entries are honest about their length.** `reason` shows 200
  characters; `reason_truncated` says that the fingerprint cannot be recomputed
  from the entry, `reason_length` how long the bound text is.

A missing label now has a comparing witness (`tests/test_w29_4_pipe_label_decision.py`).
Under ADMIT the function raises `TypeError` there instead of admitting the pipe: the
witness proves the typed refusal, not that the mutant would have let anyone in.
The label tests called the client only with `send=False`; a client that refused only
then passed all of them. The default call (`send=True`) is now compared as well, with
the bytes that reach the server end.
Discriminated by `evidence/w29_4_dk_spec.json`.

## Known limits

* `reads_source` sees the process of the test only: not a child process that reads
  the file, not a text an earlier test read and kept, not a copy at another path.

* Reason normalization runs the long-hex rule before the decimal rule, so a
  float with sixteen or more decimals becomes `1.<HEX>` instead of `<F>`
  (found in v2; affects only fingerprint stability, fail-closed).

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
