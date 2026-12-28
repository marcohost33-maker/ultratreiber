"""Two-sided guard sweep: every refusal needs a negative AND a positive control.

RESEARCH TOOLING. W26.1 found a test that only checked refusals: a mutant that
refuses everything survived (SR-10). The hand-written DK specs cannot find that
class, because each names one weakening per guard. This sweep takes its
inventory from the code, not from a list:

* A *guard* is an ``if``/``elif`` whose body ends in ``raise``.
* For every guard two mutants are run against the tests that reach the module:
  ``ADMIT``  - the condition becomes ``False`` (the refusal is gone); a survivor
               means no negative test exercises this refusal.
  ``REFUSE`` - the condition becomes ``True`` (everything is refused); a survivor
               means no positive control passes through this guard.
* Survivors are compared with a pinned baseline file. A new survivor fails the
  run; so does a baseline entry that no longer survives (the pin would rot).
  A timeout is never a kill.

W28 (answers A7-R6 U6-4 and A7-R17 PR-R17-06):

* Two more refusal forms are inventoried. ``if``/``elif`` whose body ends in
  ``return <refusal>`` (an upper-case code string, ``False``, or a call with a
  literal ``False`` argument) get the same ADMIT/REFUSE pair. An ``except``
  handler that converts an exception into a typed refusal (body ends in
  ``raise T(...)`` or ``return <refusal>``) gets one mutant, ``UNTYPED``: the
  handler type becomes ``()``, so the original exception escapes untyped. A
  survivor means no test checks the typed conversion. Bare re-raises and bare
  ``return`` are not refusals and are not inventoried. W27 keys are unchanged.
* A pin of class ``EQUIVALENT`` (no input reaches the refusal) must name a
  ``witness`` test that exercises the boundary; the sweep checks that it exists.

W29.1 (answers the K7 veto on #11, cross-family 1208 UDX-R6-01/02 and 1216):
kills are no longer read from unittest's text output. Every run goes through
``tools/guard_sweep_runner.py``, a ``unittest.TestResult`` adapter that writes
one structured event per test and subtest. The invariant:

  A mutant is KILLED only if a named test (test id incl. subtest id) fails with
  an assertion raised by the test itself, the baseline had exactly that test
  green in the same selection, a re-run of exactly the candidate tests
  reproduces the same failure fingerprint (test id + exception class + origin
  site + normalized reason), and a control run of the witness tests on the
  restored source in the same work copy passes (the failure is the mutant's,
  not state, a shared resource or a deterministic flake). Everything else is
  never KILLED:

  ``SURVIVED``      no behavioural test failed (integrity-only failures included)
  ``STRUCTURAL``    only import / class or module fixture errors, or no record
  ``ERROR_IN_TEST`` a test method raised, no assertion witness (pin ``ERROR_ONLY``)
  ``UNVERIFIED``    an assertion without a green baseline counterpart, raised by
                    code under test (``assert`` in production), a re-run whose
                    scope differs from the request, or a control that failed;
                    W29.4: or only tests that read the swept source as text failed
  ``UNRELIABLE``    the re-run did not reproduce any fingerprint
  ``UNCONFIRMED``   ``--no-confirm``: candidates exist, no re-run was made
  ``TIMEOUT`` / ``BASELINE_RED`` block the run.

Each case carries the SHA-256 of the original and the mutated source, the digest
of the module's baseline (selection + outcome per test) and the digest of the
environment (platform, Python, head SHA, tool digests). An ``EQUIVALENT`` pin's
witness must not only exist but have PASSED in the baseline of this run.

Like ``dk_runner``: private work copies, never the checkout; no bytecode cache;
byte-exact mutation and restore. Guards are keyed by file, enclosing function,
condition text and refusal code, not by line number.

Scope: only what the tests of the *running platform* reach. Windows-only code
swept on Linux would show every guard as a survivor; it is therefore not in the
default module list.

Usage:
  python tools/guard_sweep.py --baseline evidence/w27_guard_sweep_baseline.json [--json out.json]
  python tools/guard_sweep.py --list            # inventory only
"""
from __future__ import annotations

import argparse
import ast
import concurrent.futures
import hashlib
import json
import os
import pathlib
import platform
import re
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / 'tools'))
try:
    import dk_runner
    import guard_sweep_runner
finally:
    sys.path.pop(0)
RUNNER = pathlib.Path(guard_sweep_runner.__file__).resolve()

DEFAULT_MODULES = ('udx_ref/core.py', 'udx_ref/credentialed_handoff.py', 'udx_ref/delivery_receipts.py',
                   'udx_ref/durable_grants.py',
                   'udx_ref/fd_handoff.py', 'udx_ref/fd_reader.py', 'udx_ref/frame_lease.py',
                   'udx_ref/linux_ipc.py', 'udx_ref/perception.py', 'udx_ref/portal_boundary.py',
                   'udx_ref/portal_request.py', 'udx_ref/preview_gate.py', 'udx_ref/sealed_snapshot.py')
# Tests of the mutation tooling itself run nested mutation runs; they say nothing about a guard.
# W31.1: the crash-window tests start one process per crash point. They check order and
# durability, not refusals, and are discriminated by evidence/w31_1_dk_spec.json instead.
# W32: the power-loss tests trace the whole acknowledged lane under strace (about 25 s per
# run on ubuntu-latest). tools/w32_crash_states.py imports core, linux_ipc and
# delivery_receipts, so the test ran with 316 of 515 mutants and pushed the job past its
# 45-minute limit. It checks persistence after power cuts, not refusals; it is discriminated
# by evidence/w32_dk_spec.json and the job power-loss-crash-states. Without it the test
# selection and the inventory are byte-identical to 5575e69 (504 of 515 killed, 11 pinned).
EXCLUDED_TESTS = ('test_w26_dk_runner', 'test_w27_guard_sweep', 'test_w28_guard_sweep_v2',
                  'test_w29_guard_sweep_attribution', 'test_w29_1_kill_identity',
                  'test_w31_1_crash_windows', 'test_w32_crash_states')
# W29 (Codex P1 on #11): source-integrity tests compare the hash of the pinned
# sources (udx_ref/windows_pipe.py, windows/*) with the reviewed value. Any byte
# change fails them, so they fail for EVERY mutant of a pinned file (135/135 on
# the first windows_pipe sweep) whether or not a behavioural test notices the
# guard; 29 kills rested on them alone. They still run (a stale pin turns the
# baseline red), but their failures are never attributed as a kill. Exact test
# ids, no pattern: a new integrity test must be added here deliberately.
# W29.4: the list is the reviewed part, not the safety net. A test that reads the
# swept source and is missing here is recognised by the runner (``reads_source``)
# and never becomes a kill candidate; alone it leaves the mutant UNVERIFIED.
INTEGRITY_ONLY_TESTS = frozenset((
    'tests.test_w14_acl_static_gate.W14AncestryAndPinTests.test_pinned_sources_match_current_tree',
    'tests.test_w14_acl_static_gate.W14AncestryAndPinTests.test_source_hash_drift_blocks',
    # audit() reports the hash drift as a finding, so diagnostic_ok is False for any mutant
    'tests.test_w14_acl_static_gate.W14PortableGateTests.test_current_structural_contract_never_approves_release',
    'tests.test_w15_windows_evidence.PublicPrepAncestryAndPinTests.test_pinned_sources_match_current_tree',
    # W29.3 (Codex P2 on #11): compares the syntax tree of fd_handoff._canonical_uuid, never its behaviour
    'tests.test_w29_fd_handoff_length.IdRule.test_rule_is_the_one_the_argument_is_about',
    # W29.4: search or parse the source text and never call the swept code. The first four
    # were witnesses of 18 windows_pipe mutants (CI run 51570766017), of one as the only one.
    'tests.test_ut6_02_label_parity.PortableLabelParity.test_source_wiring',
    'tests.test_w25_principal_matrix.DiscriminationSpec.test_every_mutation_anchor_exists_exactly_once',
    'tests.test_w25_principal_matrix.SquatterW252.test_python_client_checks_the_label_before_writing',
    'tests.test_w25_principal_matrix.SquatterW252.test_python_server_requires_equal_integrity',
    'tests.test_w14_acl_static_gate.W14PortableGateTests.test_client_open_argument_is_read_from_source',
    'tests.test_w14_acl_static_gate.W14PortableGateTests.test_pipe_flag_regressions_are_rejected',
    'tests.test_w28_static_gates.AdoptedSocketsSetTheirOwnTimeout'
    '.test_every_adoption_in_the_repository_configures_blocking_first',
    'tests.test_w28_static_gates.NoAssertInTheRuntimePackage.test_no_assert_statement',
))
# W28.1 (Codex review on #8): a condition may have side effects, e.g.
# 'if len(raw) > MAX_STATUS or sock.send(raw) != len(raw)'. Replacing it by a bare
# literal also removed the send, so positive tests failed and counted as a kill
# of a refusal they never exercise. The condition is now still evaluated and only
# its result is forced: ADMIT '((cond) and False)', REFUSE '((cond) or True)'.
KINDS = {'ADMIT': (b'((', b') and False)'), 'REFUSE': (b'((', b') or True)'), 'UNTYPED': (b'', b'()')}
FORM_KINDS = {'raise': ('ADMIT', 'REFUSE'), 'return': ('ADMIT', 'REFUSE'), 'handler': ('UNTYPED',)}
# ERROR_ONLY (W29.1): the mutant made a test method raise, but no assertion of a
# test failed. Not a kill (K7); pinned with a reason after review.
ACCEPTED_CLASSES = ('DEFENSE_IN_DEPTH', 'EQUIVALENT', 'ERROR_ONLY', 'OPEN_NO_TEST', 'STRUCTURAL_ONLY')
# A kill whose failing tests pass when re-run alone against the same mutant is
# UNRELIABLE (W28.1): a non-kill, never pinnable as a class of its own.
# W29.1: ERROR_IN_TEST, UNVERIFIED and UNCONFIRMED are non-kills as well.
NOT_KILLED = ('SURVIVED', 'STRUCTURAL', 'UNRELIABLE', 'ERROR_IN_TEST', 'UNVERIFIED', 'UNCONFIRMED')
BLOCKING = ('TIMEOUT', 'BASELINE_RED')
_FAILURES = ('FAIL', 'ERROR', 'XPASS')
_SHA = re.compile(r'[0-9a-f]{64}\Z')
_CODE_RE = re.compile(r'^[A-Z][A-Z0-9_]{2,}$')
# id() of unittest's _ErrorHolder: 'setUpClass (tests.test_m.S)', 'tearDownModule (tests.test_m)'
_FIXTURE = re.compile(r'(setUp|tearDown)(?:Class|Module) \((.+)\)')
# W29.2: exception classes a baseline diagnosis may name; a closed list, so that no
# message, path or test input leaves the worker's stderr.
_WORKER_ERRORS = ('AssertionError', 'AttributeError', 'FileNotFoundError', 'ImportError', 'IndentationError',
                  'KeyError', 'MemoryError', 'ModuleNotFoundError', 'NameError', 'OSError', 'PermissionError',
                  'RecursionError', 'RuntimeError', 'SyntaxError', 'TypeError', 'ValueError')


def _refusal_code(node: ast.Raise) -> str:
    exc = node.exc
    if exc is None:
        return 'reraise'
    if isinstance(exc, ast.Call):
        name = ast.unparse(exc.func)
        if exc.args and isinstance(exc.args[0], ast.Constant) and type(exc.args[0].value) is str:
            return f'{name}:{exc.args[0].value}'
        return name
    return ast.unparse(exc)


def _return_refusal(node) -> str | None:
    """Code of a refusal-valued ``return``, or None for an ordinary return."""
    if not isinstance(node, ast.Return) or node.value is None:
        return None
    value = node.value
    if isinstance(value, ast.Constant) and value.value is False:
        return 'return:False'
    for sub in ast.walk(value):
        if isinstance(sub, ast.Constant) and type(sub.value) is str and _CODE_RE.match(sub.value):
            return f'return:{sub.value}'
    for sub in ast.walk(value):
        if isinstance(sub, ast.Call) and any(isinstance(a, ast.Constant) and a.value is False
                                             for a in sub.args):
            return 'return:' + ast.unparse(sub.func)
    return None


def _handler_refusal(handler: ast.ExceptHandler) -> str | None:
    last = handler.body[-1]
    if isinstance(last, ast.Raise) and isinstance(last.exc, ast.Call):
        return 'except:' + _refusal_code(last)
    code = _return_refusal(last)
    return f'except:{code}' if code else None


def inventory(rel: str, source: bytes) -> list:
    """All guards of one module with a line-independent key and the byte range
    of the mutated expression. Pure; pinned by tests. ``form`` is ``raise``,
    ``return`` or ``handler``; W27 (``raise``) keys are unchanged."""
    tree = ast.parse(source)
    lines = source.split(b'\n')
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    guards = []

    def visit(node, scope):
        for child in ast.iter_child_nodes(node):
            inner = scope
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                inner = scope + [child.name]
            target = form = code = None
            if isinstance(child, ast.If) and isinstance(child.body[-1], ast.Raise):
                target, form, code = child.test, 'raise', _refusal_code(child.body[-1])
            elif isinstance(child, ast.If) and _return_refusal(child.body[-1]):
                target, form, code = child.test, 'return', _return_refusal(child.body[-1])
            elif isinstance(child, ast.ExceptHandler) and child.type is not None \
                    and _handler_refusal(child):
                target, form, code = child.type, 'handler', _handler_refusal(child)
            if target is not None:
                begin = starts[target.lineno - 1] + target.col_offset
                end = starts[target.end_lineno - 1] + target.end_col_offset
                text = source[begin:end]
                guards.append({'file': rel, 'scope': '.'.join(scope) or '<module>',
                               'code': code, 'line': child.lineno, 'form': form,
                               'condition': ' '.join(text.decode('utf-8').split()),
                               'begin': begin, 'end': end})
            visit(child, inner)

    visit(tree, [])
    seen = {}
    for g in guards:
        base = '|'.join((g['file'], g['scope'], g['code'],
                         hashlib.sha256(g['condition'].encode('utf-8')).hexdigest()[:12]))
        n = seen[base] = seen.get(base, 0) + 1
        g['key'] = base if n == 1 else f'{base}#{n}'
    return guards


def kinds_for(guard: dict) -> tuple:
    return FORM_KINDS[guard.get('form', 'raise')]


def mutate(source: bytes, guard: dict, kind: str) -> bytes:
    if kind not in kinds_for(guard):
        raise ValueError(f'KIND_NOT_APPLICABLE: {kind} {guard.get("form", "raise")}')
    head, tail = KINDS[kind]
    if kind == 'UNTYPED':               # the handler type is replaced, not wrapped
        return source[:guard['begin']] + tail + source[guard['end']:]
    return source[:guard['begin']] + head + source[guard['begin']:guard['end']] + tail + source[guard['end']:]


def _stems_importing(target_stem: str, repo: pathlib.Path) -> set:
    """Stems of udx_ref modules and tools that (transitively) import the target."""
    graph = {}
    for path in list((repo / 'udx_ref').glob('*.py')) + list((repo / 'tools').glob('*.py')):
        try:
            tree = ast.parse(path.read_bytes())
        except SyntaxError:
            continue
        deps = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.module:
                    deps.add(node.module.split('.')[-1])
                deps.update(a.name for a in node.names)
            elif isinstance(node, ast.Import):
                deps.update(a.name.split('.')[-1] for a in node.names)
        graph[path.stem] = deps
    closure, frontier = {target_stem}, [target_stem]
    while frontier:
        current = frontier.pop()
        for stem, deps in graph.items():
            if current in deps and stem not in closure:
                closure.add(stem)
                frontier.append(stem)
    return closure


def tests_for(rel: str, repo: pathlib.Path = REPO) -> list:
    """Test modules that mention the module or anything that imports it."""
    stems = _stems_importing(pathlib.PurePosixPath(rel).stem, repo)
    pattern = re.compile(r'\b(' + '|'.join(sorted(re.escape(s) for s in stems)) + r')\b')
    out = []
    for path in sorted((repo / 'tests').glob('test_*.py')):
        if path.stem in EXCLUDED_TESTS:
            continue
        if pattern.search(path.read_text(encoding='utf-8', errors='replace')):
            out.append('tests.' + path.stem)
    return out


def with_pinned_tests(rel: str, selected: list[str], pins: dict) -> list[str]:
    """Include each declared witness once, even for an indirect dependency.

    ``tests_for`` selects by module name in the test's text; a witness that reaches
    the guard some other way would never run. A name that cannot be selected
    (malformed, or a module in ``EXCLUDED_TESTS``) raises: it must not vanish.
    """
    result = list(selected)
    for ident, entry in sorted(pins.items()):
        witness = entry.get("witness")
        if not witness or ident.split(" ", 1)[1].split("|", 1)[0] != rel:
            continue
        parts = witness.split(".")
        if (len(parts) != 4 or parts[0] != "tests" or not parts[1].startswith("test_")
                or not parts[3].startswith("test_") or not all(p.isidentifier() for p in parts)
                or parts[1] in EXCLUDED_TESTS):
            raise ValueError(f'WITNESS_NOT_SELECTABLE: {ident} -> {witness}')
        if ".".join(parts[:2]) not in result and witness not in result:
            result.append(witness)
    return result


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest(obj) -> str:
    return _sha256(json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('utf-8'))


def _accounted(count: int, collected: list, events) -> bool:
    """Is every collected test executed exactly once, or stopped by a reported fixture? Pure.

    One test can emit many subtest events, so executions are counted, not events.
    A test that did not run is only accounted for by a ``setUpClass`` /
    ``setUpModule`` event of its own class or module (error or skip); a fixture
    event says nothing about any other test.
    """
    ids = set(collected)
    executed, stopped = set(), []
    for ev in events:
        if ev['test_id'] in ids:
            executed.add(ev['test_id'])
            continue
        fixture = _FIXTURE.fullmatch(ev['test_id']) if ev['structural'] else None
        if fixture is None:
            return False
        if fixture.group(1) == 'setUp':
            stopped.append(fixture.group(2) + '.')
    return count == len(executed) and all(t.startswith(tuple(stopped)) for t in ids - executed)


def index_run(record, env: dict | None = None) -> dict | None:
    """key -> event of one complete, well-formed runner record; None for anything else.

    None means "no evidence": no record (crash), an incomplete or foreign record,
    a run on another platform or Python than ``env``, a duplicate or empty key,
    an unknown outcome, a FAIL/ERROR without a SHA-256 fingerprint, a collected
    test that left no trace (``_accounted``), or a ``was_successful`` that
    contradicts the events.
    """
    if not isinstance(record, dict) or record.get('schema') != guard_sweep_runner.SCHEMA \
            or record.get('completed') is not True or not isinstance(record.get('events'), list):
        return None
    if env is not None and (record.get('python') != env.get('python')
                            or record.get('platform') != env.get('platform')):
        return None
    count, collected = record.get('tests_run'), record.get('collected')
    if type(count) is not int or type(collected) is not list \
            or any(type(t) is not str or not t for t in collected) or len(collected) != len(set(collected)) \
            or not isinstance(record.get('modules_loaded', {}), dict):
        return None
    out = {}
    for ev in record['events']:
        if not isinstance(ev, dict):
            return None
        key, outcome = ev.get('key'), ev.get('outcome')
        if not isinstance(key, str) or not key or key in out \
                or type(outcome) is not str or outcome not in guard_sweep_runner.OUTCOMES \
                or not isinstance(ev.get('test_id'), str) or not ev['test_id'] \
                or type(ev.get('structural')) is not bool \
                or type(ev.get('reads_source', False)) is not bool \
                or (outcome in ('FAIL', 'ERROR')
                    and (type(ev.get('fingerprint')) is not str or not _SHA.fullmatch(ev['fingerprint']))):
            return None
        out[key] = ev
    if not _accounted(count, collected, out.values()):
        return None
    if 'was_successful' in record and record['was_successful'] is not (
            not any(e['outcome'] in _FAILURES for e in out.values())):
        return None
    return out


def exit_code_fits(rc, record: dict, idx: dict) -> bool:
    """Does the worker's exit code agree with the record it wrote? Pure.

    The runner returns 0 if tests ran and nothing failed, else 1, and it writes
    the record *before* the process ends. Anything else (an ``atexit`` hook, a
    native crash or a failed flush after the record, 0 over a recorded failure)
    means the process did not end the way the record says: no evidence.
    Agreement, not zero: a control run may hold a dropped witness, and then
    ``1`` is the correct exit code.
    """
    green = bool(record.get('tests_run')) and not any(ev['outcome'] in _FAILURES for ev in idx.values())
    return type(rc) is int and rc == (0 if green else 1)


def baseline_state(rc, record, expect_modules=(), env: dict | None = None) -> str:
    """PASS, or why the baseline of a module carries no result.

    TIMEOUT; INCOMPLETE (no valid record); NO_TESTS (nothing ran, or every test
    was skipped: unittest counts a skip as a run and exits 0); RED (any
    FAIL / ERROR / XPASS, integrity tests and fixtures included: a stale pin must
    turn the baseline red; also every non-zero exit code, whatever the events
    say); NOT_REACHED (the swept module was never imported).
    """
    if rc is None:
        return 'TIMEOUT'
    idx = index_run(record, env)
    if idx is None:
        return 'INCOMPLETE'
    if not idx or not record.get('tests_run'):
        return 'NO_TESTS'
    if rc != 0 or any(ev['outcome'] in _FAILURES for ev in idx.values()):
        return 'RED'
    if not any(ev['outcome'] == 'PASS' for ev in idx.values()):
        return 'NO_TESTS'
    loaded = record.get('modules_loaded') or {}
    if any(loaded.get(m) is not True for m in expect_modules):
        return 'NOT_REACHED'
    return 'PASS'


BRIEF_REASON = 200


def _brief(ev: dict) -> dict:
    """Evidence entry of the result file. Pure.

    W29.4: the fingerprint binds the whole normalized reason, the entry shows its
    first ``BRIEF_REASON`` characters. ``reason_truncated`` says that the
    fingerprint cannot be recomputed from this entry, ``reason_length`` how long
    the bound text is. False: recomputable with ``guard_sweep_runner.fingerprint``.
    """
    reason = str(ev.get('reason', ''))
    return {k: ev.get(k) for k in ('key', 'test_id', 'subtest', 'outcome', 'exc_type', 'origin', 'site',
                                   'fingerprint')} | {
        'reason': reason[:BRIEF_REASON], 'reason_length': len(reason),
        'reason_truncated': len(reason) > BRIEF_REASON, 'reads_source': ev.get('reads_source', False)}


def judge_mutant(base_idx: dict, rc, record, env: dict | None = None) -> dict:
    """Mutant run -> {'mutant': class, ...}. Pure.

    Classes: TIMEOUT, INCOMPLETE, PASS (no behavioural failure), STRUCTURAL,
    CANDIDATE (at least one kill candidate, needs the re-run), ERROR_IN_TEST,
    UNVERIFIED. A candidate is a non-structural, non-integrity event with
    outcome FAIL, origin ``test`` and a fingerprint whose key was PASS in
    ``base_idx``, of a test that did not read the swept source (W29.4: a test
    that reads the text never proves behaviour). INCOMPLETE also covers an exit code that contradicts the record.
    """
    if rc is None:
        return {'mutant': 'TIMEOUT'}
    idx = index_run(record, env)
    if idx is None or not exit_code_fits(rc, record, idx):
        return {'mutant': 'INCOMPLETE'}
    bad = [ev for ev in idx.values() if ev['outcome'] in _FAILURES]
    integrity = sorted({ev['test_id'] for ev in bad if ev['test_id'] in INTEGRITY_ONLY_TESTS})
    behav = [ev for ev in bad if not ev.get('structural') and ev['test_id'] not in INTEGRITY_ONLY_TESTS]
    out = {'integrity': integrity, 'failing': sorted(ev['key'] for ev in behav)}
    if not behav:
        out['mutant'] = 'STRUCTURAL' if any(ev.get('structural') for ev in bad) else 'PASS'
        return out
    candidates = [_brief(ev) for ev in behav
                  if ev['outcome'] == 'FAIL' and ev.get('origin') == 'test'
                  and not ev.get('reads_source', False)
                  and (base_idx.get(ev['key']) or ev)['test_id'] == ev['test_id']      # same parent, if known
                  and (base_idx.get(ev['key']) or {}).get('outcome') == 'PASS']
    if candidates:
        out.update(mutant='CANDIDATE', candidates=sorted(candidates, key=lambda c: c['key']))
        return out
    errors = [_brief(ev) for ev in behav if ev['outcome'] == 'ERROR']
    others = [_brief(ev) for ev in behav if ev['outcome'] != 'ERROR']
    if others:
        out.update(mutant='UNVERIFIED', unattributed=others, errors=errors)
    else:
        # error candidates are re-run for the record (review aid); never a kill
        out.update(mutant='ERROR_IN_TEST', errors=errors,
                   error_candidates=[e for e in errors
                                     if (base_idx.get(e['key']) or {}).get('outcome') == 'PASS'])
    return out


def judge_replay(candidates: list, rc, record, env: dict | None = None, outcome: str = 'FAIL') -> tuple:
    """(KILLED | UNRELIABLE | UNVERIFIED | TIMEOUT, witnesses). Pure.

    The re-run must have executed exactly the candidates' test ids (no test
    missing, none extra, no fixture error holder); a witness is a candidate
    whose key ended again with ``outcome`` and the identical fingerprint.
    ``outcome='ERROR'`` is only used for the review record of ERROR_IN_TEST
    mutants; its ``KILLED`` there means "reproduced", not a kill.
    """
    if not candidates:
        return 'UNVERIFIED', []
    if rc is None:
        return 'TIMEOUT', []
    idx = index_run(record, env)
    if idx is None:
        return 'UNVERIFIED', []
    requested = {c['test_id'] for c in candidates}
    if {ev['test_id'] for ev in idx.values()} != requested or set(record.get('collected') or ()) != requested:
        return 'UNVERIFIED', []
    witnesses = [c for c in candidates
                 if (idx.get(c['key']) or {}).get('outcome') == outcome
                 and idx[c['key']]['test_id'] == c['test_id']
                 and idx[c['key']].get('fingerprint') == c['fingerprint']]
    if witnesses and not exit_code_fits(rc, record, idx):
        return 'UNVERIFIED', []
    return ('KILLED' if witnesses else 'UNRELIABLE'), witnesses


def judge_control(witnesses: list, rc, record, env: dict | None = None) -> tuple:
    """(CLEAN | DIRTY | TIMEOUT, clean witnesses). Pure.

    The control re-runs the witnesses' tests on the RESTORED source in the same
    work copy right after the re-run. A witness whose key does not PASS there
    failed for a reason that is not the mutant (state left in the work copy, a
    machine-wide resource, a deterministic flake): it is dropped. CLEAN needs at
    least one witness that passes, in a record of exactly the requested tests
    whose exit code agrees with it.
    """
    if not witnesses:
        return 'DIRTY', []
    if rc is None:
        return 'TIMEOUT', []
    idx = index_run(record, env)
    if idx is None:
        return 'DIRTY', []
    requested = {w['test_id'] for w in witnesses}
    if {ev['test_id'] for ev in idx.values()} != requested or set(record.get('collected') or ()) != requested:
        return 'DIRTY', []
    if not exit_code_fits(rc, record, idx):
        return 'DIRTY', []
    clean = [w for w in witnesses if (idx.get(w['key']) or {}).get('outcome') == 'PASS'
             and idx[w['key']]['test_id'] == w['test_id']]
    return ('CLEAN' if clean else 'DIRTY'), clean


def error_matches_guard(guard: dict, kind: str, errors: list) -> bool | None:
    """Review aid for ERROR_IN_TEST: is the escaping exception the guard's own business?

    UNTYPED: one of the handler's types escaped (the conversion is gone).
    REFUSE of a ``raise`` guard: the guard's own exception class was raised on a
    path a positive test expected to pass. None where the question does not apply.
    """
    shorts = {str(e.get('exc_type', '')).rsplit('.', 1)[-1] for e in errors}
    if kind == 'UNTYPED':
        return bool(shorts & set(re.findall(r'[A-Za-z_][A-Za-z0-9_]*', guard['condition'])))
    if kind == 'REFUSE' and guard.get('form') == 'raise':
        return guard['code'].split(':', 1)[0].rsplit('.', 1)[-1] in shorts
    return None


def decide(base: str, mutant: str | None, replay: str | None = None, control: str | None = None) -> str:
    """Final verdict from the baseline state, the mutant class, the re-run and the control."""
    if base == 'TIMEOUT' or mutant == 'TIMEOUT' or replay == 'TIMEOUT' \
            or (replay == 'KILLED' and control == 'TIMEOUT'):
        return 'TIMEOUT'
    if base != 'PASS' or mutant is None:
        return 'BASELINE_RED'
    if mutant == 'PASS':
        return 'SURVIVED'
    if mutant in ('STRUCTURAL', 'INCOMPLETE'):
        return 'STRUCTURAL'
    if mutant in ('ERROR_IN_TEST', 'UNVERIFIED'):
        return mutant
    if mutant == 'CANDIDATE':
        if replay == 'KILLED':
            # reproduced on the mutant; the restored source must let the witness pass
            return 'KILLED' if control == 'CLEAN' else 'UNVERIFIED'
        return replay if replay in ('UNRELIABLE', 'UNVERIFIED') else 'UNCONFIRMED'
    raise ValueError(f'MUTANT_CLASS_UNKNOWN: {mutant}')


def not_killed(cases) -> set:
    """Idents of every mutant that needs a pin: survived, structural or unreliable."""
    return {f"{c['kind']} {c['key']}" for c in cases if c['verdict'] in NOT_KILLED}


def pin_class_mismatches(cases, baseline: dict) -> list:
    """Pins whose class does not fit the verdict of this run (W29.1, found on its own proof run).

    A pin names a mutant, not a verdict: an ERROR_ONLY pin silently covered the
    same mutant when it came back UNRELIABLE. ERROR_ONLY is valid only for
    ERROR_IN_TEST, and ERROR_IN_TEST only under ERROR_ONLY.
    """
    out = []
    for c in cases:
        ident = f"{c['kind']} {c['key']}"
        entry = baseline.get(ident)
        if entry is None or c['verdict'] not in NOT_KILLED:
            continue
        if (entry.get('class') == 'ERROR_ONLY') != (c['verdict'] == 'ERROR_IN_TEST'):
            out.append(f"{ident}: pinned {entry.get('class')}, verdict {c['verdict']}")
    return sorted(out)


def compare(survivors: set, baseline: dict) -> dict:
    """Ratchet (pure): new survivors and stale baseline entries both fail."""
    pinned = set(baseline)
    return {'new_survivors': sorted(survivors - pinned), 'stale_baseline': sorted(pinned - survivors)}


def load_baseline(path: pathlib.Path) -> dict:
    data = json.loads(path.read_text(encoding='utf-8'))
    out = {}
    for entry in data.get('accepted_survivors', []):
        ident = f"{entry['kind']} {entry['key']}"
        if entry.get('class') not in ACCEPTED_CLASSES or not str(entry.get('reason', '')).strip() or ident in out \
                or entry['kind'] not in KINDS \
                or (entry['class'] == 'EQUIVALENT' and not str(entry.get('witness', '')).strip()):
            raise ValueError(f'BASELINE_ENTRY_INVALID: {ident}')
        out[ident] = entry
    return out


def missing_witnesses(baseline: dict, repo: pathlib.Path = REPO) -> list:
    """Witness ids (``tests.module.Class.test``) that do not name an existing test."""
    missing = []
    for ident, entry in sorted(baseline.items()):
        witness = entry.get('witness')
        if not witness:
            continue
        parts = witness.split('.')
        path = repo.joinpath(*parts[:2]).with_suffix('.py') if len(parts) == 4 else None
        found = False
        if path is not None and parts[0] == 'tests' and path.is_file():
            tree = ast.parse(path.read_bytes())
            for node in tree.body:
                if isinstance(node, ast.ClassDef) and node.name == parts[2]:
                    found = any(isinstance(f, ast.FunctionDef) and f.name == parts[3] for f in node.body)
        if not found:
            missing.append(f'{ident} -> {witness}')
    return missing


def unexecuted_witnesses(baseline: dict, modules: dict) -> list:
    """Witnesses of pins on a swept module that did not PASS in that module's baseline.

    ``missing_witnesses`` proves the test exists; this proves it ran (not
    skipped, not outside the selection) on this platform in this run.
    """
    out = []
    for ident, entry in sorted(baseline.items()):
        witness = entry.get('witness')
        if not witness:
            continue
        rel = ident.split(' ', 1)[1].split('|', 1)[0]
        mod = modules.get(rel)
        if mod is None:
            continue
        outcome = (mod.get('baseline_outcomes') or {}).get(witness)
        if outcome != 'PASS':
            out.append(f'{ident} -> {witness} ({outcome or "NOT_RUN"})')
    return out


def _git(repo: pathlib.Path, *args) -> str | None:
    try:
        r = subprocess.run(['git', *args], cwd=repo, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, encoding='utf-8', errors='replace', timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def environment(repo: pathlib.Path) -> dict:
    """What a verdict is bound to. ``head_sha`` only if ``repo`` is itself a git top level."""
    top = _git(repo, 'rev-parse', '--show-toplevel')
    own = top is not None and os.path.normcase(os.path.realpath(top)) == os.path.normcase(os.path.realpath(repo))
    dirty = _git(repo, 'status', '--porcelain', '--untracked-files=no') if own else None
    return {'platform': sys.platform, 'os': platform.platform(), 'python': platform.python_version(),
            'implementation': platform.python_implementation(),
            'head_sha': _git(repo, 'rev-parse', 'HEAD') if own else None,
            'tree_dirty': (dirty != '') if dirty is not None else None,
            'tool_sha256': _sha256(pathlib.Path(__file__).read_bytes()),
            'runner_sha256': _sha256(RUNNER.read_bytes())}


def _run(work: pathlib.Path, tests: list, timeout_s: float, out: pathlib.Path, expect=(), diagnostics=None):
    """(returncode or None on timeout, runner record or None).

    ``diagnostics`` (a dict, W29.2) receives why there is no usable record; it
    never influences a verdict.
    """
    if not tests:
        raise ValueError('EMPTY_SELECTION')          # never hand an empty list to a runner
    # The worker runs in ``work``: a relative path would be written there and read here.
    out = pathlib.Path(os.path.abspath(out))
    env = {k: v for k, v in os.environ.items() if not k.startswith('PYTHON')}
    env.update(PYTHONPATH='.', PYTHONDONTWRITEBYTECODE='1', PYTHONHASHSEED='0')
    for stale in (out, out.with_name(out.name + '.part')):
        if stale.exists():
            stale.unlink()
    cmd = [sys.executable, '-B', str(RUNNER), '--out', str(out)]
    cmd += [f'--expect-module={m}' for m in expect]
    try:
        r = subprocess.run([*cmd, '--', *tests], cwd=work, env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        if diagnostics is not None:
            diagnostics['record_status'] = 'TIMEOUT'
        return None, None
    record = None
    try:
        record = json.loads(out.read_text(encoding='utf-8'))
        status = 'READ'
    except FileNotFoundError:
        status = 'MISSING'
    except OSError:
        status = 'UNREADABLE'
    except UnicodeDecodeError:
        status = 'INVALID_ENCODING'
    except ValueError:
        status = 'INVALID_JSON'
    if diagnostics is not None:
        diagnostics['record_status'] = status
        if isinstance(record, dict) and isinstance(record.get('events'), list):
            diagnostics['raw_event_count'] = len(record['events'])
        # Never include paths, messages, test inputs or raw stderr; an unlisted class
        # is reported as OTHER, not left out (the TypeError of W29.2 was unlisted).
        if r.returncode and r.stderr.strip():
            last = r.stderr[-4096:].rstrip().splitlines()[-1].split(b':', 1)[0].decode('ascii', 'replace')
            diagnostics['stderr_last_line_class'] = last if last in _WORKER_ERRORS else 'OTHER'
    return r.returncode, record


def _module_name(rel: str) -> str:
    return '.'.join(pathlib.PurePosixPath(rel).with_suffix('').parts)


def sweep(modules, jobs: int, timeout_s: float, repo: pathlib.Path = REPO, copy_tree=None,
          confirm: bool = True, progress=None, pins=None) -> dict:
    copy_tree = copy_tree or dk_runner._copy_tree
    # W29.3: for all modules before the first work copy; an unselectable witness of the
    # last module must not surface after the baselines of the others have run.
    selections = {rel: with_pinned_tests(rel, tests_for(rel, repo), pins or {}) for rel in modules}
    plan = []
    sources = {}
    for rel in modules:
        source = sources[rel] = (repo / rel).read_bytes()
        for guard in inventory(rel, source):
            for kind in kinds_for(guard):
                plan.append((rel, guard, kind))
    env = environment(repo)
    env_digest = _digest(env)
    result = {'tool': 'guard_sweep', 'python': env['python'], 'platform': env['platform'],
              'environment': env, 'env_digest': env_digest, 'verdict_rule': 'W29.1-K7',
              'modules': {}, 'cases': []}
    with tempfile.TemporaryDirectory(prefix='udx_gs_') as tmp:
        works = []
        for i in range(jobs):
            w = pathlib.Path(tmp) / f'w{i}'
            w.mkdir()
            copy_tree(w)
            works.append(w)
        records = pathlib.Path(tmp) / 'records'          # outside every work copy
        records.mkdir()
        baselines, base_collected = {}, {}
        for rel in modules:
            tests = selections[rel]
            expect = [_module_name(rel)]
            rc, idx, outcomes = None, None, {}
            diagnostics = {}
            if tests:
                rc, record = _run(works[0], tests, timeout_s, records / 'baseline.json', expect,
                                  diagnostics=diagnostics)
                state = baseline_state(rc, record, expect, env)
                idx = index_run(record, env) if state == 'PASS' else None
                outcomes = {k: ev['outcome'] for k, ev in sorted((index_run(record, env) or {}).items())}
                base_collected[rel] = record.get('collected') if isinstance(record, dict) else None
            else:
                state = 'NO_TESTS'
                base_collected[rel] = None
            digest = _digest({'tests': tests, 'outcomes': outcomes})
            baselines[rel] = (tests, state, idx, digest)
            readers = {ev['test_id'] for ev in (index_run(record, env) or {}).values() if ev.get('reads_source')} \
                if tests else set()
            result['modules'][rel] = {'tests': tests, 'baseline': state, 'baseline_digest': digest,
                                      'baseline_outcomes': outcomes,
                                      'baseline_exit_code': rc,
                                      # W29.4: tests that read this source and are not in the reviewed list
                                      'unlisted_source_readers': sorted(readers - INTEGRITY_ONLY_TESTS),
                                      'source_sha256': _sha256(sources[rel]),
                                      'guards': len({p[1]['key'] for p in plan if p[0] == rel})}

            if diagnostics and state != 'PASS':
                result['modules'][rel]['baseline_diagnostics'] = diagnostics

        def one(index):
            rel, guard, kind = plan[index]
            lane_no = index % jobs
            work = works[lane_no]
            tests, base, base_idx, base_digest = baselines[rel]
            rec = {'key': guard['key'], 'kind': kind, 'line': guard['line'], 'condition': guard['condition'],
                   'form': guard['form'], 'env_digest': env_digest, 'baseline_digest': base_digest}
            if base != 'PASS':
                rec['verdict'] = decide(base, None)
                return rec
            target = dk_runner._inside(work, rel)
            orig = target.read_bytes()
            if orig != sources[rel]:                      # the work copy must be the swept source
                raise RuntimeError(f'WORK_COPY_DRIFT: {rel} in {work}')
            mutated = mutate(orig, guard, kind)
            rec.update(source_sha256=_sha256(orig), mutant_sha256=_sha256(mutated))
            try:
                target.write_bytes(mutated)
                rc, record = _run(work, tests, timeout_s, records / f'm{lane_no}.json', [_module_name(rel)])
                judged = judge_mutant(base_idx, rc, record, env)
                if judged['mutant'] in ('CANDIDATE', 'PASS') and record['collected'] != base_collected[rel]:
                    judged = {'mutant': 'INCOMPLETE'}       # another selection says nothing about this one
                rec['mutant'] = judged['mutant']
                exit_codes = rec['exit_codes'] = {'mutant': rc}       # None: timeout
                if isinstance(record, dict):              # same selection collected the same tests?
                    rec['collected_equal'] = record.get('collected') == base_collected[rel]
                for field in ('failing', 'integrity', 'candidates', 'errors', 'unattributed'):
                    if judged.get(field):
                        rec[field if field != 'integrity' else 'integrity_failing'] = judged[field]
                replay = None
                if judged['mutant'] == 'CANDIDATE' and confirm:
                    # W28.1: a kill must reproduce (Shi, Bell, Marinov, ISSTA 2019).
                    # W29.1: exactly the candidate tests, and the same fingerprint.
                    requested = sorted({c['test_id'] for c in judged['candidates']})
                    rrc, rrecord = _run(work, requested, timeout_s, records / f'r{lane_no}.json')
                    replay, witnesses = judge_replay(judged['candidates'], rrc, rrecord, env)
                    exit_codes['replay'] = rrc
                    rec['replay'] = replay
                    rec['confirmed'] = replay == 'KILLED'
                    rec['witnesses'] = witnesses
                    if replay == 'KILLED':
                        # W29.1 control: same work copy, source restored, witnesses only.
                        target.write_bytes(orig)
                        crc, crecord = _run(work, sorted({w['test_id'] for w in witnesses}), timeout_s,
                                            records / f'c{lane_no}.json')
                        control, clean = judge_control(witnesses, crc, crecord, env)
                        exit_codes['control'] = crc
                        rec['control'] = control
                        rec['witnesses'] = clean if control == 'CLEAN' else witnesses
                if judged['mutant'] == 'ERROR_IN_TEST':
                    # Review record only (cross-family 1208: a confirmed ERROR stays a
                    # review duty). It never makes a kill, and the verdict stays
                    # ERROR_IN_TEST, with one exception: a TIMEOUT blocks, like every
                    # other timeout, so that no ERROR_ONLY pin can cover it.
                    rec['error_matches_guard'] = error_matches_guard(guard, kind, judged['errors'])
                    if judged.get('error_candidates') and confirm:
                        requested = sorted({c['test_id'] for c in judged['error_candidates']})
                        rrc, rrecord = _run(work, requested, timeout_s, records / f'r{lane_no}.json')
                        again, same = judge_replay(judged['error_candidates'], rrc, rrecord, env, 'ERROR')
                        exit_codes['replay'] = rrc
                        rec['error_replay'] = {'KILLED': 'REPRODUCED'}.get(again, again)
                        rec['error_reproduced'] = [c['key'] for c in same]
                        if again == 'TIMEOUT':
                            replay = 'TIMEOUT'
                rec['verdict'] = decide(base, judged['mutant'], replay, rec.get('control'))
                if rec['verdict'] == 'KILLED':
                    rec['kill_mode'] = 'ASSERTION'
            finally:
                target.write_bytes(orig)
            if target.read_bytes() != orig:
                raise RuntimeError(f'RESTORE_FAILED: {rel} in {work}')
            if progress:
                progress(f"{rec['verdict']:13} {kind:7} {guard['key']}")
            return rec

        # One thread per work copy: cases of the same copy never run concurrently.
        def lane(start):
            return [one(i) for i in range(start, len(plan), jobs)]

        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            for chunk in pool.map(lane, range(jobs)):
                result['cases'].extend(chunk)
    result['cases'].sort(key=lambda c: (c['key'], c['kind']))
    counts = {}
    for c in result['cases']:
        counts[c['verdict']] = counts.get(c['verdict'], 0) + 1
    result['counts'] = dict(sorted(counts.items()))
    modes = {}
    for c in result['cases']:
        if c['verdict'] == 'KILLED':
            k = f"{c['kind']} {c['kill_mode']}"
            modes[k] = modes.get(k, 0) + 1
    result['kill_modes'] = dict(sorted(modes.items()))
    review = {}
    for c in result['cases']:
        if c['verdict'] == 'ERROR_IN_TEST':
            k = f"{c['kind']} matches_guard={c.get('error_matches_guard')} replay={c.get('error_replay')}"
            review[k] = review.get(k, 0) + 1
    result['error_in_test_review'] = dict(sorted(review.items()))
    forms = {}
    for c in result['cases']:
        forms[c['form']] = forms.get(c['form'], 0) + 1
    result['mutants_by_form'] = dict(sorted(forms.items()))
    return result


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description='UDX two-sided guard sweep (research only)')
    p.add_argument('modules', nargs='*', default=list(DEFAULT_MODULES))
    p.add_argument('--baseline', help='pinned accepted survivors (JSON)')
    p.add_argument('--json', help='write the full result as JSON')
    p.add_argument('--jobs', type=int, default=max(1, min(4, os.cpu_count() or 1)))
    p.add_argument('--timeout', type=float, default=180.0)
    p.add_argument('--list', action='store_true', help='print the guard inventory and exit')
    p.add_argument('--no-confirm', action='store_true',
                   help='do not re-run the failing tests of a kill (faster; every candidate is UNCONFIRMED, '
                        'a non-kill; never in CI)')
    p.add_argument('--progress', action='store_true', help='one line per finished mutant on stderr')
    args = p.parse_args(argv)
    if args.list:
        for rel in args.modules:
            for g in inventory(rel, (REPO / rel).read_bytes()):
                print(f"{g['form']:7} {g['key']}  (line {g['line']}: {g['condition']})")
        return 0
    if not 1 <= args.jobs <= 32:
        p.error('--jobs 1..32')
    baseline = load_baseline(REPO / args.baseline) if args.baseline else {}
    witnesses = missing_witnesses(baseline)
    for item in witnesses:
        print(f'  MISSING_WITNESS {item}')
    progress = (lambda line: print(line, file=sys.stderr, flush=True)) if args.progress else None
    result = sweep(args.modules, args.jobs, args.timeout, confirm=not args.no_confirm, progress=progress,
                   pins=baseline)
    result['confirm_kills'] = not args.no_confirm
    survivors = not_killed(result['cases'])
    result.update(compare(survivors, baseline))
    result['missing_witnesses'] = witnesses
    unexecuted = unexecuted_witnesses(baseline, result['modules'])
    result['unexecuted_witnesses'] = unexecuted
    for item in unexecuted:
        print(f'  UNEXECUTED_WITNESS {item}')
    mismatched = pin_class_mismatches(result['cases'], baseline)
    result['pin_class_mismatches'] = mismatched
    for item in mismatched:
        print(f'  PIN_CLASS_MISMATCH {item}')
    blocking = [c for c in result['cases'] if c['verdict'] in BLOCKING]
    result['ok'] = not result['new_survivors'] and not result['stale_baseline'] and not blocking \
        and not witnesses and not unexecuted and not mismatched and bool(result['cases'])
    for rel, mod in sorted(result['modules'].items()):
        if mod['baseline'] != 'PASS':
            print(f"  BASELINE {mod['baseline']} {rel} (exit code {mod['baseline_exit_code']}) "
                  f"{json.dumps(mod.get('baseline_diagnostics', {}), sort_keys=True)}")
    for c in result['cases']:
        if c['verdict'] != 'KILLED':
            ident = f"{c['kind']} {c['key']}"
            note = 'pinned' if ident in baseline else 'NEW'
            print(f"  {c['verdict']} [{note}] {ident}  (line {c['line']}: {c['condition']})")
    for ident in result['stale_baseline']:
        print(f'  STALE_BASELINE {ident}')
    killed = result['counts'].get('KILLED', 0)
    print(f"guard sweep: {len(result['cases'])} mutants {result['mutants_by_form']}, {killed} killed "
          f"{result['kill_modes']}, {len(survivors)} not killed ({len(survivors & set(baseline))} pinned), "
          f"{len(blocking)} blocking -> {'OK' if result['ok'] else 'NOT_OK'}")
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(result, indent=1, sort_keys=True) + '\n', encoding='utf-8')
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
