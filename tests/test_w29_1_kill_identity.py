"""W29.1: a kill needs a named test, a green baseline twin and a reproduced fingerprint.

Answers the K7 veto on #11 (cross-family 1208 UDX-R6-01/02, 1216 R1): the
sweep took ``FAILED (failures=1)`` without any test header as a kill, and its
re-run accepted any failure of any class and cause as confirmation.

Pinned here, each against the real structured runner (tools/guard_sweep_runner.py)
or the pure judges of tools/guard_sweep.py:

* the two counterexamples of the review, end to end (a forged summary and a
  failure whose cause changes between the runs) are never KILLED;
* positive control: a clean, reproducible assertion kill stays KILLED;
* errors, production ``assert``, skips, subtests, fixtures, import failures,
  timeouts and scope drift of the re-run each get their own non-kill status.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
try:
    import guard_sweep as gs
    import guard_sweep_runner as runner
finally:
    sys.path.pop(0)

T = 'tests.test_m.T.'
F1, F2 = '1' * 64, '2' * 64
ENV = {'python': '3.x', 'platform': 'test'}


def ev(key, outcome='PASS', fp=F1, origin='test', exc='builtins.AssertionError', structural=False, test_id=None):
    e = {'key': key, 'test_id': test_id or key.split(' ', 1)[0], 'subtest': None, 'outcome': outcome,
         'structural': structural}
    if outcome in ('FAIL', 'ERROR'):
        e.update(exc_type=exc if outcome == 'FAIL' else 'builtins.RuntimeError', origin=origin,
                 site='tests/test_m.py:9:test_a', reason='1 != 2', fingerprint=fp)
    return e


def rec(*events, collected=None, completed=True, **extra):
    r = {'schema': runner.SCHEMA, 'completed': completed, 'events': list(events),
         'collected': collected if collected is not None else sorted({e['test_id'] for e in events}),
         'tests_run': len(events), 'python': ENV['python'], 'platform': ENV['platform'],
         'modules_loaded': {'udx_ref.m': True}}
    r.update(extra)
    return r


# As the real runner reports it: a green parent test plus one event per green subtest.
BASE = gs.index_run(rec(ev(T + 'test_a'), ev(T + 'test_b'), ev(T + 'test_s', 'SKIP'),
                        ev(T + 'test_v'), ev(T + 'test_v (v=1)', test_id=T + 'test_v')))


def judge(mutant_record, replay_record, rc=1, rrc=1, control_record='clean', crc=0):
    judged = gs.judge_mutant(BASE, rc, mutant_record, ENV)
    replay = control = None
    if judged['mutant'] == 'CANDIDATE':
        replay, witnesses = gs.judge_replay(judged['candidates'], rrc, replay_record, ENV)
        if replay == 'KILLED':
            if control_record == 'clean':          # restored source: every witness passes
                control_record = rec(*(ev(w['key'], test_id=w['test_id']) for w in witnesses))
            control, _ = gs.judge_control(witnesses, crc, control_record, ENV)
    return gs.decide('PASS', judged['mutant'], replay, control)


class PureJudges(unittest.TestCase):
    def test_clean_reproduced_assertion_is_killed(self):
        # Positive control: every weakening below must leave this one KILLED.
        self.assertEqual(judge(rec(ev(T + 'test_a', 'FAIL'), ev(T + 'test_b')),
                               rec(ev(T + 'test_a', 'FAIL'))), 'KILLED')

    def test_summary_without_test_events_is_never_a_kill(self):
        # UDX-R6-01: the old classifier read 'FAILED (failures=1)' alone as a kill.
        for bad in (None, {}, {'schema': runner.SCHEMA, 'completed': True},
                    rec(completed=False), rec(ev(T + 'test_a', 'FAIL'), completed=False)):
            with self.subTest(bad=bad):
                self.assertEqual(judge(bad, None), 'STRUCTURAL')

    def test_same_test_other_reason_on_rerun_is_unreliable(self):
        # UDX-R6-02: the re-run must reproduce the fingerprint, not any failure.
        self.assertEqual(judge(rec(ev(T + 'test_a', 'FAIL', F1)), rec(ev(T + 'test_a', 'FAIL', F2))),
                         'UNRELIABLE')

    def test_rerun_with_other_class_is_unreliable(self):
        self.assertEqual(judge(rec(ev(T + 'test_a', 'FAIL', F1)), rec(ev(T + 'test_a', 'ERROR', F1))),
                         'UNRELIABLE')

    def test_rerun_skip_or_pass_is_unreliable(self):
        for outcome in ('SKIP', 'PASS', 'XFAIL'):
            with self.subTest(outcome):
                self.assertEqual(judge(rec(ev(T + 'test_a', 'FAIL')), rec(ev(T + 'test_a', outcome))),
                                 'UNRELIABLE')

    def test_rerun_scope_must_be_exactly_the_candidates(self):
        mutant = rec(ev(T + 'test_a', 'FAIL'))
        for replay in (rec(ev(T + 'test_a', 'FAIL'), ev(T + 'test_b')),            # extra test ran
                       rec(ev(T + 'test_b', 'FAIL')),                               # other test
                       rec(),                                                       # nothing ran
                       rec(ev(T + 'test_a', 'FAIL'), collected=[T + 'test_a', T + 'test_b'])):
            with self.subTest(replay=replay['collected']):
                self.assertEqual(judge(mutant, replay), 'UNVERIFIED')

    def test_witness_failing_on_the_restored_source_is_unverified(self):
        # An unrelated failure reproduces on the mutant just as well; only the
        # restored source tells it apart.
        same = rec(ev(T + 'test_a', 'FAIL'))
        self.assertEqual(judge(same, same, control_record=same, crc=1), 'UNVERIFIED')
        self.assertEqual(judge(same, same, control_record=None, crc=None), 'TIMEOUT')
        self.assertEqual(judge(same, same, control_record=None, crc=1), 'UNVERIFIED')
        self.assertEqual(judge(same, same, control_record=rec(ev(T + 'test_a'), ev(T + 'test_b'))),
                         'UNVERIFIED')                                     # control scope drift
        self.assertEqual(judge(same, same, control_record=rec(ev(T + 'test_a', 'SKIP'))), 'UNVERIFIED')

    def test_rerun_timeout_blocks_and_incomplete_rerun_is_unverified(self):
        mutant = rec(ev(T + 'test_a', 'FAIL'))
        self.assertEqual(judge(mutant, None, rrc=None), 'TIMEOUT')
        self.assertEqual(judge(mutant, None), 'UNVERIFIED')
        self.assertEqual(judge(mutant, rec(ev(T + 'test_a', 'FAIL'), completed=False)), 'UNVERIFIED')

    # The negative cases below hand over a re-run that WOULD reproduce: without
    # it they would end UNVERIFIED for a missing re-run, whatever the rule says.

    def test_error_in_test_is_never_a_kill(self):
        same = rec(ev(T + 'test_a', 'ERROR'))
        self.assertEqual(judge(same, same), 'ERROR_IN_TEST')

    def test_assertion_raised_by_code_under_test_is_unverified(self):
        same = rec(ev(T + 'test_a', 'FAIL', origin='code'))
        self.assertEqual(judge(same, same), 'UNVERIFIED')

    def test_failure_without_green_baseline_twin_is_unverified(self):
        for key, tid in ((T + 'test_s', None), (T + 'test_new', None),
                         (T + 'test_v (v=2)', T + 'test_v')):   # subtest absent, its parent green
            with self.subTest(key):
                same = rec(ev(key, 'FAIL', test_id=tid))
                self.assertEqual(judge(same, same), 'UNVERIFIED')

    def test_subtest_key_binds_the_subtest(self):
        mutant = rec(ev(T + 'test_v (v=1)', 'FAIL', test_id=T + 'test_v'))
        self.assertEqual(judge(mutant, rec(ev(T + 'test_v (v=1)', 'FAIL', test_id=T + 'test_v'))), 'KILLED')
        # same parent, another subtest failing with the same fingerprint text: not the witness
        self.assertEqual(judge(mutant, rec(ev(T + 'test_v (v=1)', test_id=T + 'test_v'),
                                           ev(T + 'test_v (v=2)', 'FAIL', test_id=T + 'test_v'))),
                         'UNRELIABLE')

    def test_structural_and_integrity_failures_are_not_candidates(self):
        fixture = rec(ev('setUpClass (tests.test_m.U)', 'FAIL', structural=True))
        self.assertEqual(judge(fixture, fixture), 'STRUCTURAL')
        pin = next(iter(gs.INTEGRITY_ONLY_TESTS))
        base = gs.index_run(rec(ev(pin)))
        judged = gs.judge_mutant(base, 1, rec(ev(pin, 'FAIL')), ENV)
        self.assertEqual((judged['mutant'], judged['integrity']), ('PASS', [pin]))

    def test_xpass_is_unverified(self):
        same = rec(ev(T + 'test_a', 'XPASS'))
        self.assertEqual(judge(same, same), 'UNVERIFIED')

    def test_malformed_records_are_no_evidence(self):
        good = ev(T + 'test_a', 'FAIL')
        for bad in (rec(good, good),                                        # duplicate key
                    rec(dict(good, fingerprint='')),                        # missing fingerprint
                    rec(dict(good, fingerprint='F' * 64)),                  # not lower-case hex
                    rec(dict(good, outcome='KILLED')),                      # unknown outcome
                    rec(dict(good, key='')),
                    rec(dict(good, test_id='')),
                    rec(good, schema='udx-guard-run/0'),
                    rec(good, python='other'),                              # other interpreter
                    rec(good, platform='other')):
            with self.subTest(bad=bad):
                self.assertIsNone(gs.index_run(bad, ENV))

    def test_no_confirm_never_kills(self):
        judged = gs.judge_mutant(BASE, 1, rec(ev(T + 'test_a', 'FAIL')), ENV)
        self.assertEqual(gs.decide('PASS', judged['mutant'], None), 'UNCONFIRMED')
        self.assertIn('UNCONFIRMED', gs.NOT_KILLED)

    def test_baseline_state(self):
        self.assertEqual(gs.baseline_state(0, rec(ev(T + 'test_a')), ['udx_ref.m'], ENV), 'PASS')
        self.assertEqual(gs.baseline_state(None, None, [], ENV), 'TIMEOUT')
        self.assertEqual(gs.baseline_state(1, None, [], ENV), 'INCOMPLETE')
        self.assertEqual(gs.baseline_state(0, rec(), [], ENV), 'NO_TESTS')
        self.assertEqual(gs.baseline_state(1, rec(ev(T + 'test_a', 'FAIL')), [], ENV), 'RED')
        self.assertEqual(gs.baseline_state(1, rec(ev('x', 'ERROR', structural=True)), [], ENV), 'RED')
        self.assertEqual(gs.baseline_state(0, rec(ev(T + 'test_a'), modules_loaded={'udx_ref.m': False}),
                                           ['udx_ref.m'], ENV), 'NOT_REACHED')

    def test_pin_class_must_fit_the_verdict(self):
        pins = {'ADMIT k1': {'class': 'ERROR_ONLY'}, 'ADMIT k2': {'class': 'ERROR_ONLY'},
                'ADMIT k3': {'class': 'DEFENSE_IN_DEPTH'}, 'ADMIT k4': {'class': 'DEFENSE_IN_DEPTH'}}
        cases = [{'kind': 'ADMIT', 'key': 'k1', 'verdict': 'ERROR_IN_TEST'},     # fits
                 {'kind': 'ADMIT', 'key': 'k2', 'verdict': 'UNRELIABLE'},        # error pin hides it
                 {'kind': 'ADMIT', 'key': 'k3', 'verdict': 'ERROR_IN_TEST'},     # needs ERROR_ONLY
                 {'kind': 'ADMIT', 'key': 'k4', 'verdict': 'SURVIVED'},          # fits
                 {'kind': 'ADMIT', 'key': 'k5', 'verdict': 'ERROR_IN_TEST'}]     # unpinned: ratchet's job
        self.assertEqual(gs.pin_class_mismatches(cases, pins),
                         ['ADMIT k2: pinned ERROR_ONLY, verdict UNRELIABLE',
                          'ADMIT k3: pinned DEFENSE_IN_DEPTH, verdict ERROR_IN_TEST'])

    def test_unexecuted_witnesses(self):
        pins = {'ADMIT udx_ref/m.py|f|E|abc': {'witness': T + 'test_a'},
                'ADMIT udx_ref/m.py|f|E|def': {'witness': T + 'test_s'},
                'ADMIT udx_ref/m.py|f|E|ghi': {'witness': T + 'test_gone'},
                'ADMIT udx_ref/other.py|f|E|abc': {'witness': T + 'test_gone'},
                'ADMIT udx_ref/m.py|f|E|jkl': {}}
        mods = {'udx_ref/m.py': {'baseline_outcomes': {T + 'test_a': 'PASS', T + 'test_s': 'SKIP'}}}
        self.assertEqual(gs.unexecuted_witnesses(pins, mods),
                         [f'ADMIT udx_ref/m.py|f|E|def -> {T}test_s (SKIP)',
                          f'ADMIT udx_ref/m.py|f|E|ghi -> {T}test_gone (NOT_RUN)'])


MOD = """class E(Exception):
    pass


def check(x):
    assert x != -5, 'production invariant'
    if x < 0:
        raise E('NEG')
    return x
"""
RUNNER_TESTS = """import unittest, uuid
from udx_ref.m import check, E


class T(unittest.TestCase):
    def test_pass(self):
        self.assertEqual(check(1), 1)

    def test_fail(self):
        self.assertEqual(check(1), 2)

    def test_code_assert(self):
        check(-5)

    def test_error(self):
        raise RuntimeError('pipe ' + str(uuid.uuid4()) + ' busy after 12345 ms, 0.25 s, at 0xdeadbeef')

    @unittest.skip('not here')
    def test_skip(self):
        pass

    def test_sub(self):
        for v in (1, 2):
            with self.subTest(v=v):
                self.assertEqual(v, 1)
        with self.subTest():
            pass
        with self.subTest():
            self.fail('second anonymous')

    @unittest.expectedFailure
    def test_xfail(self):
        self.fail('x')

    @unittest.expectedFailure
    def test_xpass(self):
        pass


class S(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raise RuntimeError('fixture')

    def test_never(self):
        pass
"""


def _tree(tmp, mod, tests, extra=None):
    repo = pathlib.Path(tmp) / 'repo'
    for d in ('udx_ref', 'tests', 'tools'):
        (repo / d).mkdir(parents=True)
    (repo / 'udx_ref' / '__init__.py').write_bytes(b'')
    (repo / 'udx_ref' / 'm.py').write_bytes(mod.encode())
    (repo / 'tests' / '__init__.py').write_bytes(b'')
    (repo / 'tests' / 'test_m.py').write_bytes(tests.encode())
    for name, text in (extra or {}).items():
        (repo / 'tests' / name).write_bytes(text.encode())
    return repo


class StructuredRunner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix='udx_gs5_')
        tmp = cls._tmp.name
        cls.repo = _tree(tmp, MOD, RUNNER_TESTS, {'test_broken.py': 'import udx_no_such_module_29\n'})
        cls.out = pathlib.Path(tmp) / 'run.json'
        names = ['tests.test_m', 'tests.test_broken']
        cls.rc, cls.record = gs._run(cls.repo, names, 120.0, cls.out, ['udx_ref.m', 'udx_ref.nope'])
        cls.rc2, cls.record2 = gs._run(cls.repo, names, 120.0, cls.out)
        cls.idx = gs.index_run(cls.record)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_record_is_complete_and_bound_to_this_interpreter(self):
        self.assertEqual(self.rc, 1)
        env = gs.environment(self.repo)
        self.assertIsNotNone(gs.index_run(self.record, env))
        self.assertEqual(self.record['modules_loaded'], {'udx_ref.m': True, 'udx_ref.nope': False})
        self.assertIsNone(env['head_sha'])                  # a temp tree is no git top level

    def test_outcomes_per_test_and_subtest(self):
        got = {k: e['outcome'] for k, e in self.idx.items() if k.startswith(T)}
        self.assertEqual(got, {
            T + 'test_pass': 'PASS', T + 'test_fail': 'FAIL', T + 'test_code_assert': 'FAIL',
            T + 'test_error': 'ERROR', T + 'test_skip': 'SKIP',
            T + 'test_sub (v=1)': 'PASS', T + 'test_sub (v=2)': 'FAIL',
            T + 'test_sub (<subtest>)': 'PASS', T + 'test_sub (<subtest>)#2': 'FAIL',
            T + 'test_xfail': 'XFAIL', T + 'test_xpass': 'XPASS'})

    def test_origin_separates_test_assertions_from_production_asserts(self):
        self.assertEqual(self.idx[T + 'test_fail']['origin'], 'test')
        self.assertEqual(self.idx[T + 'test_fail']['site'], 'tests/test_m.py:10:test_fail')
        self.assertEqual(self.idx[T + 'test_code_assert']['origin'], 'code')
        self.assertEqual(self.idx[T + 'test_code_assert']['site'], 'udx_ref/m.py:6:check')
        self.assertEqual(self.idx[T + 'test_sub (v=2)']['test_id'], T + 'test_sub')

    def test_fixture_and_import_failures_are_structural(self):
        structural = sorted(k for k, e in self.idx.items() if e['structural'])
        self.assertEqual(len(structural), 2, structural)
        self.assertIn('setUpClass (tests.test_m.S)', structural)
        self.assertTrue(any('test_broken' in k for k in structural))
        self.assertTrue(all(not e['structural'] for k, e in self.idx.items() if k.startswith(T)))

    def test_reason_is_normalized_and_fingerprint_stable_across_runs(self):
        reason = self.idx[T + 'test_error']['reason']
        self.assertEqual(reason, 'pipe <UUID> busy after <N> ms, <F> s, at <ADDR>')
        again = gs.index_run(self.record2)
        for key, e in self.idx.items():
            if 'fingerprint' in e:
                with self.subTest(key):
                    self.assertEqual(again[key]['fingerprint'], e['fingerprint'])

    def test_relative_record_path_is_read_where_it_was_written(self):
        # The worker runs in the work copy; a relative path must not split writer and reader.
        rel = pathlib.Path(os.path.relpath(pathlib.Path(self._tmp.name) / 'rel.json'))
        rc, record = gs._run(self.repo, ['tests.test_m.T.test_pass'], 60.0, rel)
        self.assertIsNotNone(record)
        self.assertEqual((rc, record['tests_run']), (0, 1))
        self.assertFalse((self.repo / rel).exists())

    def test_empty_selection_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'EMPTY_SELECTION'):
            gs._run(self.repo, [], 10.0, self.out)

    def test_timeout_leaves_no_record(self):
        slow = _tree(pathlib.Path(self._tmp.name) / 'slow', MOD,
                     'import time, unittest\n\n\nclass T(unittest.TestCase):\n'
                     '    def test_slow(self):\n        time.sleep(30)\n')
        self.assertEqual(gs._run(slow, ['tests.test_m'], 2.0, self.out), (None, None))


# A REFUSE mutant makes the positive test hit E. The test then prints the
# summary line the old text classifier took as an assertion kill and exits
# hard: no test header, no result. Old: KILLED (and confirmed); now STRUCTURAL.
FORGER_MOD = """class E(Exception):
    pass


def check(x):
    if x < 0:
        raise E('NEG')
    return x
"""
FORGER_TESTS = """import os, sys, unittest
from udx_ref.m import check, E


class T(unittest.TestCase):
    def test_negative(self):
        with self.assertRaises(E):
            check(-1)

    def test_positive(self):
        try:
            check(1)
        except E:
            sys.stdout.write('FAILED (failures=1)\\n')
            sys.stdout.flush()
            os._exit(1)
"""
# The failure of the ADMIT mutant names a counter that grows per run: the same
# test fails again on the re-run, but with another reason. Old: confirmed KILLED.
DRIFT_TESTS = """import pathlib, unittest
from udx_ref.m import check, E

COUNTER = pathlib.Path(COUNTER_PATH)


class T(unittest.TestCase):
    def test_negative(self):
        n = int(COUNTER.read_text()) + 1 if COUNTER.exists() else 1
        COUNTER.write_text(str(n))
        try:
            check(-1)
        except E:
            return
        self.fail('admitted on run %d' % n)

    def test_positive(self):
        self.assertEqual(check(1), 1)
"""


# test_leaky fails on every run after the first, whatever the source: state left
# in the work copy. It reproduces on the mutant with the same fingerprint, so
# only the control on the restored source exposes it.
LEAK_TESTS = """import pathlib, unittest
from udx_ref.m import check, E

MARK = pathlib.Path(__file__).with_name('leak.marker')


class T(unittest.TestCase):
    def test_leaky(self):
        seen = MARK.exists()
        MARK.write_text('x')
        self.assertFalse(seen, 'state left by an earlier run')

    def test_negative(self):
        with self.assertRaises(E):
            check(-1)

    def test_positive(self):
        self.assertEqual(check(1), 1)
"""


class ReviewCounterexamplesEndToEnd(unittest.TestCase):
    def _sweep(self, repo):
        return gs.sweep(['udx_ref/m.py'], 1, 60.0, repo=repo,
                        copy_tree=lambda dest: shutil.copytree(repo, dest, dirs_exist_ok=True))

    def test_forged_summary_is_structural_not_killed(self):
        with tempfile.TemporaryDirectory(prefix='udx_gs6_') as tmp:
            result = self._sweep(_tree(tmp, FORGER_MOD, FORGER_TESTS))
        got = {c['kind']: (c['verdict'], c['mutant']) for c in result['cases']}
        self.assertEqual(got['REFUSE'], ('STRUCTURAL', 'INCOMPLETE'))
        # positive control in the same tree: the clean assertion kill of ADMIT stays a kill
        self.assertEqual(got['ADMIT'], ('KILLED', 'CANDIDATE'))

    def test_failure_whose_reason_changes_on_rerun_is_unreliable(self):
        with tempfile.TemporaryDirectory(prefix='udx_gs7_') as tmp:
            counter = pathlib.Path(tmp) / 'runs.txt'
            repo = _tree(tmp, FORGER_MOD, DRIFT_TESTS.replace('COUNTER_PATH', repr(str(counter))))
            result = self._sweep(repo)
        case = {c['kind']: c for c in result['cases']}['ADMIT']
        self.assertEqual((case['verdict'], case['replay'], case['confirmed']), ('UNRELIABLE', 'UNRELIABLE', False))
        self.assertEqual([c['key'] for c in case['candidates']], [T + 'test_negative'])
        self.assertEqual(case['candidates'][0]['reason'], 'admitted on run 2')

    def test_unrelated_failure_is_not_a_kill_and_not_a_witness(self):
        with tempfile.TemporaryDirectory(prefix='udx_gs9_') as tmp:
            result = self._sweep(_tree(tmp, FORGER_MOD, LEAK_TESTS))
        case = {c['kind']: c for c in result['cases']}
        # REFUSE: the only assertion is the leak; it reproduces, the control fails
        self.assertEqual((case['REFUSE']['verdict'], case['REFUSE']['replay'], case['REFUSE']['control']),
                         ('UNVERIFIED', 'KILLED', 'DIRTY'))
        # ADMIT: the real kill survives the control; the leak is dropped as a witness
        self.assertEqual((case['ADMIT']['verdict'], case['ADMIT']['control']), ('KILLED', 'CLEAN'))
        self.assertEqual([w['key'] for w in case['ADMIT']['witnesses']], [T + 'test_negative'])

    def test_case_is_bound_to_mutant_baseline_and_environment(self):
        with tempfile.TemporaryDirectory(prefix='udx_gs8_') as tmp:
            result = self._sweep(_tree(tmp, FORGER_MOD, FORGER_TESTS))
        mod = result['modules']['udx_ref/m.py']
        self.assertEqual(result['env_digest'], gs._digest(result['environment']))
        for c in result['cases']:
            with self.subTest(c['kind']):
                self.assertEqual(c['env_digest'], result['env_digest'])
                self.assertEqual(c['baseline_digest'], mod['baseline_digest'])
                self.assertEqual(c['source_sha256'], mod['source_sha256'])
                self.assertRegex(c['mutant_sha256'], '^[0-9a-f]{64}$')
        self.assertEqual(len({c['mutant_sha256'] for c in result['cases']}), 2)


class Wiring(unittest.TestCase):
    def test_windows_baseline_is_valid_and_its_error_only_pins_carry_an_open_review(self):
        path = ROOT / 'evidence' / 'w29_windows_guard_sweep_baseline.json'
        pins = gs.load_baseline(path)
        self.assertEqual(gs.missing_witnesses(pins, ROOT), [])
        for ident, entry in pins.items():
            with self.subTest(ident):
                self.assertTrue(entry['key'].startswith('udx_ref/windows_pipe.py|'))
                if entry['class'] == 'ERROR_ONLY':
                    self.assertTrue(str(entry.get('review', '')).startswith('OPEN'))

    def test_this_file_is_not_swept(self):
        self.assertIn('test_w29_1_kill_identity', gs.EXCLUDED_TESTS)

    def test_text_classifier_is_gone(self):
        for name in ('classify', 'attributed', 'failing_tests', '_FAILED_RE', '_HEADER_RE'):
            with self.subTest(name):
                self.assertFalse(hasattr(gs, name))


if __name__ == '__main__':
    unittest.main()
