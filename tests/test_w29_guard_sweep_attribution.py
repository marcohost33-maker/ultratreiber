"""W29 (Codex P1 on #11): integrity-only tests are never a kill in the guard sweep.

The source-integrity tests of the W14 gate and the W15 collector fail for every
mutant of a pinned file, so a kill resting on them says nothing about a guard.
tools/guard_sweep.py keeps running them but removes them from kill attribution.
"""
from __future__ import annotations

import ast
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
try:
    import guard_sweep as gs
finally:
    sys.path.pop(0)

PIN = 'tests.test_w14_acl_static_gate.W14AncestryAndPinTests.test_pinned_sources_match_current_tree'
PIN15 = 'tests.test_w15_windows_evidence.PublicPrepAncestryAndPinTests.test_pinned_sources_match_current_tree'
BEHAVIOUR = 'tests.test_w12_windows_pipe.WindowsPipeRuntime.test_sid_mismatch_denied'


def _event(tid, outcome):
    ev = {'key': tid, 'test_id': tid, 'subtest': None, 'outcome': outcome, 'structural': False}
    if outcome in ('FAIL', 'ERROR'):
        ev.update(exc_type='builtins.AssertionError' if outcome == 'FAIL' else 'builtins.RuntimeError',
                  origin='test', site='tests/x.py:1:t', reason='x', fingerprint='f' * 64)
    return ev


def record(failures=(), errors=()):
    """W29.1: a structured runner record instead of unittest's text output."""
    tids = [PIN, PIN15, BEHAVIOUR]
    events = [_event(t, 'FAIL' if t in failures else 'ERROR' if t in errors else 'PASS') for t in tids]
    return {'schema': gs.guard_sweep_runner.SCHEMA, 'completed': True, 'events': events,
            'collected': tids, 'tests_run': len(tids)}


BASE = gs.index_run(record())


class Attribution(unittest.TestCase):
    def test_only_integrity_failures_are_a_survivor(self):
        judged = gs.judge_mutant(BASE, 1, record(failures=(PIN, PIN15)))
        self.assertEqual(judged['mutant'], 'PASS')
        self.assertEqual(judged['integrity'], sorted((PIN, PIN15)))
        self.assertEqual(gs.decide('PASS', judged['mutant']), 'SURVIVED')

    def test_behavioural_failure_still_is_a_kill_candidate(self):
        # Negative control of the exclusion: a real behavioural failure stays a candidate.
        judged = gs.judge_mutant(BASE, 1, record(failures=(PIN, BEHAVIOUR)))
        self.assertEqual((judged['mutant'], judged['integrity']), ('CANDIDATE', [PIN]))
        self.assertEqual([c['test_id'] for c in judged['candidates']], [BEHAVIOUR])

    def test_behavioural_error_is_error_in_test(self):
        judged = gs.judge_mutant(BASE, 1, record(failures=(PIN,), errors=(BEHAVIOUR,)))
        self.assertEqual(judged['mutant'], 'ERROR_IN_TEST')
        self.assertEqual(gs.decide('PASS', judged['mutant']), 'ERROR_IN_TEST')

    def test_runs_without_integrity_failures_have_no_integrity_list(self):
        for kw, want in (({}, 'PASS'), ({'failures': (BEHAVIOUR,)}, 'CANDIDATE'),
                         ({'errors': (BEHAVIOUR,)}, 'ERROR_IN_TEST')):
            with self.subTest(kw=kw):
                judged = gs.judge_mutant(BASE, 1 if kw else 0, record(**kw))    # the runner's exit code
                self.assertEqual((judged['mutant'], judged['integrity']), (want, []))
        self.assertEqual(gs.judge_mutant(BASE, None, None), {'mutant': 'TIMEOUT'})
        self.assertEqual(gs.judge_mutant(BASE, 1, None), {'mutant': 'INCOMPLETE'})

    def test_every_listed_integrity_test_exists(self):
        # A renamed test would silently drop out of the list and count as a kill again.
        for tid in sorted(gs.INTEGRITY_ONLY_TESTS):
            pkg, module, cls, name = tid.split('.')
            tree = ast.parse((ROOT / pkg / f'{module}.py').read_bytes())
            found = any(isinstance(n, ast.ClassDef) and n.name == cls
                        and any(isinstance(f, ast.FunctionDef) and f.name == name for f in n.body)
                        for n in tree.body)
            self.assertTrue(found, tid)

    def test_this_file_is_not_swept(self):
        self.assertIn('test_w29_guard_sweep_attribution', gs.EXCLUDED_TESTS)


if __name__ == '__main__':
    unittest.main()
