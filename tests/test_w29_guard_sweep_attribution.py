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


def run_output(failures=(), errors=(), ran=10):
    lines = []
    for tid in failures:
        lines += ['=' * 70, f'FAIL: {tid.rsplit(".", 1)[1]} ({tid})', '-' * 70, 'AssertionError: x']
    for tid in errors:
        lines += ['=' * 70, f'ERROR: {tid.rsplit(".", 1)[1]} ({tid})', '-' * 70, 'RuntimeError: x']
    parts = ([f'failures={len(failures)}'] if failures else []) + ([f'errors={len(errors)}'] if errors else [])
    lines += ['-' * 70, f'Ran {ran} tests in 0.1s', '', f'FAILED ({", ".join(parts)})' if parts else 'OK']
    return '\n'.join(lines) + '\n'


class Attribution(unittest.TestCase):
    def test_only_integrity_failures_are_a_survivor(self):
        out = run_output(failures=(PIN, PIN15))
        self.assertEqual(gs.classify(1, out), 'FAIL_ASSERTION')          # what the sweep used to count
        cls, integrity = gs.attributed(1, out)
        self.assertEqual(cls, 'PASS')
        self.assertEqual(integrity, sorted((PIN, PIN15)))
        self.assertEqual(gs.decide('PASS', cls), 'SURVIVED')

    def test_behavioural_failure_still_kills(self):
        # Negative control of the exclusion: a real behavioural kill stays a kill.
        cls, integrity = gs.attributed(1, run_output(failures=(PIN, BEHAVIOUR)))
        self.assertEqual((cls, integrity), ('FAIL_ASSERTION', [PIN]))
        self.assertEqual(gs.decide('PASS', cls), 'KILLED')

    def test_behavioural_error_is_error_in_test(self):
        cls, _ = gs.attributed(1, run_output(failures=(PIN,), errors=(BEHAVIOUR,)))
        self.assertEqual(cls, 'FAIL_ERROR_IN_TEST')

    def test_runs_without_integrity_failures_are_unchanged(self):
        for rc, out in ((0, run_output()), (1, run_output(failures=(BEHAVIOUR,))),
                        (1, run_output(errors=(BEHAVIOUR,))), (None, ''), (1, 'garbage')):
            with self.subTest(out=out[:40]):
                self.assertEqual(gs.attributed(rc, out), (gs.classify(rc, out), []))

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
