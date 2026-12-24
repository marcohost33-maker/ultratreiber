"""W29 (Codex P1 on #11): integrity-only tests are never a kill in the guard sweep.

The source-integrity tests of the W14 gate and the W15 collector fail for every
mutant of a pinned file, so a kill resting on them says nothing about a guard.
tools/guard_sweep.py keeps running them but removes them from kill attribution.

W29.3: the witness a pin names is part of the selection of the pinned module. A
witness that cannot be selected, does not exist, is skipped or fails never lets
the sweep pass.
"""
from __future__ import annotations

import ast
import contextlib
import io
import json
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from tests._outcome import outcome

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
try:
    import guard_sweep as gs
finally:
    sys.path.pop(0)

PIN = 'tests.test_w14_acl_static_gate.W14AncestryAndPinTests.test_pinned_sources_match_current_tree'
PIN15 = 'tests.test_w15_windows_evidence.PublicPrepAncestryAndPinTests.test_pinned_sources_match_current_tree'
PIN_RULE = 'tests.test_w29_fd_handoff_length.IdRule.test_rule_is_the_one_the_argument_is_about'
BEHAVIOUR = 'tests.test_w12_windows_pipe.WindowsPipeRuntime.test_sid_mismatch_denied'


def _event(tid, outcome):
    ev = {'key': tid, 'test_id': tid, 'subtest': None, 'outcome': outcome, 'structural': False}
    if outcome in ('FAIL', 'ERROR'):
        ev.update(exc_type='builtins.AssertionError' if outcome == 'FAIL' else 'builtins.RuntimeError',
                  origin='test', site='tests/x.py:1:t', reason='x', fingerprint='f' * 64)
    return ev


def record(failures=(), errors=()):
    """W29.1: a structured runner record instead of unittest's text output."""
    tids = [PIN, PIN15, PIN_RULE, BEHAVIOUR]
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

    def test_syntax_tree_pin_of_the_id_rule_is_no_kill(self):
        judged = gs.judge_mutant(BASE, 1, record(failures=(PIN_RULE,)))
        self.assertEqual((judged['mutant'], judged['integrity']), ('PASS', [PIN_RULE]))
        judged = gs.judge_mutant(BASE, 1, record(failures=(PIN_RULE, BEHAVIOUR)))
        self.assertEqual([c['test_id'] for c in judged['candidates']], [BEHAVIOUR])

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


EXAMPLE = '''class E(Exception):
    pass


def check(n):
    if n < 0:
        raise E('NEGATIVE')
    if n != n:
        raise E('UNREACHABLE')
    return n
'''
REGULAR = '''import unittest
from udx_ref.example import E, check


class Case(unittest.TestCase):
    def test_negative(self):
        try:
            check(-1)
        except E as exc:
            self.assertEqual(str(exc), 'NEGATIVE')
        else:
            self.fail('admitted')

    def test_positive(self):
        try:
            self.assertEqual(check(1), 1)
        except E as exc:
            self.fail(f'refused: {exc}')
'''
# Names neither the module nor anything that imports it: tests_for cannot find it.
EXTRA = '''import unittest


class X(unittest.TestCase):
    def test_count(self):
        self.assertEqual(2 + 2, 4)

    def test_fails(self):
        self.assertEqual(2 + 2, 5)

    @unittest.skip('not on this platform')
    def test_skipped(self):
        self.fail('never')
'''
EXAMPLE_REL = 'udx_ref/example.py'
WITNESS = 'tests.test_extra.X.test_count'


class PinnedSelection(unittest.TestCase):
    def _tree(self):
        tmp = tempfile.TemporaryDirectory(prefix='udx_gs13_')
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name) / 'tree'
        for rel, text in {'udx_ref/__init__.py': '', 'tools/__init__.py': '', 'tests/__init__.py': '',
                          EXAMPLE_REL: EXAMPLE, 'udx_ref/second.py': EXAMPLE,
                          'tests/test_regular.py': REGULAR, 'tests/test_extra.py': EXTRA}.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding='utf-8')
        return root

    @staticmethod
    def _copy(root):
        return lambda dest: shutil.copytree(root, dest, dirs_exist_ok=True)

    @staticmethod
    def _unreachable(root):
        guard, = [g for g in gs.inventory(EXAMPLE_REL, (root / EXAMPLE_REL).read_bytes())
                  if g['code'] == 'E:UNREACHABLE']
        return guard['key']

    def _main(self, witness):
        """The real main() on the synthetic tree -> (exit code, JSON result, printed text)."""
        root = self._tree()
        pin = {'kind': 'ADMIT', 'key': self._unreachable(root), 'class': 'EQUIVALENT', 'reason': 'x',
               'witness': witness}
        pins, out = root.parent / 'pins.json', root.parent / 'out.json'
        pins.write_text(json.dumps({'accepted_survivors': [pin]}), encoding='utf-8')
        real_sweep, real_missing = gs.sweep, gs.missing_witnesses

        def sweep(*args, **kw):                         # only the tree differs from a CI run
            return real_sweep(*args, repo=root, copy_tree=self._copy(root), **kw)

        printed = io.StringIO()
        with mock.patch.object(gs, 'sweep', sweep), \
                mock.patch.object(gs, 'missing_witnesses', lambda base: real_missing(base, root)), \
                contextlib.redirect_stdout(printed):
            code = gs.main([EXAMPLE_REL, '--baseline', str(pins), '--jobs', '1', '--timeout', '60',
                            '--json', str(out)])
        return code, json.loads(out.read_text(encoding='utf-8')), printed.getvalue()

    def test_recorded_baseline(self):
        refs = gs.load_baseline(ROOT / 'evidence/w31_guard_sweep_baseline.json')
        path = 'udx_ref/credentialed_handoff.py'
        self.assertEqual(gs.with_pinned_tests(path, [], refs),
                         ['tests.test_w28_credentialed_length.CredentialedLength.test_fixed_envelope'])

    def test_every_recorded_witness_names_the_module_it_covers(self):
        # A selected witness that never touches the pinned module passes whatever the
        # module does. The pin on credentialed_handoff named such a witness until W29.3.
        for file in ('w31_guard_sweep_baseline.json', 'w29_windows_guard_sweep_baseline.json'):
            for ident, entry in sorted(gs.load_baseline(ROOT / 'evidence' / file).items()):
                if entry.get('witness'):
                    with self.subTest(ident=ident):
                        rel = ident.split(' ', 1)[1].split('|', 1)[0]
                        module = '.'.join(entry['witness'].split('.')[:2])
                        self.assertIn(module, gs.tests_for(rel))

    def test_no_duplicate_or_unrelated(self):
        name = 'tests.test_extra.X.test_count'
        pins = {'ADMIT src/a.py|a': {'witness': name},
                'REFUSE src/a.py|b': {'witness': name},
                'REFUSE src/a.py|c': {}}
        selected = ['tests.test_other']
        self.assertEqual(outcome(gs.with_pinned_tests, 'src/a.py', selected, pins), ['tests.test_other', name])
        self.assertEqual(selected, ['tests.test_other'])                    # the input is not changed
        self.assertEqual(gs.with_pinned_tests('src/a.py', ['tests.test_extra'], pins),
                         ['tests.test_extra'])
        self.assertEqual(gs.with_pinned_tests('src/b.py', [], pins), [])

    def test_unselectable_witness_names_pin_and_witness(self):
        # Each name violates exactly one condition; WITNESS is the positive control.
        ident = 'ADMIT src/a.py|x'
        self.assertEqual(gs.with_pinned_tests('src/a.py', [], {ident: {'witness': WITNESS}}), [WITNESS])
        for case, witness in (('five parts', WITNESS + '.more'),
                              ('other package', 'pkg.test_extra.X.test_count'),
                              ('not a test module', 'tests.extra.X.test_count'),
                              ('not a test method', 'tests.test_extra.X.count'),
                              ('not an identifier', 'tests.test_extra.X-.test_count'),
                              ('excluded module', 'tests.test_w29_1_kill_identity.X.test_count')):
            with self.subTest(case=case):
                try:
                    observed = gs.with_pinned_tests('src/a.py', [], {ident: {'witness': witness}})
                except ValueError as exc:
                    observed = str(exc)
                self.assertEqual(observed, f'WITNESS_NOT_SELECTABLE: {ident} -> {witness}')

    def test_unselectable_witness_of_the_last_module_stops_before_any_work(self):
        root = self._tree()
        pins = {'ADMIT udx_ref/second.py|x': {'witness': 'tests.test_w29_1_kill_identity.X.test_count'}}
        done = []

        def run(*args, **kw):
            done.append('run')
            return None, None

        def copy(dest):
            done.append('copy')
            self._copy(root)(dest)

        with mock.patch.object(gs, '_run', run):
            with self.assertRaisesRegex(ValueError, r'^WITNESS_NOT_SELECTABLE: ADMIT udx_ref/second\.py\|x -> '):
                gs.sweep([EXAMPLE_REL, 'udx_ref/second.py'], 1, 60., repo=root, pins=pins, copy_tree=copy)
        self.assertEqual(done, [])

    def test_main_runs_the_witness_of_a_pin(self):
        root = self._tree()
        self.assertEqual(gs.tests_for(EXAMPLE_REL, root), ['tests.test_regular'])     # not found by name
        code, result, printed = self._main(WITNESS)
        module = result['modules'][EXAMPLE_REL]
        self.assertEqual(module['tests'], ['tests.test_regular', WITNESS])
        self.assertEqual(module['baseline_outcomes'].get(WITNESS), 'PASS')
        self.assertEqual((code, result['counts']), (0, {'KILLED': 3, 'SURVIVED': 1}), printed)

    def test_main_is_never_green_without_a_passing_witness(self):
        # Same tree and same pin as the positive control above; only the witness differs.
        for witness, baseline, line in (
                ('tests.test_extra.X.test_skipped', 'PASS', 'UNEXECUTED_WITNESS'),
                ('tests.test_extra.X.test_fails', 'RED', 'UNEXECUTED_WITNESS'),
                ('tests.test_extra.X.test_nowhere', 'RED', 'MISSING_WITNESS'),
                ('tests.test_nowhere.X.test_count', 'RED', 'MISSING_WITNESS')):
            with self.subTest(witness=witness):
                code, result, printed = self._main(witness)
                self.assertEqual((code, result['ok']), (1, False), printed)
                self.assertEqual(result['modules'][EXAMPLE_REL]['baseline'], baseline)
                self.assertIn(f'  {line} ADMIT ', printed)
                self.assertEqual([i.split(' (')[0] for i in result['unexecuted_witnesses']],
                                 [f"ADMIT {self._unreachable(self._tree())} -> {witness}"])
                if baseline == 'RED':       # no verdict at all, not a kill and not a covered pin
                    self.assertEqual({c['verdict'] for c in result['cases']}, {'BASELINE_RED'})


if __name__ == '__main__':
    unittest.main()
