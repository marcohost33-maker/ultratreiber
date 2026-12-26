"""W29 (Codex P1 on #11): integrity-only tests are never a kill in the guard sweep.

The source-integrity tests of the W14 gate and the W15 collector fail for every
mutant of a pinned file, so a kill resting on them says nothing about a guard.
tools/guard_sweep.py keeps running them but removes them from kill attribution.

W29.3: the witness a pin names is part of the selection of the pinned module. A
witness that cannot be selected, does not exist, is skipped or fails never lets
the sweep pass.

W29.4 (UDX-PR11 follow-up review): a test that reads the swept source as text never
proves behaviour. Reviewed text tests are listed by name; any other reader is
recognised by the runner while it runs, so a forgotten name cannot make a kill.
"""
from __future__ import annotations

import ast
import contextlib
import io
import json
import pathlib
import shutil
import subprocess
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

    def test_source_text_tests_are_no_kill(self):
        # W29.4: the witnesses of CI run 51570766017 that only searched the source text.
        for tid in ('tests.test_ut6_02_label_parity.PortableLabelParity.test_source_wiring',
                    'tests.test_w25_principal_matrix.DiscriminationSpec'
                    '.test_every_mutation_anchor_exists_exactly_once',
                    'tests.test_w25_principal_matrix.SquatterW252'
                    '.test_python_client_checks_the_label_before_writing',
                    'tests.test_w25_principal_matrix.SquatterW252.test_python_server_requires_equal_integrity'):
            with self.subTest(tid=tid), mock.patch.dict(globals(), PIN=tid):
                base = gs.index_run(record())
                alone = gs.judge_mutant(base, 1, record(failures=(tid,)))
                self.assertEqual((alone['mutant'], alone['integrity']), ('PASS', [tid]))
                both = gs.judge_mutant(base, 1, record(failures=(tid, BEHAVIOUR)))
                self.assertEqual([c['test_id'] for c in both['candidates']], [BEHAVIOUR])

    def test_an_unlisted_source_reader_is_unverified_not_a_kill(self):
        def run(*readers):
            r = record(failures=(PIN, BEHAVIOUR))
            for ev in r['events']:
                ev['reads_source'] = ev['test_id'] in readers
            return gs.judge_mutant(BASE, 1, r)

        self.assertEqual(run()['mutant'], 'CANDIDATE')                      # positive control
        judged = run(BEHAVIOUR)
        self.assertEqual((judged['mutant'], judged.get('candidates')), ('UNVERIFIED', None))
        self.assertEqual([(e['test_id'], e['reads_source']) for e in judged['unattributed']], [(BEHAVIOUR, True)])
        self.assertEqual(gs.decide('PASS', judged['mutant']), 'UNVERIFIED')

    def test_a_malformed_source_flag_is_no_evidence(self):
        for flag in (None, 0, 1, 'False', []):
            with self.subTest(flag=flag):
                r = record()
                r['events'][0]['reads_source'] = flag
                self.assertIsNone(gs.index_run(r))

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


def write_tree(test, files):
    tmp = tempfile.TemporaryDirectory(prefix='udx_gs13_')
    test.addCleanup(tmp.cleanup)
    root = pathlib.Path(tmp.name) / 'tree'
    for rel, text in {'udx_ref/__init__.py': '', 'tools/__init__.py': '', 'tests/__init__.py': '',
                      EXAMPLE_REL: EXAMPLE, **files}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding='utf-8')
    return root


# Each test sees every mutant of the module, and none of them calls check().
READERS = '''import inspect
import pathlib
import unittest

from tools.reader import source_of
from udx_ref import example

PATH = pathlib.Path(example.__file__)
WANT = ('    if n < 0:', '    if n != n:')


class Text(unittest.TestCase):
    def intact(self, text):
        for line in WANT:
            self.assertIn(line, text)

    def test_a_getsource(self):
        self.intact(inspect.getsource(example.check))

    def test_b_getsource_again(self):
        self.intact(inspect.getsource(example.check))

    def test_c_read_bytes(self):
        self.intact(PATH.read_bytes().decode())

    def test_d_through_a_tool(self):
        self.intact(source_of(example))
'''
FIXTURES = '''import pathlib
import unittest

from udx_ref import example

PATH = pathlib.Path(example.__file__)


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = PATH.read_text()

    def test_e_class_fixture(self):
        self.assertIn('    if n < 0:', self.text)
        self.assertIn('    if n != n:', self.text)
'''
CONSTANT = '''import pathlib
import unittest

from udx_ref import example

TEXT = pathlib.Path(example.__file__).read_text()


class Constant(unittest.TestCase):
    def test_f_module_constant(self):
        self.assertIn('    if n < 0:', TEXT)
        self.assertIn('    if n != n:', TEXT)
'''
READER_TOOL = '''def source_of(module):
    with open(module.__file__, encoding='utf-8') as fh:
        return fh.read()
'''
# Calls the code. The source file is opened too, but only to load the module and to
# print a traceback line: neither lets the test see the text.
CALLER = '''import importlib
import traceback
import unittest

from udx_ref import example


class Caller(unittest.TestCase):
    def test_both_directions(self):
        importlib.reload(example)
        try:
            example.check(-1)
        except example.E as exc:
            shown = traceback.format_exc()
            self.assertEqual(str(exc), 'NEGATIVE')
            self.assertIn('NEGATIVE', shown)
        else:
            self.fail('admitted')
        try:
            self.assertEqual(example.check(1), 1)
        except example.E as exc:
            self.fail(f'refused: {exc}')
'''
TEXT_TESTS = {'tests/test_readers.py': READERS, 'tests/test_fixture.py': FIXTURES,
              'tests/test_constant.py': CONSTANT, 'tools/reader.py': READER_TOOL}
TEXT_IDS = sorted(['tests.test_readers.Text.' + n for n in (
    'test_a_getsource', 'test_b_getsource_again', 'test_c_read_bytes', 'test_d_through_a_tool')]
    + ['tests.test_fixture.Fixture.test_e_class_fixture', 'tests.test_constant.Constant.test_f_module_constant'])


class SourceReaders(unittest.TestCase):
    """W29.4, through the real worker: no name of these tests is listed anywhere."""

    def _sweep(self, files):
        root = write_tree(self, files)
        result = gs.sweep([EXAMPLE_REL], 1, 60., repo=root,
                          copy_tree=lambda dest: shutil.copytree(root, dest, dirs_exist_ok=True))
        module = result['modules'][EXAMPLE_REL]
        self.assertEqual(module['baseline'], 'PASS')
        return module, {(c['line'], c['kind']): c for c in result['cases']}

    def test_text_tests_alone_kill_nothing(self):
        module, cases = self._sweep(TEXT_TESTS)
        self.assertEqual(module['unlisted_source_readers'], TEXT_IDS)
        self.assertEqual(len(cases), 4)
        for ident, case in cases.items():
            with self.subTest(ident=ident):                # every form failed, none is evidence
                self.assertEqual((case['verdict'], sorted(e['test_id'] for e in case.get('unattributed', ()))),
                                 ('UNVERIFIED', TEXT_IDS))

    def test_a_calling_test_beside_them_is_the_only_witness(self):
        module, cases = self._sweep({**TEXT_TESTS, 'tests/test_caller.py': CALLER})
        self.assertEqual(module['unlisted_source_readers'], TEXT_IDS)
        killed = {(6, 'ADMIT'), (6, 'REFUSE'), (8, 'REFUSE')}
        for ident, case in cases.items():
            with self.subTest(ident=ident):
                self.assertEqual((case['verdict'], [w['test_id'] for w in case.get('witnesses', ())]),
                                 ('KILLED', ['tests.test_caller.Caller.test_both_directions'])
                                 if ident in killed else ('UNVERIFIED', []))

    def test_an_import_is_no_read_under_either_name_of_the_loader(self):
        # Which name the loader has depends on whether something imported importlib before.
        target = ROOT / 'udx_ref' / 'core.py'
        for module, function, read in (('_frozen_importlib_external', 'get_code', False),
                                       ('importlib._bootstrap_external', 'get_code', False),
                                       ('importlib._bootstrap_external', 'get_source', True),
                                       ('some.other_loader', 'get_code', True)):
            with self.subTest(module=module, function=function):
                reads = gs.guard_sweep_runner.SourceReads([target])
                reads.current = 'tests.test_x.X.test_y'
                scope = {'__name__': module, 'audit': reads.audit, 'path': str(target)}
                exec(f"def get_data():\n    audit('open', (path, 'r', 0))\n"
                     f"def {function}():\n    get_data()\n", scope)
                scope[function]()
                self.assertEqual(reads.seen('tests.test_x.X.test_y'), read)

    def test_the_real_text_test_is_seen_and_its_calling_siblings_are_not(self):
        with tempfile.TemporaryDirectory(prefix='udx_gs14_') as tmp:
            out = pathlib.Path(tmp) / 'r.json'
            done = subprocess.run([sys.executable, '-B', str(gs.RUNNER), '--out', str(out),
                                   '--expect-module=udx_ref.windows_pipe', '--',
                                   'tests.test_ut6_02_label_parity.PortableLabelParity'],
                                  cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stderr[-500:])
            seen = {e['test_id'].rsplit('.', 1)[1]: e['reads_source']
                    for e in json.loads(out.read_text(encoding='utf-8'))['events']}
        self.assertEqual(seen, {'test_source_wiring': True,
                                'test_label_sddl_maps_exactly_the_supported_levels': False,
                                'test_label_sddl_refuses_every_other_value': False,
                                'test_build_sddl_label_follows_the_level_and_nothing_else': False})


class EvidenceEntry(unittest.TestCase):
    """W29.4 (P2 of the same review): an entry says whether its fingerprint can be recomputed."""

    def test_truncation_is_marked_exactly_when_the_fingerprint_cannot_be_recomputed(self):
        make = gs.guard_sweep_runner.fingerprint
        for size in (0, 1, 199, 200, 201, 2000):
            with self.subTest(size=size):
                ev = _event(BEHAVIOUR, 'FAIL')
                ev['reason'] = 'r' * size
                bound = [ev[k] for k in ('key', 'outcome', 'exc_type', 'origin', 'site')]
                ev['fingerprint'] = make(*bound, ev['reason'])
                entry = gs._brief(ev)
                self.assertEqual((len(entry['reason']), entry['reason_length']), (min(size, 200), size))
                again = make(*(entry[k] for k in ('key', 'outcome', 'exc_type', 'origin', 'site')), entry['reason'])
                self.assertEqual(entry['reason_truncated'], again != entry['fingerprint'])
                self.assertEqual(entry['reason_truncated'], size > 200)


class PinnedSelection(unittest.TestCase):
    def _tree(self):
        return write_tree(self, {'udx_ref/second.py': EXAMPLE, 'tests/test_regular.py': REGULAR,
                                 'tests/test_extra.py': EXTRA})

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
