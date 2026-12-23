"""W29.3: the outcome helpers state an expectation; they must not hide an error.

Every test runs a small probe case through the real sweep worker
(``tools/guard_sweep_runner.py``) and looks at what the sweep would see.
"""
import pathlib
import subprocess
import sys
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / 'tools'))
try:
    import guard_sweep_runner as runner
finally:
    sys.path.pop(0)

from tests._outcome import accepted, describe, outcome, refused


class Denied(Exception):
    pass


def boom(exc):
    raise exc


def observe(body):
    """The events the sweep worker records for one test with this body."""
    class Probe(unittest.TestCase):
        def test_probe(self):
            body(self)
    result = runner.EventResult(str(REPO))
    Probe('test_probe').run(result)
    return result.events


class OutcomeHelpers(unittest.TestCase):
    def event(self, body):
        events = observe(body)
        self.assertEqual(len(events), 1)
        return events[0]

    def refuse(self, action, regex=''):
        def body(test):
            with refused(test, Denied, regex):
                action()
        return self.event(body)

    def accept(self, action):
        def body(test):
            with accepted(test, Denied):
                action()
        return self.event(body)

    def test_expected_refusal_passes_and_keeps_the_exception(self):
        cause = OSError(9, 'cause')

        def body(test):
            with refused(test, Denied, '^CODE$') as ctx:
                raise Denied('CODE') from cause
            test.assertIs(ctx.exception.__cause__, cause)
        self.assertEqual(self.event(body)['outcome'], 'PASS')

    def test_missing_foreign_or_misworded_refusal_is_a_failure_of_the_test_with_the_observed_type(self):
        for name, action, regex, seen in (
                ('missing', lambda: None, '', 'observed no exception'),
                ('foreign', lambda: boom(KeyError('k')), '', "observed builtins.KeyError: 'k'"),
                ('misworded', lambda: boom(Denied('OTHER')), '^CODE$', 'Denied: OTHER')):
            with self.subTest(case=name):
                ev = self.refuse(action, regex)
                # .get: a green event has no origin; a KeyError here would be an error, not a comparison
                self.assertEqual((ev['outcome'], ev.get('origin')), ('FAIL', 'test'))
                self.assertIn(seen, ev['reason'])
                self.assertIn('expected Denied', ev['reason'])
                self.assertIn('test_w29_3_outcome.py:', ev['reason'])

    def test_refused_positive_control_is_a_failure_and_a_foreign_error_stays_an_error(self):
        self.assertEqual(self.accept(lambda: None)['outcome'], 'PASS')
        ev = self.accept(lambda: boom(Denied('CODE')))
        self.assertEqual((ev['outcome'], ev.get('origin')), ('FAIL', 'test'))
        self.assertIn('Denied: CODE', ev['reason'])
        ev = self.accept(lambda: boom(KeyError('k')))
        self.assertEqual((ev['outcome'], ev.get('exc_type')), ('ERROR', 'builtins.KeyError'))

    def test_an_assertion_of_the_code_under_test_is_not_translated(self):
        # Compiled under a path outside tests/: origin ``code`` is no kill for the sweep.
        space = {}
        exec(compile("def production():\n    raise AssertionError('production assert')\n",
                     str(REPO / 'udx_ref' / 'probe.py'), 'exec'), space)
        production = space['production']
        for name, probe in (('refused', self.refuse), ('accepted', self.accept),
                            ('outcome', lambda fn: self.event(lambda test: outcome(fn)))):
            with self.subTest(helper=name):
                ev = probe(production)
                self.assertEqual((ev['outcome'], ev.get('origin'), ev.get('reason')),
                                 ('FAIL', 'code', 'production assert'))

    def test_skip_and_interrupts_pass_through(self):
        self.assertEqual(self.refuse(lambda: boom(unittest.SkipTest('later')))['outcome'], 'SKIP')
        for helper in (refused, accepted):
            with self.subTest(helper=helper.__name__), self.assertRaises(KeyboardInterrupt):
                with helper(self, Denied):
                    raise KeyboardInterrupt
        with self.assertRaises(SystemExit):
            outcome(boom, SystemExit(3))

    def test_outcome_returns_the_value_or_names_the_exception(self):
        self.assertEqual(outcome(int, '5'), 5)
        self.assertIs(outcome(lambda: None), None)
        self.assertEqual(outcome(boom, KeyError('k')), "raised builtins.KeyError: 'k'")
        self.assertEqual(describe(Denied('x')).rsplit('.', 1)[-1], 'Denied: x')

    def test_two_call_sites_have_two_fingerprints(self):
        def first(test):
            with refused(test, Denied):
                pass

        def second(test):
            with refused(test, Denied):
                pass
        a, again, b = self.event(first), self.event(first), self.event(second)
        self.assertEqual(a['fingerprint'], again['fingerprint'])
        self.assertNotEqual(a['fingerprint'], b['fingerprint'])

    def test_a_base_class_or_no_class_is_refused(self):
        for types in ((), (Exception,), (AssertionError,), (BaseException,), ('Denied',)):
            with self.subTest(types=types), self.assertRaises(TypeError):
                accepted(self, *types)
        with self.assertRaises(TypeError):
            refused(self, Exception)

    def test_failures_survive_optimized_mode(self):
        code = ('import unittest\n'
                'from tests._outcome import refused\n'
                'class T(unittest.TestCase):\n'
                '    def test(self):\n'
                '        with refused(self, KeyError):\n'
                '            pass\n'
                'r = unittest.TestResult(); T("test").run(r)\n'
                'print(len(r.failures), len(r.errors))\n')
        run = subprocess.run([sys.executable, '-O', '-B', '-c', code], cwd=REPO, stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=60)
        self.assertEqual((run.returncode, run.stdout.split()), (0, ['1', '0']), run.stderr)


if __name__ == '__main__':
    unittest.main()
