"""W31.2: the W31 bench accepts exactly the --requests values its server accepts.

Reproduced at 8937db1 (PR #13, Codex P2 on tools/bench_w31_ack.py): the bench
accepted --requests 1..10000 and passed the value on as --max-connections, which
the server CLI refuses above 1000. On Linux as non-root, --requests 1001 --block 1
ended with RuntimeError('... invalid max-connections') before the first
measurement. The bound now lives once, in udx_ref.linux_ipc.MAX_BOUNDED_CONNECTIONS.

Invariant under test: every value the bench accepts is accepted by the real
server argument check (in process, serve_forever replaced), and the bench does
not narrow the server's range either. Runs on every platform; the Linux run of
the bench itself is the evidence in the PR, not part of this suite.
"""
import contextlib
import importlib.util
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from udx_ref import linux_ipc

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('bench_w31_ack', ROOT / 'tools' / 'bench_w31_ack.py')
bench = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench)


def server_accepts(value) -> bool:
    """The server CLI's own argument check, without starting a server."""
    argv = ['linux_ipc.py', '--runtime-dir', '/nonexistent-udx-w31-2', '--max-connections', str(value)]
    with mock.patch.object(linux_ipc, 'serve_forever') as serve, mock.patch.object(sys, 'argv', argv), \
            contextlib.redirect_stderr(io.StringIO()):
        try:
            linux_ipc.main()
        except SystemExit as exc:
            if exc.code != 2:
                raise AssertionError(f'unexpected exit {exc.code!r} for {value}') from None
            return False
    serve.assert_called_once()
    return True


def run_bench(argv):
    """(exit, stderr) of bench.main; a started server is a test failure."""
    err = io.StringIO()
    with mock.patch.object(bench, 'start', side_effect=AssertionError('a server was started')), \
            contextlib.redirect_stderr(err):
        try:
            code = bench.main(argv)
        except SystemExit as exc:
            return ('refused', exc.code), err.getvalue()
    return ('returned', code), err.getvalue()


class SharedBound(unittest.TestCase):
    def test_bound_is_one_constant_and_the_documented_1000(self):
        self.assertIs(bench.MAX_BOUNDED_CONNECTIONS, linux_ipc.MAX_BOUNDED_CONNECTIONS)
        self.assertEqual(linux_ipc.MAX_BOUNDED_CONNECTIONS, 1000)

    def test_every_value_the_bench_accepts_the_server_accepts(self):
        top = linux_ipc.MAX_BOUNDED_CONNECTIONS
        accepted = [v for v in range(-2, top + 3) if bench.requests_valid(v, 1)]
        self.assertEqual(accepted[0], 1)
        self.assertEqual(accepted[-1], top)             # the bench does not narrow the range
        refused_by_server = [v for v in accepted if not server_accepts(v)]
        self.assertEqual(refused_by_server, [])

    def test_server_boundary_pair(self):
        top = linux_ipc.MAX_BOUNDED_CONNECTIONS
        self.assertTrue(server_accepts(top))
        self.assertFalse(server_accepts(top + 1))
        self.assertTrue(server_accepts(0))               # unlimited stays allowed
        self.assertFalse(server_accepts(-1))


class BenchArguments(unittest.TestCase):
    def test_requests_valid_table(self):
        cases = {(1, 1): True, (1000, 1): True, (1000, 1000): True, (1000, 20): True,
                 (1001, 1): False, (10000, 10): False, (0, 1): False, (-5, 1): False,
                 (10, 0): False, (10, -1): False, (10, 3): False, (5, 10): False}
        for (requests, block), expected in cases.items():
            with self.subTest(requests=requests, block=block):
                self.assertIs(bench.requests_valid(requests, block), expected)

    def test_codex_reproduction_is_refused_before_any_server(self):
        outcome, err = run_bench(['--requests', '1001', '--block', '1'])
        self.assertEqual(outcome, ('refused', 2))
        self.assertIn('1..1000', err)
        self.assertIn('--max-connections', err)

    def test_positive_control_1000_passes_the_argument_check(self):
        # supported() False stops right after the argument check, on any platform.
        with mock.patch.object(bench, 'supported', return_value=False):
            outcome, err = run_bench(['--requests', '1000', '--block', '1'])
        self.assertEqual(outcome, ('returned', 2))
        self.assertIn('Linux non-root required', err)
        self.assertNotIn('usage:', err)

    def test_refusal_does_not_depend_on_the_platform_check(self):
        with mock.patch.object(bench, 'supported', return_value=False):
            outcome, _ = run_bench(['--requests', '1001', '--block', '1'])
        self.assertEqual(outcome, ('refused', 2))


class ServerProcess(unittest.TestCase):
    """The CLI as a separate process, the path the bench takes."""

    def run_cli(self, value):
        with tempfile.TemporaryDirectory(prefix='udx-w31-2-') as tmp:
            missing = str(pathlib.Path(tmp).resolve() / 'missing')
            proc = subprocess.run([sys.executable, '-m', 'udx_ref.linux_ipc', '--runtime-dir', missing,
                                   '--max-connections', str(value)], cwd=ROOT, capture_output=True,
                                  env=dict(os.environ, PYTHONPATH=str(ROOT)), timeout=60)
        return proc.returncode, proc.stderr.decode(errors='replace')

    def test_cli_refuses_1001(self):
        code, err = self.run_cli(1001)
        self.assertEqual(code, 2)
        self.assertIn('invalid max-connections', err)

    def test_cli_accepts_1000_then_fails_on_the_missing_directory(self):
        # Positive control: past the argument check, the run ends on the
        # missing runtime directory (or, off Linux, on the platform check).
        code, err = self.run_cli(1000)
        self.assertEqual(code, 1)
        self.assertNotIn('invalid max-connections', err)


if __name__ == '__main__':
    unittest.main()


class StartupCleanup(unittest.TestCase):
    """PR #13 Codex P2: a server that started must be reaped even when the
    second start (or its own start-up) fails."""

    class Proc:
        def __init__(self, alive=True):
            self.alive, self.calls = alive, []

        def poll(self):
            return None if self.alive else 0

        def terminate(self):
            self.calls.append('terminate')
            self.alive = False

        def wait(self, timeout=None):
            self.calls.append('wait')
            return 0

        def kill(self):
            self.calls.append('kill')

    def test_failing_second_start_reaps_the_first(self):
        first = self.Proc()
        calls = []

        def fake_start(runtime, n, journal):
            calls.append(journal)
            if journal is not None:
                raise RuntimeError('journal init failed')
            return first
        with mock.patch.object(bench, 'start', fake_start), mock.patch.object(bench, 'supported', return_value=True), \
                mock.patch.object(bench.os, 'geteuid', return_value=1000, create=True):   # absent on Windows (CI run 47572094692)
            with self.assertRaisesRegex(RuntimeError, 'journal init failed'):
                bench.main(['--requests', '20', '--block', '20'])
        self.assertEqual(len(calls), 2)
        self.assertEqual(first.calls, ['terminate', 'wait'])

    def test_start_reaps_a_server_whose_socket_never_appears(self):
        proc = self.Proc()
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(bench.subprocess, 'Popen', return_value=proc), \
                mock.patch.object(bench.time, 'sleep'):
            with self.assertRaisesRegex(RuntimeError, 'socket did not appear'):
                bench.start(pathlib.Path(tmp), 1, None)
        self.assertEqual(proc.calls, ['terminate', 'wait'])
