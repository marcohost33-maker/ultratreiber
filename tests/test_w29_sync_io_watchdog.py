"""W29: controls for the synchronous-I/O watchdog of the W14-pinned native tests.

tests/test_w12_windows_pipe.py bounds the blocking ConnectNamedPipe/ReadFile of
its raw squatter with ``_SyncIoWatchdog`` (guard sweep: a client mutant that
refuses before CreateFileW hung the run until the 180 s limit, which is never a
kill). The native test set stays at its pinned 47 IDs, so the watchdog's own
controls live here: it must really cancel a connect nobody answers, and it must
leave an I/O alone that completes within the budget.
"""
from __future__ import annotations

import sys
import threading
import time
import unittest
import uuid

from udx_ref import windows_pipe as wp

IS_WINDOWS = sys.platform == 'win32'
if IS_WINDOWS:
    try:                       # 'unittest discover -s tests': the module is already loaded under this name
        from test_w12_windows_pipe import (CLIENT_DEADLINE_GUARD, ClientDeadlineOverrun, _ClientDeadlineGuard,
                                           _SyncIoWatchdog, _serve_with_client)
    except ImportError:        # 'python -m unittest tests.test_w29_sync_io_watchdog' (guard sweep)
        from tests.test_w12_windows_pipe import (CLIENT_DEADLINE_GUARD, ClientDeadlineOverrun, _ClientDeadlineGuard,
                                                 _SyncIoWatchdog, _serve_with_client)


def _name() -> str:
    return wp.PIPE_PREFIX + 'UDX_W29_' + uuid.uuid4().hex


@unittest.skipUnless(IS_WINDOWS, 'Windows only')
class SyncIoWatchdog(unittest.TestCase):
    def setUp(self):
        self.api = wp.default_api()
        self.name = _name()
        self.h = self.api.CreateNamedPipeW(self.name, wp.PIPE_ACCESS_DUPLEX, 0, 1, 64, 64, 0, None)
        self.assertNotIn(self.h, (None, wp.INVALID_HANDLE_VALUE))
        self.addCleanup(self.api.CloseHandle, self.h)

    def test_cancels_a_connect_nobody_answers(self):
        # Without the watchdog this ConnectNamedPipe blocks forever.
        t0 = time.monotonic()
        with _SyncIoWatchdog(0.3) as dog:
            ok = self.api.ConnectNamedPipe(self.h, None)
            err = self.api.last_error()
        self.assertFalse(ok)
        self.assertEqual(err, wp.ERROR_OPERATION_ABORTED)
        self.assertGreaterEqual(dog.cancelled, 1)
        self.assertLess(time.monotonic() - t0, 10.0)

    def test_leaves_a_connect_within_the_budget_alone(self):
        # Positive control: a client arrives after 0.2 s, the budget is 10 s.
        box = {}

        def client():
            time.sleep(0.2)
            box['c'] = self.api.CreateFileW(self.name, wp.CLIENT_ACCESS, 0, None, wp.OPEN_EXISTING, 0, None)

        t = threading.Thread(target=client, daemon=True)
        t.start()
        with _SyncIoWatchdog(10.0) as dog:
            ok = self.api.ConnectNamedPipe(self.h, None) or self.api.last_error() == wp.ERROR_PIPE_CONNECTED
        t.join(5)
        c = box.get('c')
        if c not in (None, wp.INVALID_HANDLE_VALUE):
            self.api.CloseHandle(c)
        self.assertTrue(ok)
        self.assertEqual(dog.cancelled, 0)


@unittest.skipUnless(IS_WINDOWS, 'Windows only')
class ServeWithClientAbort(unittest.TestCase):
    """Controls for _serve_with_client's early close (W29)."""

    def test_client_that_raised_ends_the_wait_early(self):
        # The client refuses its own input before CreateFileW; without the early
        # close the server waits out all 10 s.
        t0 = time.monotonic()
        with wp.OneShotPipeServer(_name()) as srv:
            r, c = _serve_with_client(srv, 10.0, level='bogus')
        self.assertLess(time.monotonic() - t0, 5.0)
        self.assertIsNone(c.result)
        self.assertEqual(r.verdict, 'DENIED')

    def test_connected_client_is_not_cut_short(self):
        # Positive control: a normal client still completes the handshake.
        with wp.OneShotPipeServer(_name()) as srv:
            r, c = _serve_with_client(srv, 5.0)
        self.assertEqual((r.verdict, c.result.reason, c.result.response), ('PEER_OK', 'OK', b'PEER_OK'))


@unittest.skipUnless(IS_WINDOWS, 'Windows only')
class ClientDeadlineGuard(unittest.TestCase):
    """Controls for test_w12's _ClientDeadlineGuard (W29, CI run 47578505908).

    Each control runs its own guard with a short margin, so the process-wide
    guard (5 s margin) is never the one that acts here.
    """

    def _guard(self):
        guard = _ClientDeadlineGuard(margin_s=0.3, poll_s=0.05).start()
        self.addCleanup(guard.shutdown)
        return guard

    def _run_client(self, srv, deadline, **kwargs):
        box = {}

        def run():
            try:
                box['r'] = wp.client_ping(srv.name, **kwargs)
            except ClientDeadlineOverrun as exc:
                box['stopped'] = exc
        t = threading.Thread(target=run, daemon=True)
        t.start()
        srv.serve(deadline)
        t.join(10)
        self.assertFalse(t.is_alive(), 'client neither returned nor was stopped')
        return box

    def test_process_wide_guard_is_running(self):
        self.assertIsNotNone(CLIENT_DEADLINE_GUARD)
        self.assertTrue(CLIENT_DEADLINE_GUARD._thread.is_alive())

    def test_stops_a_client_stuck_past_its_deadline(self):
        # Like the mutant spinning on a broken pipe: the read never gets back to
        # a deadline check. Only the guard raises ClientDeadlineOverrun.
        guard = self._guard()
        api = wp.WinApi()

        def stuck_read(*_a):
            while True:
                time.sleep(0.01)
        api.ReadFile = stuck_read
        t0 = time.monotonic()
        with wp.OneShotPipeServer(_name()) as srv:
            box = self._run_client(srv, 3.0, response_timeout_s=0.5, api=api)
        self.assertIn('stopped', box)
        self.assertNotIn('r', box)
        self.assertEqual(len(guard.stopped), 1)
        self.assertLess(time.monotonic() - t0, 9.0)

    def test_serve_with_client_stops_a_client_past_its_grace(self):
        # The same stuck read through _serve_with_client: the client outlives the
        # 3 s grace after serve() returned and is stopped then, long before its
        # own bound (response deadline 5 s + 1 s cancel grace + 3 s margin).
        api = wp.WinApi()

        def stuck_read(*_a):
            while True:
                time.sleep(0.01)
        api.ReadFile = stuck_read
        before = len(CLIENT_DEADLINE_GUARD.stopped)
        with wp.OneShotPipeServer(_name()) as srv:
            r, c = _serve_with_client(srv, 3.0, api=api)
        c.join(5)                                     # the stop is raised, not awaited
        self.assertEqual(r.verdict, 'PEER_OK')
        self.assertFalse(c.is_alive())
        self.assertTrue(c.stopped_by_guard)
        self.assertIsNone(c.result)
        # Stopped by the grace path, not by the polling bound.
        self.assertEqual([rec for _ident, rec in CLIENT_DEADLINE_GUARD.stopped[before:]], ['grace'])

    def test_serve_with_client_leaves_a_client_within_its_grace_alone(self):
        # The client is still busy after serve() returned and ends within its
        # grace: it must not be stopped. serve() returns once the client closed
        # the pipe; the client's last call after that is LocalFree, slowed here.
        api = wp.WinApi()
        real_free = api.LocalFree

        def slow_free(p):
            time.sleep(0.5)
            return real_free(p)
        api.LocalFree = slow_free
        before = len(CLIENT_DEADLINE_GUARD.stopped)
        with wp.OneShotPipeServer(_name()) as srv:
            r, c = _serve_with_client(srv, 5.0, api=api)
        self.assertEqual(CLIENT_DEADLINE_GUARD.stopped[before:], [])     # recorded before the stop lands
        c.join(5)
        self.assertIsNotNone(c.result)
        self.assertEqual((r.verdict, c.result.reason, c.stopped_by_guard), ('PEER_OK', 'OK', False))

    def test_leaves_a_read_that_times_out_alone(self):
        # Positive control at the edge: the server answers 1.6 s late, the
        # client's own response deadline (1.0 s) passes and it returns
        # READ_TIMEOUT after cancelling, i.e. after its deadline, within the grace.
        guard = self._guard()
        api = wp.WinApi()
        real_equal = api.EqualSid

        def slow_equal(a, b):
            time.sleep(1.6)
            return real_equal(a, b)
        api.EqualSid = slow_equal
        with wp.OneShotPipeServer(_name(), api=api) as srv:
            box = self._run_client(srv, 5.0, response_timeout_s=1.0)
        self.assertNotIn('stopped', box)
        self.assertEqual(box['r'].reason, 'READ_TIMEOUT')
        self.assertEqual(guard.stopped, [])

    def test_leaves_a_silent_hold_alone(self):
        # Positive control for the open/hold bound: a short connect budget and a
        # hold that outlasts it by more than grace + margin; the client ends on
        # its own, and only a bound that counts the hold lets it.
        guard = self._guard()
        with wp.OneShotPipeServer(_name()) as srv:
            box = self._run_client(srv, 0.5, send=False, hold_s=2.0, connect_timeout_s=0.3)
        self.assertNotIn('stopped', box)
        self.assertEqual(box['r'].reason, 'SILENT_HOLD')
        self.assertEqual(guard.stopped, [])


if __name__ == '__main__':
    unittest.main()
