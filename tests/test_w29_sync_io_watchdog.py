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
        from test_w12_windows_pipe import _SyncIoWatchdog, _serve_with_client
    except ImportError:        # 'python -m unittest tests.test_w29_sync_io_watchdog' (guard sweep)
        from tests.test_w12_windows_pipe import _SyncIoWatchdog, _serve_with_client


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


if __name__ == '__main__':
    unittest.main()
