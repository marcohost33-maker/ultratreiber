"""W29: behavioural tests for the windows_pipe guards that only integrity tests "killed".

After the Codex P1 on #11 the guard sweep no longer counts the source-hash
tests (they fail for every mutant). 29 guards of udx_ref/windows_pipe.py then
had no behavioural test. Each test below drives one of them through a fresh
WinApi instance with one call faked (the module default is never mutated) and
asserts the typed refusal, so the ADMIT/REFUSE/UNTYPED mutant of exactly that
guard changes the observed result. The guard is named in each test.
"""
from __future__ import annotations

import ctypes
import sys
import threading
import time
import unittest
import uuid
from unittest import mock

from udx_ref import windows_pipe as wp

IS_WINDOWS = sys.platform == 'win32'
if IS_WINDOWS:
    try:                       # 'unittest discover -s tests'
        from test_w12_windows_pipe import _Client, _serve_with_client
    except ImportError:        # 'python -m unittest tests.test_w29_guard_survivors' (guard sweep)
        from tests.test_w12_windows_pipe import _Client, _serve_with_client

WAIT_FAILED = 0xFFFFFFFF


def _name() -> str:
    return wp.PIPE_PREFIX + 'UDX_W29S_' + uuid.uuid4().hex


def _fail(err):
    """A Win32 BOOL call that fails with ``err`` without doing anything."""
    def call(*_a):
        ctypes.set_last_error(err)
        return 0
    return call


def _after_real(real, ret, err=None):
    """Run the real call (so out-parameters are filled), then report ``ret``."""
    def call(*a):
        real(*a)
        if err is not None:
            ctypes.set_last_error(err)
        return ret
    return call


@unittest.skipUnless(IS_WINDOWS, 'Windows only')
class TokenQueries(unittest.TestCase):
    """current_user_sid / own_session_id / own_integrity_rid failure paths."""

    def test_current_user_sid_open_token_fails(self):            # line 498
        api = wp.WinApi()
        api.OpenProcessToken = _fail(5)
        with self.assertRaisesRegex(OSError, 'OpenProcessToken failed'):
            wp.current_user_sid(api)

    def test_current_user_sid_token_information_fails(self):     # line 502
        api = wp.WinApi()
        api.GetTokenInformation = _fail(5)
        with self.assertRaisesRegex(OSError, r'GetTokenInformation\(TokenUser\) failed'):
            wp.current_user_sid(api)

    def test_current_user_sid_invalid_sid(self):                 # line 505
        api = wp.WinApi()
        api.IsValidSid = lambda _p: 0
        with self.assertRaisesRegex(OSError, 'invalid token SID'):
            wp.current_user_sid(api)

    def test_own_session_id_open_token_fails(self):              # line 551
        api = wp.WinApi()
        api.OpenProcessToken = _fail(5)
        with self.assertRaisesRegex(OSError, 'OpenProcessToken failed'):
            wp.own_session_id(api)

    def test_own_session_id_token_information_fails(self):       # line 555
        api = wp.WinApi()
        api.GetTokenInformation = _fail(5)
        with self.assertRaisesRegex(OSError, r'GetTokenInformation\(TokenSessionId\) failed'):
            wp.own_session_id(api)

    def test_own_integrity_rid_open_token_fails(self):           # line 566
        api = wp.WinApi()
        api.OpenProcessToken = _fail(5)
        with self.assertRaisesRegex(OSError, 'OpenProcessToken failed'):
            wp.own_integrity_rid(api)


@unittest.skipUnless(IS_WINDOWS, 'Windows only')
class InspectDacl(unittest.TestCase):
    """inspect_dacl reports every failed read-back step as its own OSError."""

    def setUp(self):
        self.srv = wp.OneShotPipeServer(_name())
        self.addCleanup(self.srv.close)
        self.api = wp.WinApi()

    def _expect(self, pattern):
        with self.assertRaisesRegex(OSError, pattern):
            wp.inspect_dacl(self.srv.handle, self.api)

    def test_get_security_info_fails(self):                      # line 609
        self.api.GetSecurityInfo = _after_real(self.api.GetSecurityInfo, 5)
        self._expect('GetSecurityInfo failed')

    def test_descriptor_control_fails(self):                     # line 614
        self.api.GetSecurityDescriptorControl = _fail(5)
        self._expect('GetSecurityDescriptorControl failed')

    def test_get_ace_fails(self):                                # line 621
        self.api.GetAce = _fail(5)
        self._expect('GetAce failed')

    def test_sddl_conversion_fails(self):                        # line 627
        self.api.ConvertSecurityDescriptorToStringSecurityDescriptorW = _fail(5)
        self._expect('ConvertSecurityDescriptorToStringSecurityDescriptorW failed')

    def test_control_real_read_back_succeeds(self):
        self.assertTrue(wp.inspect_dacl(self.srv.handle, self.api).protected)


@unittest.skipUnless(IS_WINDOWS, 'Windows only')
class PipeNamePresent(unittest.TestCase):
    """Fully faked directory listing; ``data`` is filled like FindFirstFileW does."""

    def _api(self, first_name, first_handle, next_names):
        api = wp.WinApi()
        names = list(next_names)

        def first(_pattern, ref):
            ref._obj.cFileName = first_name
            return first_handle

        def nxt(_h, ref):
            name, ok = names.pop(0) if names else ('', 0)
            ref._obj.cFileName = name
            return ok
        api.FindFirstFileW, api.FindNextFileW, api.FindClose = first, nxt, lambda _h: 1
        return api

    def test_failed_first_call_is_absent(self):                  # line 761
        name = _name()
        target = name[len(wp.PIPE_PREFIX):]
        self.assertFalse(wp.pipe_name_present(self._api(target, wp.INVALID_HANDLE_VALUE, []), name))

    def test_match_after_the_first_entry_is_found(self):         # line 767 (REFUSE)
        name = _name()
        target = name[len(wp.PIPE_PREFIX):]
        api = self._api('OTHER_PIPE', 1234, [('ANOTHER', 1), (target, 1)])
        self.assertTrue(wp.pipe_name_present(api, name))

    def test_end_of_listing_stops_the_scan(self):                # line 767 (ADMIT)
        name = _name()
        target = name[len(wp.PIPE_PREFIX):]
        # The failing FindNextFileW leaves a matching name in ``data``: it must not count.
        api = self._api('OTHER_PIPE', 1234, [(target, 0)])
        self.assertFalse(wp.pipe_name_present(api, name))


@unittest.skipUnless(IS_WINDOWS, 'Windows only')
class ServerRefusals(unittest.TestCase):
    def test_unconvertible_expected_sid(self):                   # line 814
        api = wp.WinApi()
        api.ConvertStringSidToSidW = _fail(1337)
        with self.assertRaisesRegex(ValueError, 'INVALID_EXPECTED_SID'):
            srv = wp.OneShotPipeServer(_name(), api=api)
            srv.close()

    def test_closed_server_reports_no_pipe(self):                # line 953
        srv = wp.OneShotPipeServer(_name())
        srv.close()
        self.assertEqual(srv.serve(0.5).reason, 'NO_PIPE')

    def test_connect_failure_is_typed(self):                     # line 961
        api = wp.WinApi()
        api.ConnectNamedPipe = _fail(5)
        with wp.OneShotPipeServer(_name(), api=api) as srv:
            r = srv.serve(1.0)
        self.assertEqual((r.verdict, r.reason, r.winerror), ('DENIED', 'CONNECT_FAILED', 5))

    def test_read_failure_is_typed(self):                        # line 970
        api = wp.WinApi()
        api.ReadFile = _fail(5)
        with wp.OneShotPipeServer(_name(), api=api) as srv:
            r, _c = _serve_with_client(srv, 2.0, response_timeout_s=1.0)
        self.assertEqual((r.reason, r.winerror), ('READ_FAILED', 5))

    def test_empty_read_is_short(self):                          # line 972
        api = wp.WinApi()
        real_read, real_result = api.ReadFile, api.GetOverlappedResult
        armed = {'read': False}

        def read(*a):
            armed['read'] = True
            return real_read(*a)

        def result(h, ov, n, wait):
            ok = real_result(h, ov, n, wait)
            if armed['read']:
                armed['read'] = False
                n._obj.value = 0
            return ok
        api.ReadFile, api.GetOverlappedResult = read, result
        with wp.OneShotPipeServer(_name(), api=api) as srv:
            r, _c = _serve_with_client(srv, 2.0, response_timeout_s=1.0)
        self.assertEqual(r.reason, 'SHORT_READ')

    def test_unusable_client_sid(self):                          # line 985
        sid = wp.current_user_sid()
        with wp.OneShotPipeServer(_name()) as srv, \
                mock.patch.object(wp, '_sid_ptr_from_token_user', return_value=None):
            r, _c = _serve_with_client(srv, 2.0, expected_server_sid=sid, response_timeout_s=1.0)
        self.assertEqual(r.reason, 'INVALID_CLIENT_SID')

    def test_decision_after_the_deadline_is_refused(self):       # line 1011
        api = wp.WinApi()
        real_equal = api.EqualSid

        def slow_equal(a, b):
            time.sleep(1.3)
            return real_equal(a, b)
        api.EqualSid = slow_equal
        with wp.OneShotPipeServer(_name(), api=api) as srv:
            r, _c = _serve_with_client(srv, 1.0, response_timeout_s=3.0)
        self.assertEqual(r.reason, 'DEADLINE_EXCEEDED')
        self.assertFalse(r.response_sent)

    def test_write_timeout_is_typed(self):                       # line 1021 (UNTYPED)
        with wp.OneShotPipeServer(_name()) as srv:
            real_io = srv._io

            def io(start, deadline, strict=True):
                if not strict:                       # only the response write uses strict=False
                    raise wp._Timeout()
                return real_io(start, deadline, strict=strict)
            srv._io = io
            r, _c = _serve_with_client(srv, 2.0, response_timeout_s=1.0)
        self.assertEqual(r.reason, 'WRITE_TIMEOUT')


@unittest.skipUnless(IS_WINDOWS, 'Windows only')
class ClientRefusals(unittest.TestCase):
    def test_non_pipe_name_is_refused(self):                     # line 1191
        with self.assertRaisesRegex(ValueError, 'INVALID_PIPE_NAME'):
            wp.client_ping('not-a-pipe-' + uuid.uuid4().hex, connect_timeout_s=0.2)

    def test_unconvertible_expected_sid(self):                   # line 1206
        api = wp.WinApi()
        api.ConvertStringSidToSidW = _fail(1337)
        with self.assertRaisesRegex(ValueError, 'INVALID_EXPECTED_SID'):
            wp.client_ping(_name(), connect_timeout_s=0.2, expected_server_sid=wp.current_user_sid(),
                           api=api)

    def test_client_waits_for_a_server_that_starts_later(self):  # line 1214 (REFUSE)
        name = _name()
        c = _Client(wp.client_ping, name, connect_timeout_s=5.0)
        c.start()
        time.sleep(0.4)                              # the first CreateFileW sees FILE_NOT_FOUND
        with wp.OneShotPipeServer(name) as srv:
            r = srv.serve(5.0)
        c.join(5)
        self.assertEqual((r.verdict, c.result.reason), ('PEER_OK', 'OK'))

    def test_pipe_owner_unusable_after_open(self):               # line 1151
        api = wp.WinApi()
        real_create, real_valid = api.CreateFileW, api.IsValidSid
        opened = {'v': False}

        def create(*a):
            h = real_create(*a)
            opened['v'] = True
            return h
        api.CreateFileW = create
        api.IsValidSid = lambda p: 0 if opened['v'] else real_valid(p)
        with wp.OneShotPipeServer(_name()) as srv:
            _r, c = _serve_with_client(srv, 2.0, api=api)
        self.assertEqual((c.result.reason, c.result.winerror, c.result.sent),
                         ('PIPE_OWNER_FAILED', wp.ERROR_ACCESS_DENIED, False))

    def test_write_failure_is_typed(self):                       # line 1235
        api = wp.WinApi()
        api.WriteFile = _fail(wp.ERROR_BROKEN_PIPE)
        with wp.OneShotPipeServer(_name()) as srv:
            _r, c = _serve_with_client(srv, 2.0, api=api, response_timeout_s=1.0)
        self.assertEqual((c.result.reason, c.result.winerror), ('WRITE_FAILED', wp.ERROR_BROKEN_PIPE))

    def test_read_failure_is_typed(self):                        # line 1246 (ADMIT)
        # The server reads the ping, then refuses (impersonation fails) and
        # closes without a response. The client's read fails on the broken pipe
        # and must say so at once. The ADMIT mutant ignores the failed read and
        # spins on the broken pipe; it was only noticed indirectly (no result
        # after the join), and its spinning threads pushed the sweep run past
        # 180 s on windows-latest (CI run 47578505908). This checks the typed
        # result itself; test_w12's deadline guard stops the spinner.
        api = wp.WinApi()
        api.ImpersonateNamedPipeClient = _fail(wp.ERROR_ACCESS_DENIED)
        with wp.OneShotPipeServer(_name(), api=api) as srv:
            r, c = _serve_with_client(srv, 2.0, response_timeout_s=2.0)
        self.assertEqual(r.verdict, 'DENIED')
        self.assertFalse(c.is_alive(), 'client still running after the server closed')
        self.assertIsNotNone(c.result)
        self.assertEqual((c.result.reason, c.result.response, c.result.sent), ('READ_FAILED', b'', True))
        # 233 ERROR_PIPE_NOT_CONNECTED once the server disconnected the instance
        # (measured), 109 ERROR_BROKEN_PIPE if it is already closed.
        self.assertIn(c.result.winerror, (wp.ERROR_BROKEN_PIPE, 233))

    def test_write_timeout_is_typed(self):                       # line 1233 (UNTYPED)
        real = wp._overlapped_io
        box = {}

        def io(*a, **kw):
            if threading.get_ident() == box.get('client'):
                raise wp._Timeout()                  # the client's first I/O is the 1-byte write
            return real(*a, **kw)

        def run():
            box['client'] = threading.get_ident()
            box['r'] = wp.client_ping(srv.name, response_timeout_s=1.0)
        with wp.OneShotPipeServer(_name()) as srv, mock.patch.object(wp, '_overlapped_io', io):
            t = threading.Thread(target=run, daemon=True)
            t.start()
            srv.serve(2.0)
            t.join(5)
        self.assertEqual(box['r'].reason, 'WRITE_TIMEOUT')


@unittest.skipUnless(IS_WINDOWS, 'Windows only')
class OverlappedIo(unittest.TestCase):
    def test_failed_wait_is_an_error_not_a_timeout(self):        # line 727 (REFUSE)
        api = wp.WinApi()
        real_wait = api.WaitForSingleObject
        calls = {'n': 0}

        def wait(h, ms):
            calls['n'] += 1
            if calls['n'] == 1:
                ctypes.set_last_error(6)
                return WAIT_FAILED
            return real_wait(h, ms)
        api.WaitForSingleObject = wait
        with wp.OneShotPipeServer(_name()) as srv:
            h = srv.handle
            ok, n, err = wp._overlapped_io(api, h, lambda ov: api.ConnectNamedPipe(h, ov),
                                           time.monotonic() + 2.0)
        self.assertEqual((ok, n, err), (False, 0, 6))

    def test_late_completion_is_a_timeout_when_strict(self):     # line 733 (ADMIT)
        api = wp.WinApi()
        api.GetOverlappedResult = lambda *_a: 1
        past = time.monotonic() - 1.0
        with self.assertRaises(wp._Timeout):
            wp._overlapped_io(api, None, lambda ov: 1, past)
        # control: the same late completion counts when not strict
        self.assertEqual(wp._overlapped_io(api, None, lambda ov: 1, past, strict=False), (True, 0, 0))


if __name__ == '__main__':
    unittest.main()
