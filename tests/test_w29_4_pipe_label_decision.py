"""W29.4: the label decision of the Python client, observed at its result.

The guard sweep counted ADMIT of ``if info is None`` in ``_verify_pipe_label`` as
killed, but its only witness searched the source text. The calling test beside it
(tests/test_ut6_02_label_parity.py, test_missing_and_low_labels_stay_too_low) let the
TypeError of the mutant escape: an error, not a comparison. Here every outcome is
compared, an exception included (tests/_outcome.py).

``LabelDecision`` substitutes the label read and runs on every platform.
``ClientEffect`` uses a real pipe with a real kernel label; only the client's own
level is injected, because this process cannot run at Low.
"""
from __future__ import annotations

import ctypes
import sys
import unittest
import uuid
from unittest import mock

from tests._outcome import outcome
from udx_ref import windows_pipe as wp

UNTRUSTED, LOW, MEDIUM, HIGH = 0x0, 0x1000, 0x2000, 0x3000
NW_NR = 0x3


def decide(info, own):
    with mock.patch.object(wp, 'pipe_label_info', lambda api, handle: (info, 0)):
        return outcome(wp._verify_pipe_label, object(), 1, own)


class LabelDecision(unittest.TestCase):
    def test_a_missing_label_is_refused_for_every_own_level(self):
        for own in (UNTRUSTED, LOW, MEDIUM, HIGH, None):
            with self.subTest(own=own):
                self.assertEqual(decide(None, own), ('PIPE_LABEL_TOO_LOW', 0, None))

    def test_a_label_below_medium_is_refused_even_at_the_same_own_level(self):
        # Equal levels pass the last comparison: only the Medium floor refuses here.
        for rid in (UNTRUSTED, LOW, MEDIUM - 1):
            with self.subTest(rid=hex(rid)):
                self.assertEqual(decide((rid, 0, NW_NR), rid), ('PIPE_LABEL_TOO_LOW', 0, rid))

    def test_medium_and_above_pass_at_the_same_own_level(self):
        for rid in (MEDIUM, MEDIUM + 1, HIGH):
            with self.subTest(rid=hex(rid)):
                self.assertEqual(decide((rid, 0, NW_NR), rid), (None, 0, rid))

    def test_another_level_from_medium_on_is_a_mismatch_not_too_low(self):
        for rid, own in ((MEDIUM, HIGH), (HIGH, MEDIUM), (MEDIUM, LOW), (MEDIUM, None)):
            with self.subTest(rid=hex(rid), own=own):
                self.assertEqual(decide((rid, 0, NW_NR), own), ('PIPE_LABEL_MISMATCH', 0, rid))


@unittest.skipUnless(sys.platform == 'win32', 'Windows runtime required')
class ClientEffect(unittest.TestCase):
    def _ping(self, label, own, send=False):
        """client_ping against a real pipe -> (reason, sent, label RID), or the escaped exception.
        ``self.arrived``: the bytes at the server end once the client has closed its handle."""
        api = wp.default_api()
        sid = wp.current_user_sid(api)
        name = wp.PIPE_PREFIX + 'UDX_W294_' + uuid.uuid4().hex
        sd = ctypes.c_void_p()
        self.assertTrue(api.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            'O:%sD:(A;;GA;;;%s)%s' % (sid, sid, label), wp.SDDL_REVISION_1, ctypes.byref(sd), None))
        try:
            sa = wp.SECURITY_ATTRIBUTES(ctypes.sizeof(wp.SECURITY_ATTRIBUTES), sd, False)
            pipe = api.CreateNamedPipeW(name, wp.PIPE_ACCESS_DUPLEX | wp.FILE_FLAG_FIRST_PIPE_INSTANCE,
                                        0, 1, 4096, 4096, 0, ctypes.byref(sa))
        finally:
            api.LocalFree(sd)
        self.assertNotIn(pipe, (None, wp.INVALID_HANDLE_VALUE), api.last_error())
        try:
            with mock.patch.object(wp, 'effective_integrity_rid', lambda api: (own, 0)):
                r = outcome(wp.client_ping, name, send=send, hold_s=0.0, connect_timeout_s=2.0,
                            response_timeout_s=1.0)
            buf, n = ctypes.create_string_buffer(8), ctypes.c_ulong(0)
            # Never blocks: the client is gone, so this returns its bytes or a broken pipe.
            self.arrived = buf.raw[:n.value] if api.ReadFile(pipe, buf, 8, ctypes.byref(n), None) else b''
        finally:
            api.CloseHandle(pipe)
        return (r.reason, r.sent, r.pipe_label) if isinstance(r, wp.ClientResult) else r

    def test_a_pipe_without_a_label_is_refused_with_its_reason(self):
        self.assertEqual(self._ping('', MEDIUM), ('PIPE_LABEL_TOO_LOW', False, None))

    def test_a_low_client_does_not_accept_a_low_pipe(self):
        self.assertEqual(self._ping('S:(ML;;NW;;;LW)', LOW), ('PIPE_LABEL_TOO_LOW', False, LOW))

    def test_the_same_client_accepts_a_medium_pipe(self):
        # Positive control: same seam, same call. SILENT_HOLD = accepted, nothing sent on request.
        self.assertEqual(self._ping('S:(ML;;NWNR;;;ME)', MEDIUM), ('SILENT_HOLD', False, None))

    def test_a_refused_pipe_receives_no_byte_from_a_sending_client(self):
        # send=True is the default call. A client that refuses only when it would stay
        # silent anyway passes every label test that calls it with send=False.
        for label, own, rid in (('', MEDIUM, None), ('S:(ML;;NW;;;LW)', LOW, LOW)):
            with self.subTest(label=label):
                self.assertEqual((self._ping(label, own, send=True), self.arrived),
                                 (('PIPE_LABEL_TOO_LOW', False, rid), b''))

    def test_the_same_sending_client_writes_to_a_medium_pipe(self):
        # Positive control: the byte does arrive when the label is accepted; nobody answers.
        self.assertEqual((self._ping('S:(ML;;NWNR;;;ME)', MEDIUM, send=True), self.arrived),
                         (('READ_TIMEOUT', True, None), b'\x55'))


if __name__ == '__main__':
    unittest.main()
