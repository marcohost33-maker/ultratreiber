"""Witness for the SIZE_LIMIT pin of credentialed_handoff.send_readonly_request.

The pin says EQUIVALENT: no accepted argument makes the envelope longer than
MAX_WIRE. Until W29.3 it named the envelope witness of ``fd_handoff``, which
rebuilds the envelope itself and never calls ``credentialed_handoff``: a change
of this sender's serializer would have left the witness green.

``CredentialedLength`` is the pinned witness. It reads what the real sender put
on a real SO_PASSCRED channel, so it runs on Linux only and is skipped elsewhere
(a skipped witness fails the sweep, it does not cover the pin).
``SerializedEnvelope`` runs the same checks on every platform: the real
``send_readonly_request`` with the transport check and the two socket constants
replaced. It says nothing about the kernel.

The 66 ids are a sample on two paths, not a proof for every id. The general
statement is the argument in ``tests/test_w29_fd_handoff_length.py``: a canonical
id (36 bytes) plus the constant frame (50 bytes) is 86 < 128. It rests on the id
rule, the constants and the serialization, and a change of any of them needs a
new argument. This sender imports the rule and the constants from ``fd_handoff``;
that file holds the rule and the import, this one the length.
"""
import array
import json
import os
import random
import socket
import types
import unittest
import uuid
from unittest import mock

from tests._outcome import accepted
from udx_ref import credentialed_handoff as sender

SEED = 20261121


def _request_ids():
    rnd = random.Random(SEED)
    values = [0, (1 << 128) - 1] + [rnd.getrandbits(128) for _ in range(64)]
    return [str(uuid.UUID(int=v)) for v in values]


class _FixedEnvelope:
    """``observe(request_id)`` returns the bytes one real send produced."""

    def check_every_id(self):
        for i, rid in enumerate(_request_ids()):
            with self.subTest(case=i):
                data = self.observe(rid)
                self.assertEqual(json.loads(data), {'v': sender.PROTOCOL, 'op': sender.OPERATION, 'id': rid})
                self.assertEqual(len(data), 36 + 50)         # id + constant frame, see the module docstring
                self.assertLess(len(data), sender.MAX_WIRE // 2)


@unittest.skipUnless(sender.available(), 'Linux SO_PASSCRED required')
class CredentialedLength(_FixedEnvelope, unittest.TestCase):
    def observe(self, rid):
        with accepted(self, sender.HandoffError):
            left, right = sender.credentialed_pair()         # one pair per id: no packet is left over
        with left, right:
            fd = os.open(os.devnull, os.O_RDONLY)
            try:
                with accepted(self, sender.HandoffError):
                    sender.send_readonly_request(left, fd, rid)
            finally:
                os.close(fd)
            width = array.array('i').itemsize
            data, ancillary, flags, _ = right.recvmsg(
                4 * sender.MAX_WIRE, socket.CMSG_SPACE(4 * width) + socket.CMSG_SPACE(12),
                socket.MSG_CMSG_CLOEXEC)
        received = array.array('i')
        for level, kind, content in ancillary:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                received.frombytes(content[:len(content) - len(content) % width])
        for got in received:
            os.close(got)
        self.assertEqual((len(received), flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)), (1, 0))
        return data

    def test_fixed_envelope(self):
        self.check_every_id()


class RefusedPair(unittest.TestCase):
    """Portable: only ``observe`` of the Linux witness is called, and no socket is opened."""

    def test_refused_pair_is_a_failure_that_names_the_reason(self):
        witness, observed = CredentialedLength('test_fixed_envelope'), None
        with mock.patch.object(sender, 'credentialed_pair', side_effect=sender.HandoffError('NO_PAIR')):
            try:
                witness.observe(_request_ids()[0])
            except Exception as exc:
                observed = exc
        self.assertIsInstance(observed, witness.failureException)
        self.assertIn('HandoffError: NO_PAIR', str(observed))


class SerializedEnvelope(_FixedEnvelope, unittest.TestCase):
    def observe(self, rid):
        sent = []

        class Channel:
            @staticmethod
            def sendmsg(parts, ancillary):
                sent.append(b''.join(parts))
                return len(sent[-1])

        constants = types.SimpleNamespace(SOL_SOCKET=1, SCM_RIGHTS=1)
        with mock.patch.object(sender, '_check_socket', lambda sock: None), \
                mock.patch.object(sender, 'socket', constants), accepted(self, sender.HandoffError):
            sender.send_readonly_request(Channel, 0, rid)
        self.assertEqual(len(sent), 1)
        return sent[0]

    def test_fixed_envelope(self):
        self.check_every_id()


if __name__ == '__main__':
    unittest.main()
