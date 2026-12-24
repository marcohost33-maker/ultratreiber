"""Witness for the SIZE_LIMIT pin of fd_handoff.send_approved_fd.

The pin says EQUIVALENT: no accepted argument makes the envelope longer than
MAX_WIRE. That is an argument about all ids, not a measurement:

* an accepted id is a ``str`` equal to ``str(uuid.UUID(...))`` with 36 characters
  from ``0-9a-f-``; JSON escapes none of them, so it adds exactly 36 bytes;
* everything else in the envelope is constant and adds exactly 50 bytes;
* 36 + 50 = 86, which is less than MAX_WIRE // 2 = 128.

The ids sent below are a sample. They do not prove the argument, they check its
premises on the real sender. The premises are the id rule, the constants and the
serialization; **a change of any of them needs a new argument**, so each is held:
``IdRule`` compares the rule itself (a loosened rule could admit an id no sample
contains), ``SentEnvelope`` compares the bytes sent. The source of the sender is
deliberately not compared: that would "kill" the pinned mutant without a reason.

``SentEnvelope`` runs on every platform, because ``send_approved_fd`` only calls
``sendmsg`` on its argument. ``ReceivedEnvelope`` repeats the check over a real
SOCK_SEQPACKET pair and is skipped outside Linux.
"""
import array
import ast
import inspect
import os
import random
import socket
import textwrap
import types
import unittest
import uuid
from unittest import mock

from tests._outcome import accepted, outcome, refused
from udx_ref import credentialed_handoff, fd_handoff

SEED = 20261121
PREFIX, SUFFIX = b'{"id":"', b'","op":"inspect.readonly","v":"udx/fd/0.1"}'
ID_LENGTH, FIXED_LENGTH = 36, 50
CANONICAL = '01234567-89ab-cdef-0123-456789abcdef'

# The rule the argument above is about. If this comparison fails, redo the
# argument for the new rule first, then change this text.
ID_RULE = '''
def _canonical_uuid(value):
    try:
        return type(value) is str and str(uuid.UUID(value)) == value and len(value) == 36
    except (ValueError, TypeError, AttributeError):
        return False
'''


class _Claims36(str):
    """A long string that says it is 36 characters long and equal to anything."""
    __hash__ = str.__hash__

    def __len__(self):
        return ID_LENGTH

    def __eq__(self, other):
        return True


def _request_ids():
    """A sample: every hex digit at every position, and 64 random ids."""
    rnd = random.Random(SEED)
    values = [int(digit * 32, 16) for digit in '0123456789abcdef'] + [rnd.getrandbits(128) for _ in range(64)]
    return [str(uuid.UUID(int=v)) for v in values]


def _send(rid, sent):
    """The real sender on a stand-in channel; ``sent`` receives the packets."""
    def sendmsg(parts, ancillary):
        sent.append(b''.join(parts))
        return len(sent[-1])

    names = socket if hasattr(socket, 'SCM_RIGHTS') else types.SimpleNamespace(SOL_SOCKET=1, SCM_RIGHTS=1)
    with mock.patch.object(fd_handoff, 'socket', names):
        fd_handoff.send_approved_fd(types.SimpleNamespace(sendmsg=sendmsg), 0, rid)


class _Envelope:
    def check_envelope(self):
        self.assertEqual(len(PREFIX) + len(SUFFIX), FIXED_LENGTH)
        self.assertLess(ID_LENGTH + FIXED_LENGTH, fd_handoff.MAX_WIRE // 2)
        for i, rid in enumerate(_request_ids()):
            with self.subTest(case=i):
                data = self.observe(rid)
                self.assertEqual(data, PREFIX + rid.encode('ascii') + SUFFIX)
                self.assertEqual(len(data), ID_LENGTH + FIXED_LENGTH)


class SentEnvelope(_Envelope, unittest.TestCase):
    def observe(self, rid):
        sent = []
        with accepted(self, fd_handoff.HandoffError):
            _send(rid, sent)
        self.assertEqual(len(sent), 1)
        return sent[0]

    def test_envelope_is_id_plus_constant_frame(self):
        self.check_envelope()


@unittest.skipUnless(fd_handoff.supported(), 'Linux SOCK_SEQPACKET with SCM_RIGHTS required')
class ReceivedEnvelope(_Envelope, unittest.TestCase):
    def observe(self, rid):
        with accepted(self, fd_handoff.HandoffError):
            left, right = fd_handoff.private_pair()          # one pair per id: no packet is left over
        with left, right:
            fd = os.open(os.devnull, os.O_RDONLY)
            try:
                with accepted(self, fd_handoff.HandoffError):
                    fd_handoff.send_approved_fd(left, fd, rid)
            finally:
                os.close(fd)
            width = array.array('i').itemsize
            data, ancillary, flags, _ = right.recvmsg(
                4 * fd_handoff.MAX_WIRE, socket.CMSG_SPACE(4 * width), socket.MSG_CMSG_CLOEXEC)
        received = array.array('i')
        for level, kind, content in ancillary:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                received.frombytes(content[:len(content) - len(content) % width])
        for got in received:
            os.close(got)
        self.assertEqual((len(received), flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)), (1, 0))
        return data

    def test_envelope_is_id_plus_constant_frame(self):
        self.check_envelope()


class IdRule(unittest.TestCase):
    @staticmethod
    def _tree(function):
        """Structure only: comments and layout do not count, in any Python version."""
        source = function if type(function) is str else inspect.getsource(function)
        return ast.dump(ast.parse(textwrap.dedent(source)))

    def test_rule_is_the_one_the_argument_is_about(self):
        self.assertEqual(outcome(self._tree, fd_handoff._canonical_uuid), self._tree(ID_RULE))
        self.assertIs(fd_handoff.uuid, uuid)

    def test_both_senders_share_rule_and_constants(self):
        for name in ('_canonical_uuid', 'PROTOCOL', 'OPERATION', 'MAX_WIRE'):
            with self.subTest(name=name):
                self.assertIs(getattr(credentialed_handoff, name), getattr(fd_handoff, name))

    def test_sender_refuses_other_ids_before_anything_is_sent(self):
        # uuid.UUID() itself parses the padded, dashed, braced, urn and upper-case
        # forms, some of them at any length: parsing alone is not the rule.
        padded = '{' * 200 + CANONICAL + '}' * 200
        self.assertEqual(uuid.UUID(padded), uuid.UUID(CANONICAL))
        for case, bad in (('padded', padded), ('dashed', '-' * 200 + CANONICAL),
                          ('claims 36', _Claims36(padded)), ('subclass', type('S', (str,), {})(CANONICAL)),
                          ('urn', 'urn:uuid:' + CANONICAL), ('no dashes', CANONICAL.replace('-', '')),
                          ('upper case', CANONICAL.upper()), ('trailing space', CANONICAL + ' '),
                          ('escaped', '"' * 36), ('not ascii', '\u0660' * 36), ('long', 'a' * 10_000),
                          ('empty', ''), ('bytes', CANONICAL.encode()), ('UUID', uuid.UUID(CANONICAL)),
                          ('int', 36), ('None', None)):
            with self.subTest(case=case):
                sent = []
                with refused(self, fd_handoff.HandoffError, '^BAD_ARGUMENT$'):
                    _send(bad, sent)
                self.assertEqual(sent, [])


if __name__ == '__main__':
    unittest.main()
