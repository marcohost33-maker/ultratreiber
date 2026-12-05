"""W31.1: crash windows of the receipt journal, tested systematically.

1. ``CrashAtEveryStatement``: a child process runs the real acked lane on a real
   journal file and ends with ``os._exit`` before or after the n-th SQL statement,
   before or after each send and around the dispatch, for every n. After each
   crash the parent reopens the file and checks what the child had shown to the
   outside world against what the journal holds.
2. ``TruncatedWriteAheadLog``: the write-ahead log is cut at every possible tail
   position after each commit (frame borders and places inside a frame). This
   models a power cut that loses everything after the last completed fsync.

NOT covered, and not claimed: a real power cut, a drive or file system that
reports an fsync as done when it is not, reordered writes before the last
fsync, and a crash inside SQLite's own C code.

Runs on every platform (elsewhere than POSIX the private-store check is replaced
by the identity).
"""
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from udx_ref import delivery_receipts as dr
from udx_ref.delivery_receipts import ReceiptError, ReceiptJournal

POSIX = os.name == 'posix' and hasattr(os, 'getuid')
ROOT = str(Path(__file__).resolve().parents[1])
SUBJECT = 'uid:1000'
RID = '11111111-1111-4111-8111-111111111111'
RID2 = '22222222-2222-4222-8222-222222222222'
DIGEST = 'a' * 64
CRASH_EXIT = 77

CHILD = r'''
import os, sys
from types import SimpleNamespace
from unittest import mock
from udx_ref import delivery_receipts as dr, linux_ipc
path, log, point, rid = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
if os.name != 'posix':
    dr._secure_store = lambda p: p
step = [0]
out = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
def outside(what):                      # visible to the outside world (other process)
    os.write(out, (what + '\n').encode())
def crash_point():
    step[0] += 1
    if step[0] == point:
        os._exit(77)
class Conn:
    def __init__(self, real): self.real = real
    def execute(self, sql, *a):
        crash_point()
        result = self.real.execute(sql, *a)
        crash_point()
        return result
    @property
    def in_transaction(self): return self.real.in_transaction
    def close(self): self.real.close()
real_connect = dr.sqlite3.connect
class Sql:                              # dr.sqlite3 with a counting connect()
    def __getattr__(self, name): return getattr(__import__('sqlite3'), name)
    def connect(self, *a, **k): return Conn(real_connect(*a, **k))
dr.sqlite3 = Sql()
journal = dr.ReceiptJournal(path, exclusive_owner=True)
outside('OPEN')
good = dr.encode_ack(rid, dr.response_digest(b'reply'), 'ACCEPTED')
frames = [linux_ipc.HEADER.pack(len(good)), good]
names = ['RESPONSE', 'RECEIPT']
def sendall(data):
    crash_point()
    outside(names.pop(0))
    crash_point()
def handle(raw, peer):
    crash_point()
    outside('DISPATCH')
    crash_point()
    return {}
conn = SimpleNamespace(settimeout=lambda v: None, sendall=sendall)
for name, value in (('peer_identity', lambda c: SimpleNamespace(subject='uid:1000')),
                    ('_read_request', lambda c, d: b'request'),
                    ('decode_request', lambda raw: {'request_id': rid}),
                    ('_encode_response', lambda o: b'reply'),
                    ('recv_exact', lambda c, n, **k: frames.pop(0))):
    setattr(linux_ipc, name, value)
state = linux_ipc.serve_connection_acked(conn, SimpleNamespace(handle=handle), journal)
outside('RETURNED ' + str(state))
journal.close()
sys.stdout.write(str(step[0]))
'''


def private_dir(test):
    tmp = tempfile.TemporaryDirectory(prefix='udx-w311c-')
    test.addCleanup(tmp.cleanup)
    if POSIX:
        os.chmod(tmp.name, 0o700)
    return Path(tmp.name)


def open_journal(path):
    if POSIX:
        return ReceiptJournal(str(path))
    with mock.patch.object(dr, '_secure_store', lambda p: p):
        return ReceiptJournal(str(path))


class CrashAtEveryStatement(unittest.TestCase):

    def run_child(self, directory, point):
        log = directory / 'outside.log'
        done = subprocess.run([sys.executable, '-B', '-c', CHILD, str(directory / 'r.db'), str(log), str(point), RID],
                              cwd=ROOT, env=dict(os.environ, PYTHONPATH=ROOT), capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=120)
        seen = log.read_text().split('\n')[:-1] if log.exists() else []
        return done, seen

    def test_every_crash_point_keeps_the_promises(self):
        done, seen = self.run_child(private_dir(self), 0)          # no crash: positive control
        self.assertEqual((done.returncode, seen),
                         (0, ['OPEN', 'DISPATCH', 'RESPONSE', 'RECEIPT', 'RETURNED DELIVERED']), done.stderr)
        total = int(done.stdout)
        self.assertGreater(total, 40)
        reached = set()
        for point in range(1, total + 1):
            directory = private_dir(self)
            done, seen = self.run_child(directory, point)
            self.assertEqual(done.returncode, CRASH_EXIT, (point, done.stderr))
            journal = open_journal(directory / 'r.db')             # a crash never blocks the restart
            try:
                before = journal.state(SUBJECT, RID)
                state = before[0] if before else None
                reached.add(state)
                where = (point, seen, before)
                if 'DISPATCH' in seen:
                    self.assertIn(state, ('RESERVED', 'RESPONDING', 'DELIVERED'), where)
                if 'RESPONSE' in seen:
                    self.assertIn(state, ('RESPONDING', 'DELIVERED'), where)
                if 'RECEIPT' in seen:
                    self.assertEqual(state, 'DELIVERED', where)
                if state == 'DELIVERED':
                    self.assertIn('RESPONSE', seen, where)         # never booked before it was sent
                count = journal.recover()
                self.assertEqual(count, 1 if state in dr.OPEN_STATES else 0, where)
                if state is None:
                    self.assertNotIn('DISPATCH', seen, where)      # a retry repeats no effect
                    journal.reserve(SUBJECT, RID)
                else:
                    after = journal.state(SUBJECT, RID)[0]
                    self.assertEqual(after, 'DELIVERED' if state == 'DELIVERED' else 'UNCERTAIN', where)
                    with self.assertRaises(ReceiptError) as cm:
                        journal.reserve(SUBJECT, RID)
                    self.assertEqual(cm.exception.code, 'REPLAY_REJECTED', where)
            finally:
                journal.close()
        self.assertEqual(reached, {None, 'RESERVED', 'RESPONDING', 'DELIVERED'})


class TruncatedWriteAheadLog(unittest.TestCase):

    STEPS = (('reserve', lambda j: j.reserve(SUBJECT, RID), ('RESERVED', None), None),
             ('respond', lambda j: j.respond(SUBJECT, RID, DIGEST), ('RESPONDING', None), None),
             ('reserve2', lambda j: j.reserve(SUBJECT, RID2), ('RESPONDING', None), ('RESERVED', None)),
             ('acknowledge', lambda j: j.acknowledge(SUBJECT, RID, {
                 'version': dr.ACK_VERSION, 'request_id': RID, 'response_sha256': DIGEST, 'verdict': 'ACCEPTED'}),
              ('DELIVERED', None), ('RESERVED', None)),
             ('recover', lambda j: j.recover(), ('DELIVERED', None), ('UNCERTAIN', 'RECOVERED_AFTER_CRASH')))

    def test_durability_settings_of_a_live_journal(self):
        directory = private_dir(self)
        journal = open_journal(directory / 'r.db')
        self.addCleanup(journal.close)
        journal.reserve(SUBJECT, RID)
        self.assertEqual(journal.db.execute('PRAGMA journal_mode').fetchone(), ('wal',))
        self.assertEqual(journal.db.execute('PRAGMA synchronous').fetchone(), (2,))
        self.assertEqual(journal.db.execute('PRAGMA integrity_check').fetchone(), ('ok',))

    def test_a_lost_tail_never_takes_back_a_finished_commit(self):
        directory = private_dir(self)
        db, wal = directory / 'r.db', directory / 'r.db-wal'
        journal = open_journal(db)
        self.addCleanup(journal.close)
        lengths, expected = [wal.stat().st_size], [(None, None)]
        for _, step, first, second in self.STEPS:
            step(journal)
            lengths.append(wal.stat().st_size)
            expected.append((first, second))
        self.assertEqual(sorted(set(lengths)), lengths)            # every step appended: no overwrite, no checkpoint
        full, base = wal.read_bytes(), db.read_bytes()
        checked = 0
        for index, start in enumerate(lengths):
            end = lengths[index + 1] if index + 1 < len(lengths) else start + 1
            cuts = set(range(start, end, 515)) | {start, start + 1, start + 23, start + 24, end - 1}
            for cut in sorted(c for c in cuts if start <= c < end):
                copy = private_dir(self)
                for suffix, data in (('', base), ('-wal', full[:cut])):
                    target = copy / ('r.db' + suffix)
                    target.write_bytes(data)
                    if POSIX:
                        os.chmod(target, 0o600)
                again = open_journal(copy / 'r.db')
                try:
                    state = (again.state(SUBJECT, RID), again.state(SUBJECT, RID2))
                    self.assertEqual(state, expected[index], (index, cut))
                finally:
                    again.close()
                checked += 1
        self.assertGreater(checked, 60)

    def test_a_damaged_frame_hides_itself_and_everything_after_it(self):
        """Torn write: a flipped byte in the last commit falls back to the state before it."""
        directory = private_dir(self)
        db, wal = directory / 'r.db', directory / 'r.db-wal'
        journal = open_journal(db)
        self.addCleanup(journal.close)
        journal.reserve(SUBJECT, RID)
        start = wal.stat().st_size
        journal.respond(SUBJECT, RID, DIGEST)
        full, base = bytearray(wal.read_bytes()), db.read_bytes()
        for offset in (start + 0, start + 16, start + 24, start + 3000):
            copy = private_dir(self)
            data = bytearray(full)
            data[offset] ^= 0xff
            for suffix, content in (('', base), ('-wal', bytes(data))):
                (copy / ('r.db' + suffix)).write_bytes(content)
                if POSIX:
                    os.chmod(copy / ('r.db' + suffix), 0o600)
            again = open_journal(copy / 'r.db')
            try:
                self.assertEqual(again.state(SUBJECT, RID), ('RESERVED', None), offset)
            finally:
                again.close()


class FullSyncIsRequested(unittest.TestCase):
    """The setting alone is not the fsync. Linux only: count the real system calls."""

    @unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('strace'), 'strace on Linux required')
    def test_each_step_calls_fdatasync_or_fsync_before_it_returns(self):
        directory = private_dir(self)
        trace = directory / 'trace'
        script = ("import os, sys\nfrom udx_ref.delivery_receipts import ReceiptJournal\n"
                  "j = ReceiptJournal(sys.argv[1])\n"
                  "for i, f in enumerate((lambda: j.reserve('uid:1000', sys.argv[2]),"
                  " lambda: j.respond('uid:1000', sys.argv[2], 'a' * 64))):\n"
                  "    os.write(2, b'W31_1_START')\n    f()\n    os.write(2, b'W31_1_END')\n")
        done = subprocess.run(['strace', '-f', '-e', 'trace=fsync,fdatasync,write', '-o', str(trace), sys.executable,
                               '-c', script, str(directory / 'r.db'), RID], cwd=ROOT, capture_output=True, text=True,
                              env=dict(os.environ, PYTHONPATH=ROOT), stdin=subprocess.DEVNULL, timeout=120)
        if done.returncode != 0 and 'PTRACE' in done.stderr.upper():
            self.skipTest('strace is not permitted here')
        self.assertEqual(done.returncode, 0, done.stderr)
        parts = trace.read_text(errors='replace').split('W31_1_START')[1:]
        self.assertEqual(len(parts), 2)
        for part in parts:
            self.assertIn('sync(', part.split('W31_1_END')[0])


class GrantStoreLostTail(unittest.TestCase):
    """Variant: the grant store uses the same WAL and FULL settings."""

    def test_settings(self):
        from udx_ref import durable_grants as dg
        directory = private_dir(self)
        if POSIX:
            store = dg.DurableGrantStore(str(directory / 'g.db'))
        else:
            with mock.patch.object(dg, '_secure_store', lambda p: p):
                store = dg.DurableGrantStore(str(directory / 'g.db'))
        self.addCleanup(store.close)
        store.recover_inflight()
        self.assertEqual(store.db.execute('PRAGMA journal_mode').fetchone(), ('wal',))
        self.assertEqual(store.db.execute('PRAGMA synchronous').fetchone(), (2,))
        self.assertGreaterEqual(sqlite3.sqlite_version_info, (3, 7, 0))     # WAL exists


if __name__ == '__main__':
    unittest.main()
