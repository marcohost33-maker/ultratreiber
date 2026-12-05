"""W31.1: SQLite faults around the receipt journal and the grant store.

Reproduced at bb4b40b: a refused BEGIN (locked, closed, stray transaction) was an
untyped sqlite3 error; an interrupt right after BEGIN left the write lock open;
a nested call and a damaged stored clock were untyped; tables without a version
row were stamped as version 1; in the acked lane a storage error of reserve(),
respond() or unacknowledged() stopped the whole server as a worker fault.

Runs on every platform (elsewhere than POSIX the private-store check is replaced
by the identity). Any exception not expected here becomes an assertion failure.
"""
import logging
import os
import socket as socket_module
import sqlite3
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from udx_ref import delivery_receipts as dr
from udx_ref import durable_grants as dg
from udx_ref import linux_ipc
from udx_ref.delivery_receipts import ReceiptError, ReceiptJournal
from udx_ref.durable_grants import DurableGrantStore, GrantDenied

POSIX = os.name == 'posix' and hasattr(os, 'getuid')
SUBJECT = 'uid:1000'
DIGEST = 'a' * 64
RESPONSE = b'{"w31_1":"response"}'
NS = 10**18


def rid():
    return str(uuid.uuid4())


def sqlite_error(code, cls=sqlite3.OperationalError):
    exc = cls('injected')
    exc.sqlite_errorcode = code
    return exc


class Clock:
    """Monotone clock; ``hook`` runs once inside the next transaction."""

    def __init__(self):
        self.now, self.hook = NS, None

    def __call__(self):
        self.now += 1
        if self.hook is not None:
            hook, self.hook = self.hook, None
            hook()
        return self.now


class Faulty:
    """Connection proxy. ``before``: raise instead of the statement that starts
    with the key; ``after``: run it, then raise (``nth``: only the n-th time);
    ``on_close``: raise from close()."""

    def __init__(self, real, *, before=None, after=None, nth=0, on_close=None):
        self.real, self.before, self.after, self.on_close = real, before or {}, after or {}, on_close
        self.nth, self.hits = nth, 0

    def execute(self, sql, *args):
        for start, exc in self.before.items():
            if sql.startswith(start):
                raise exc
        result = self.real.execute(sql, *args)
        for start, exc in self.after.items():
            if sql.startswith(start):
                self.hits += 1
                if self.nth in (0, self.hits):
                    raise exc
        return result

    @property
    def in_transaction(self):
        return self.real.in_transaction

    def close(self):
        self.real.close()
        if self.on_close is not None:
            raise self.on_close


class FaultCase(unittest.TestCase):

    def directory(self):
        tmp = tempfile.TemporaryDirectory(prefix='udx-w311-')
        self.addCleanup(tmp.cleanup)
        if POSIX:
            os.chmod(tmp.name, 0o700)
        return Path(tmp.name)

    def construct(self, cls, path, **kw):
        module = dr if cls is ReceiptJournal else dg
        if POSIX:
            obj = cls(str(path), **kw)
        else:
            with mock.patch.object(module, '_secure_store', lambda p: p):
                obj = cls(str(path), **kw)
        self.addCleanup(self.close_quietly, obj)
        return obj

    @staticmethod
    def close_quietly(obj):
        try:
            getattr(obj.db, 'real', obj.db).close()
        except sqlite3.Error:
            pass

    def journal(self, **kw):
        path = self.directory() / 'receipts.db'
        return self.construct(ReceiptJournal, path, **kw), path

    def raw_file(self, path):
        """Connection for preparing a file; private like the store requires."""
        conn = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(conn.close)
        if POSIX:
            os.chmod(path, 0o600)
        return conn

    def caught(self, fn, *args):
        try:
            fn(*args)
        except BaseException as exc:  # noqa: BLE001 -- judged by assertion
            return exc
        self.fail('expected an exception, call succeeded')

    def refused(self, code, fn, *args):
        exc = self.caught(fn, *args)
        self.assertIn(type(exc), (ReceiptError, GrantDenied), repr(exc))
        self.assertEqual(str(exc), code)
        return exc

    def works(self, fn, *args):
        try:
            return fn(*args)
        except BaseException as exc:  # noqa: BLE001
            self.fail(f'unexpected {exc!r}')

    def capture_log(self):
        messages = []
        handler = logging.Handler()
        handler.emit = lambda record: messages.append(record.getMessage())
        logger = logging.getLogger('udx_ref.linux_ipc')
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        return messages


class BeginTests:
    """The same BEGIN tests run on both stores that share the pattern."""

    def test_locked_begin_is_busy_and_not_latched(self):
        store, path = self.open_store()
        store.db.execute('PRAGMA busy_timeout=0')
        other = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(other.close)
        other.execute('BEGIN IMMEDIATE')
        exc = self.refused('JOURNAL_BUSY', self.step, store)
        self.assertIsInstance(exc.__cause__, sqlite3.OperationalError)
        other.execute('ROLLBACK')
        self.works(self.step, store)              # known state: usable again

    def test_error_codes_at_begin(self):
        for number, code, latched in ((5, 'JOURNAL_BUSY', False), (517, 'JOURNAL_BUSY', False),
                                      (6, 'JOURNAL_BUSY', False),
                                      # can heal by itself: refused, not latched
                                      *((n, 'JOURNAL_STORAGE_FAULT', False) for n in (7, 9, 10, 266, 13, 14, 15)),
                                      # generic error, corrupt, fsync, dir fsync, data, corrupt fs, not a db
                                      *((n, 'JOURNAL_STORAGE_FAULT', True) for n in
                                        (1, 11, 1034, 1290, 8202, 8458, 26))):
            with self.subTest(number=number):
                store, _ = self.open_store()
                real = store.db
                error = sqlite_error(number)
                store.db = Faulty(real, before={'BEGIN': error})
                exc = self.refused(code, self.step, store)
                self.assertIs(exc.__cause__, error)
                store.db = real
                if latched:
                    self.refused('JOURNAL_POISONED', self.step, store)
                else:
                    self.works(self.step, store)

    def test_busy_with_failed_cleanup_is_a_storage_fault(self):
        """A BUSY whose clean-up also failed is an unknown state: no retry promise."""
        for number in (5, 10):
            store, _ = self.open_store()
            store.db = Faulty(store.db, after={'BEGIN': sqlite_error(number)}, before={'ROLLBACK': sqlite_error(10)})
            self.refused('JOURNAL_STORAGE_FAULT', self.step, store)
            self.refused('JOURNAL_POISONED', self.step, store)

    def test_closed_store(self):
        store, _ = self.open_store()
        store.close()
        self.refused('JOURNAL_STORAGE_FAULT', self.step, store)
        self.refused('JOURNAL_POISONED', self.step, store)

    def test_stray_transaction_is_rolled_back_and_latches(self):
        store, path = self.open_store()
        store.db.execute('BEGIN IMMEDIATE')
        store.db.execute('INSERT INTO clock_guard VALUES(1, 7)')
        self.refused('JOURNAL_STORAGE_FAULT', self.step, store)
        self.assertFalse(store.db.in_transaction)
        self.refused('JOURNAL_POISONED', self.step, store)
        other = sqlite3.connect(path, isolation_level=None, timeout=0)
        self.addCleanup(other.close)
        self.assertIsNone(other.execute('SELECT high_ns FROM clock_guard').fetchone())
        self.works(other.execute, 'BEGIN IMMEDIATE')          # the write lock is free
        other.execute('ROLLBACK')

    def test_interrupt_right_after_begin_frees_the_lock(self):
        store, _ = self.open_store()
        real = store.db
        interrupt = KeyboardInterrupt()
        store.db = Faulty(real, after={'BEGIN': interrupt})
        self.assertIs(self.caught(self.step, store), interrupt)      # not retyped
        self.assertFalse(real.in_transaction)
        store.db = real
        self.works(self.step, store)

    def test_nested_call_is_refused_and_the_outer_call_survives(self):
        clock, inner = Clock(), []
        store, _ = self.open_store(clock_ns=clock)
        clock.hook = lambda: inner.append(self.caught(self.step, store))
        self.works(self.step, store)
        self.assertEqual([str(e) for e in inner], ['JOURNAL_REENTRANT'])
        self.assertIn(type(inner[0]), (ReceiptError, GrantDenied))
        self.works(self.step, store)

    def test_damaged_stored_clock_latches(self):
        for damaged in ('text', -5, 0, 1.5, b'\x01'):
            with self.subTest(damaged=damaged):
                store, path = self.open_store()
                store.db.execute('INSERT INTO clock_guard VALUES(1, ?)', (damaged,))
                self.refused('JOURNAL_INVALID_STORED_CLOCK', self.step, store)
                self.assertEqual(store.db.execute('SELECT high_ns FROM clock_guard').fetchone(), (damaged,))
                self.refused('JOURNAL_POISONED', self.step, store)

    def test_smallest_and_equal_stored_clock_are_accepted(self):
        for value in (1, NS + 1):
            store, _ = self.open_store(clock_ns=lambda: NS + 1)
            store.db.execute('INSERT INTO clock_guard VALUES(1, ?)', (value,))
            self.works(self.step, store)


class JournalBegin(BeginTests, FaultCase):

    def open_store(self, **kw):
        return self.journal(**kw)

    def step(self, store):
        store.reserve(SUBJECT, rid())


class GrantStoreBegin(BeginTests, FaultCase):

    def open_store(self, **kw):
        path = self.directory() / 'grants.db'
        return self.construct(DurableGrantStore, path, **kw), path

    def step(self, store):
        store.recover_inflight()


class Opening(FaultCase):

    def open_with(self, path, **faults):
        real = sqlite3.connect
        with mock.patch.object(dr.sqlite3, 'connect', lambda *a, **k: Faulty(real(*a, **k), **faults)):
            return self.construct(ReceiptJournal, path)

    def test_busy_begin_while_opening_is_owner_busy(self):
        path = self.directory() / 'r.db'
        error = sqlite_error(5)
        exc = self.refused('JOURNAL_OWNER_BUSY', lambda: self.open_with(path, before={'BEGIN': error}))
        self.assertIs(exc.__cause__.__cause__, error)

    def test_other_begin_error_while_opening_is_a_storage_fault(self):
        path = self.directory() / 'r.db'
        self.refused('JOURNAL_STORAGE_FAULT', lambda: self.open_with(path, before={'BEGIN': sqlite_error(10)}))

    def test_rows_without_version_are_not_adopted(self):
        path = self.directory() / 'r.db'
        raw = self.raw_file(path)
        raw.execute('CREATE TABLE receipts(subject,request_id,state,response_sha256,reason,created_ns,updated_ns)')
        self.refused('SCHEMA_MISMATCH', lambda: self.construct(ReceiptJournal, path))
        self.assertIsNone(raw.execute("SELECT 1 FROM sqlite_master WHERE name='receipt_meta'").fetchone())

    def test_deleted_version_row_is_not_restamped(self):
        journal, path = self.journal()
        journal.close()
        raw = self.raw_file(path)
        raw.execute('DELETE FROM receipt_meta')
        self.refused('SCHEMA_MISMATCH', lambda: self.construct(ReceiptJournal, path))
        self.assertEqual(raw.execute('SELECT count(*) FROM receipt_meta').fetchone(), (0,))

    def test_other_versions_are_refused(self):
        for version, ack in ((0, dr.ACK_VERSION), (2, dr.ACK_VERSION), (1, 'udx-ack/2'), (1, 'udx-ack/0')):
            with self.subTest(version=version, ack=ack):
                journal, path = self.journal()
                journal.close()
                self.raw_file(path).execute('UPDATE receipt_meta SET schema_version=?, ack_version=?', (version, ack))
                self.refused('SCHEMA_MISMATCH', lambda p=path: self.construct(ReceiptJournal, p))

    def test_changed_columns_are_refused(self):
        journal, path = self.journal()
        journal.close()
        self.raw_file(path).execute('ALTER TABLE receipts ADD COLUMN extra')
        self.refused('SCHEMA_MISMATCH', lambda: self.construct(ReceiptJournal, path))

    def test_unchanged_journal_reopens(self):
        journal, path = self.journal()
        r = rid()
        journal.reserve(SUBJECT, r)
        journal.close()
        again = self.works(lambda: self.construct(ReceiptJournal, path))
        self.assertEqual(again.state(SUBJECT, r), ('RESERVED', None))

    def test_garbage_file_is_refused_and_left_alone(self):
        path = self.directory() / 'r.db'
        garbage = b'not a database' * 400
        path.write_bytes(garbage)
        if POSIX:
            os.chmod(path, 0o600)
        self.assertIsInstance(self.caught(lambda: self.construct(ReceiptJournal, path)), sqlite3.DatabaseError)
        self.assertEqual(path.read_bytes(), garbage)


class StateAndClose(FaultCase):

    def test_state_errors_are_typed(self):
        journal, _ = self.journal()
        journal.close()
        exc = self.refused('JOURNAL_STORAGE_FAULT', journal.state, SUBJECT, rid())
        self.assertIsInstance(exc.__cause__, sqlite3.Error)

    def test_a_briefly_locked_state_is_busy_and_not_latched(self):
        for errorcode in (5, 6, 517):
            journal, _ = self.journal()
            real = journal.db
            journal.db = Faulty(real, before={'SELECT state, reason': sqlite_error(errorcode)})
            self.refused('JOURNAL_BUSY', journal.state, SUBJECT, rid())
            journal.db = real
            self.assertIsNone(self.works(journal.state, SUBJECT, rid()))
            self.assertIs(journal.latched, False)

    def test_latched_journal_reports_no_state(self):
        """COMMIT ended with an error: the row may or may not be durable."""
        journal, _ = self.journal()
        r = rid()
        journal.db = Faulty(journal.db, after={'COMMIT': sqlite_error(10)})
        self.assertIsInstance(self.caught(journal.reserve, SUBJECT, r), sqlite3.OperationalError)
        self.refused('JOURNAL_POISONED', journal.state, SUBJECT, r)

    def test_state_inside_a_transaction_is_refused(self):
        clock, seen = Clock(), []
        journal, _ = self.journal(clock_ns=clock)
        r = rid()
        journal.reserve(SUBJECT, r)
        clock.hook = lambda: seen.append(self.caught(journal.state, SUBJECT, r))
        journal.respond(SUBJECT, r, DIGEST)
        self.assertEqual([str(e) for e in seen], ['JOURNAL_REENTRANT'])
        self.assertEqual(self.works(journal.state, SUBJECT, r), ('RESPONDING', None))

    def test_close_failure_is_typed(self):
        journal, _ = self.journal()
        error = sqlite_error(10)
        journal.db = Faulty(journal.db, on_close=error)
        self.assertIs(self.refused('JOURNAL_CLOSE_FAILED', journal.close).__cause__, error)

    def test_with_block_reports_a_close_failure(self):
        journal, _ = self.journal()
        journal.db = Faulty(journal.db, on_close=sqlite_error(10))

        def body():
            with journal:
                pass
        self.refused('JOURNAL_CLOSE_FAILED', body)

    def test_with_block_keeps_the_body_error(self):
        journal, _ = self.journal()
        journal.db = Faulty(journal.db, on_close=sqlite_error(10))
        primary = LookupError('W31_1_PRIMARY')

        def body():
            with journal:
                raise primary
        self.assertIs(self.caught(body), primary)
        self.assertIn('JOURNAL_CLOSE_FAILED', getattr(primary, '__notes__', []))


class FullDisk(FaultCase):

    def test_full_database_stops_before_the_row_and_recovers(self):
        """Real SQLITE_FULL (page limit): every refused row is absent, every
        accepted row present, and the journal works again with more space."""
        journal, path = self.journal()
        pages = journal.db.execute('PRAGMA page_count').fetchone()[0]
        journal.db.execute(f'PRAGMA max_page_count={pages + 1}')
        accepted, failed = [], None
        for _ in range(500):
            r = rid()
            try:
                journal.reserve(SUBJECT, r)
            except sqlite3.OperationalError as exc:
                self.assertIn('full', str(exc))
                failed = r
                break
            accepted.append(r)
        self.assertIsNotNone(failed)
        self.assertFalse(journal.db.in_transaction)
        self.assertIsNone(journal.state(SUBJECT, failed))
        for r in accepted:
            self.assertEqual(journal.state(SUBJECT, r), ('RESERVED', None))
        journal.db.execute('PRAGMA max_page_count=1000000')
        self.works(journal.reserve, SUBJECT, failed)


class Receipts(FaultCase):
    """Doubled, forged and out-of-order acknowledgements."""

    def ack(self, r, digest=DIGEST, verdict='ACCEPTED'):
        return {'version': dr.ACK_VERSION, 'request_id': r, 'response_sha256': digest, 'verdict': verdict}

    def test_second_ack_never_changes_the_first(self):
        for first, second in (('ACCEPTED', 'REJECTED'), ('REJECTED', 'ACCEPTED'), ('ACCEPTED', 'ACCEPTED')):
            journal, _ = self.journal()
            r = rid()
            journal.reserve(SUBJECT, r)
            journal.respond(SUBJECT, r, DIGEST)
            state = journal.acknowledge(SUBJECT, r, self.ack(r, verdict=first))
            self.refused('NOT_RESPONDING', journal.acknowledge, SUBJECT, r, self.ack(r, verdict=second))
            self.assertEqual(journal.state(SUBJECT, r), (state, None))

    def test_good_ack_after_a_forged_one_stays_unacked(self):
        journal, _ = self.journal()
        r = rid()
        journal.reserve(SUBJECT, r)
        journal.respond(SUBJECT, r, DIGEST)
        self.refused('ACK_DIGEST_MISMATCH', journal.acknowledge, SUBJECT, r, self.ack(r, digest='b' * 64))
        self.refused('NOT_RESPONDING', journal.acknowledge, SUBJECT, r, self.ack(r))
        self.assertEqual(journal.state(SUBJECT, r), ('UNACKED', 'ACK_DIGEST_MISMATCH'))

    def test_wrong_order_changes_nothing(self):
        journal, _ = self.journal()
        r = rid()
        self.refused('NOT_RESPONDING', journal.acknowledge, SUBJECT, r, self.ack(r))
        self.refused('NOT_RESERVED', journal.respond, SUBJECT, r, DIGEST)
        self.refused('NOT_OPEN', journal.unacknowledged, SUBJECT, r, 'ACK_MISSING')
        self.assertIsNone(journal.state(SUBJECT, r))
        journal.reserve(SUBJECT, r)
        self.refused('NOT_RESPONDING', journal.acknowledge, SUBJECT, r, self.ack(r))
        self.assertEqual(journal.state(SUBJECT, r), ('RESERVED', None))
        journal.respond(SUBJECT, r, DIGEST)
        self.refused('NOT_RESERVED', journal.respond, SUBJECT, r, 'b' * 64)
        journal.recover()
        self.refused('NOT_RESPONDING', journal.acknowledge, SUBJECT, r, self.ack(r))
        self.refused('NOT_RESERVED', journal.respond, SUBJECT, r, DIGEST)
        self.refused('NOT_OPEN', journal.unacknowledged, SUBJECT, r, 'ACK_MISSING')
        self.refused('REPLAY_REJECTED', journal.reserve, SUBJECT, r)
        self.assertEqual(journal.recover(), 0)              # recover() twice changes nothing
        self.assertEqual(journal.state(SUBJECT, r), ('UNCERTAIN', 'RECOVERED_AFTER_CRASH'))


class LaneFaults(FaultCase):
    """Real serve_connection_acked and journal; only the socket helpers are replaced."""

    def setUp(self):
        self.messages = self.capture_log()

    def run_lane(self, journal, r, *, send_fails=False, ack=True, before_ack=None):
        good = dr.encode_ack(r, dr.response_digest(RESPONSE), 'ACCEPTED')
        frames = [linux_ipc.HEADER.pack(len(good)), good]
        sent, dispatched = [], []

        def sendall(data):
            if send_fails:
                raise BrokenPipeError('peer gone')
            sent.append(bytes(data))

        def recv(conn, size, **kw):
            if not ack:
                raise ConnectionError('closed')
            if before_ack is not None and len(frames) == 2:
                before_ack()
            return frames.pop(0)
        conn = SimpleNamespace(settimeout=lambda v: None, sendall=sendall)
        broker = SimpleNamespace(handle=lambda raw, peer: dispatched.append(raw) or {})
        with mock.patch.object(linux_ipc, 'peer_identity', lambda c: SimpleNamespace(subject=SUBJECT)), \
                mock.patch.object(linux_ipc, '_read_request', lambda c, d: b'request'), \
                mock.patch.object(linux_ipc, 'decode_request', lambda raw: {'request_id': r}), \
                mock.patch.object(linux_ipc, '_encode_response', lambda obj: RESPONSE), \
                mock.patch.object(linux_ipc, 'recv_exact', recv):
            result = self.works(lambda: linux_ipc.serve_connection_acked(conn, broker, journal))
        return result, sent, dispatched

    def denied(self, sent, r, code):
        from udx_ref.core import decode_response
        self.assertEqual(len(sent), 1)
        reply = decode_response(sent[0][4:], expected_request_id=r)
        self.assertEqual((reply['status'], reply['code']), ('DENIED', code))

    def test_positive_control(self):
        journal, _ = self.journal()
        result, sent, dispatched = self.run_lane(journal, rid())
        self.assertEqual((result, len(sent), len(dispatched)), ('DELIVERED', 2, 1))
        self.assertEqual(self.messages, [])

    def test_locked_journal_is_denied_before_dispatch(self):
        journal, path = self.journal()
        journal.db.execute('PRAGMA busy_timeout=0')
        other = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(other.close)
        other.execute('BEGIN IMMEDIATE')
        r = rid()
        result, sent, dispatched = self.run_lane(journal, r)
        self.assertEqual((result, dispatched), (None, []))
        self.denied(sent, r, 'JOURNAL_BUSY')
        self.assertEqual(self.messages, ['UDX_JOURNAL_BUSY'])
        self.assertIs(journal.latched, False)
        other.execute('ROLLBACK')
        self.assertEqual(self.run_lane(journal, r)[0], 'DELIVERED')      # nothing was reserved

    def test_storage_fault_in_reserve_is_denied_before_dispatch(self):
        for where in ('INSERT INTO receipts', 'COMMIT'):
            with self.subTest(where=where):
                journal, path = self.journal()
                real = journal.db
                journal.db = Faulty(real, before={where: sqlite_error(13)})
                r = rid()
                del self.messages[:]
                result, sent, dispatched = self.run_lane(journal, r)
                self.assertEqual((result, dispatched), (None, []))
                self.denied(sent, r, 'JOURNAL_STORAGE_FAULT')
                self.assertEqual(self.messages, ['UDX_JOURNAL_STORAGE_FAULT: OperationalError'])
                journal.db = real
                self.assertIsNone(journal.state(SUBJECT, r))

    def other_request_fails_while_one_waits_for_its_ack(self, **fault):
        """(result, frames sent) of the waiting request, reply code of the failing
        one, result of the next one, latched?"""
        journal, _ = self.journal()
        real, other, seen = journal.db, rid(), {}

        def before_ack():
            journal.db = Faulty(real, **fault)
            _, seen['sent'], dispatched = self.run_lane(journal, other)
            self.assertEqual(dispatched, [])
            journal.db = real
        result, sent, _ = self.run_lane(journal, rid(), before_ack=before_ack)
        self.denied(seen['sent'], other, 'JOURNAL_STORAGE_FAULT')
        return result, len(sent), self.run_lane(journal, rid())[0], journal.latched

    def test_a_passing_begin_fault_costs_no_other_request_its_receipt(self):
        for number in (7, 10, 13, 14):
            with self.subTest(number=number):
                self.assertEqual(
                    self.other_request_fails_while_one_waits_for_its_ack(before={'BEGIN': sqlite_error(number)}),
                    ('DELIVERED', 2, 'DELIVERED', False))

    def test_a_real_latch_still_stops_every_request(self):
        """Negative control: unknown COMMIT outcome or damage, no receipt any more."""
        for fault in ({'after': {'COMMIT': sqlite_error(10)}}, {'before': {'BEGIN': sqlite_error(11)}}):
            with self.subTest(fault=fault):
                self.assertEqual(self.other_request_fails_while_one_waits_for_its_ack(**fault),
                                 (None, 1, None, True))

    def test_uncertain_reserve_commit_is_denied_and_latches(self):
        journal, path = self.journal()
        journal.db = Faulty(journal.db, after={'COMMIT': sqlite_error(10)})
        for code in ('JOURNAL_STORAGE_FAULT', 'JOURNAL_POISONED'):
            r = rid()
            result, sent, dispatched = self.run_lane(journal, r)
            self.assertEqual((result, dispatched), (None, []))
            self.denied(sent, r, code)
        self.assertIs(journal.latched, True)
        self.assertEqual(self.messages, ['UDX_JOURNAL_STORAGE_FAULT: OperationalError', 'UDX_JOURNAL_POISONED'])

    def test_every_journal_refusal_is_logged_and_request_errors_are_not(self):
        journal, _ = self.journal()
        r = rid()
        self.assertEqual(self.run_lane(journal, r)[0], 'DELIVERED')
        self.denied(self.run_lane(journal, r)[1], r, 'REPLAY_REJECTED')    # the client's doing
        self.assertEqual(self.messages, [])
        journal.db.close()                                                 # typed at BEGIN
        for code in ('JOURNAL_STORAGE_FAULT', 'JOURNAL_POISONED'):
            r = rid()
            self.denied(self.run_lane(journal, r)[1], r, code)
        self.assertEqual(self.messages, ['UDX_JOURNAL_STORAGE_FAULT', 'UDX_JOURNAL_POISONED'])

    def test_a_typed_refusal_of_the_ack_is_logged(self):
        journal, _ = self.journal()
        r = rid()
        real_acknowledge = journal.acknowledge

        def acknowledge(*args):
            journal.db.execute("UPDATE receipts SET response_sha256='damaged'")
            return real_acknowledge(*args)
        journal.acknowledge = acknowledge
        result, sent, _ = self.run_lane(journal, r)
        self.assertEqual((result, len(sent)), (None, 1))
        self.assertEqual(self.messages, ['UDX_JOURNAL_INVALID_STORED_DIGEST'])

    def test_raw_commit_error_never_books_a_false_or_second_receipt(self):
        """Raw COMMIT errors at each of the three steps, each with the write kept
        or lost. What the client saw is compared with the file after a restart."""
        steps = {1: 'reserve', 2: 'respond', 3: 'acknowledge'}
        for nth, step in steps.items():
            for kept in (True, False):
                with self.subTest(step=step, kept=kept):
                    journal, path = self.journal()
                    real = journal.db

                    class Commit(Faulty):
                        def execute(self, sql, *args):
                            if sql == 'COMMIT':
                                self.hits += 1
                                if self.hits == nth:
                                    real.execute('COMMIT' if kept else 'ROLLBACK')
                                    raise sqlite_error(10)
                            return real.execute(sql, *args)
                    journal.db = Commit(real)
                    r = rid()
                    result, sent, dispatched = self.run_lane(journal, r)
                    self.assertIsNone(result)
                    self.assertEqual(len(dispatched), 0 if nth == 1 else 1)
                    if nth == 1:
                        self.denied(sent, r, 'JOURNAL_STORAGE_FAULT')
                    else:                                                  # response only; never a receipt
                        self.assertEqual(len(sent), 0 if nth == 2 else 1)
                    self.assertIs(journal.latched, True)
                    good = {'version': dr.ACK_VERSION, 'request_id': r, 'verdict': 'ACCEPTED',
                            'response_sha256': dr.response_digest(RESPONSE)}
                    self.refused('JOURNAL_POISONED', journal.acknowledge, SUBJECT, r, good)
                    journal.close()
                    after = self.construct(ReceiptJournal, path)
                    after.recover()
                    row = after.state(SUBJECT, r)
                    # DELIVERED only where a valid ACK for a sent response had arrived.
                    expected = {(1, False): None, (3, True): 'DELIVERED'}.get((nth, kept), 'UNCERTAIN')
                    self.assertEqual(row[0] if row else None, expected)
                    result, sent, again = self.run_lane(after, r)
                    if expected is None:                                   # never dispatched before
                        self.assertEqual((result, len(again)), ('DELIVERED', 1))
                    else:
                        self.assertEqual((result, again), (None, []))      # no second dispatch or receipt
                        self.denied(sent, r, 'REPLAY_REJECTED')
                        self.assertEqual(after.state(SUBJECT, r)[0], expected)

    def test_storage_fault_in_respond_sends_no_byte(self):
        journal, path = self.journal()
        journal.db = Faulty(journal.db, before={'UPDATE receipts SET state=?, response_sha256': sqlite_error(13)})
        r = rid()
        result, sent, dispatched = self.run_lane(journal, r)
        self.assertEqual((result, sent, len(dispatched)), ('UNACKED', [], 1))
        self.assertEqual(journal.state(SUBJECT, r), ('UNACKED', 'DISPATCH_FAILED'))

    def test_uncertain_respond_commit_sends_no_byte_and_stays_open(self):
        journal, path = self.journal()
        journal.db = Faulty(journal.db, after={'COMMIT': sqlite_error(10)}, nth=2)
        r = rid()
        result, sent, dispatched = self.run_lane(journal, r)
        self.assertEqual((result, sent, len(dispatched)), (None, [], 1))
        self.refused('JOURNAL_POISONED', journal.reserve, SUBJECT, rid())
        journal.close()
        after = self.construct(ReceiptJournal, path)
        self.assertEqual(after.recover(), 1)
        self.assertEqual(after.state(SUBJECT, r), ('UNCERTAIN', 'RECOVERED_AFTER_CRASH'))

    def test_storage_fault_while_closing_a_row_leaves_it_open(self):
        for kw in ({'send_fails': True}, {'ack': False}):
            with self.subTest(**kw):
                journal, path = self.journal()
                real = journal.db
                r = rid()
                journal.db = Faulty(real, before={'UPDATE receipts SET state=?, reason': sqlite_error(13)})
                result, sent, dispatched = self.run_lane(journal, r, **kw)
                self.assertIsNone(result)
                journal.db = real
                self.assertEqual(journal.state(SUBJECT, r), ('RESPONDING', None))
                self.assertEqual(journal.recover(), 1)

    def test_uncertain_ack_commit_reports_no_state_and_sends_no_receipt(self):
        journal, path = self.journal()
        journal.db = Faulty(journal.db, after={'COMMIT': sqlite_error(10)}, nth=3)
        result, sent, _ = self.run_lane(journal, rid())
        self.assertEqual((result, len(sent)), (None, 1))       # response only, no receipt

    def test_four_threads_on_a_failing_journal(self):
        journal, path = self.journal()
        journal.db = Faulty(journal.db, before={'INSERT INTO receipts': sqlite_error(13)})
        results = []

        def call():
            try:
                linux_ipc._journal_call(journal.reserve, SUBJECT, rid())
                results.append('RESERVED')
            except ReceiptError as exc:
                results.append(exc.code)
            except BaseException as exc:  # noqa: BLE001
                results.append(type(exc).__name__)
        threads = [threading.Thread(target=call) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results, ['JOURNAL_STORAGE_FAULT'] * 4)


class SupervisorClose(FaultCase):
    """serve_forever with a fake listener: a failing journal close must neither
    replace the primary error nor leave the socket path behind."""

    def serve(self, close_error, latched=None):
        """latched: None = accept() fails at once; True/False = one request is
        served, then the state of the journal's latch decides."""
        base = self.directory()
        path = base / 'udx.sock'
        primary = RuntimeError('W31_1_PRIMARY')

        class Listener:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def bind(self, p):
                with open(p, 'wb'):
                    pass

            def listen(self, n):
                pass

            calls = 0

            def accept(self):
                self.calls += 1
                if latched is not None and self.calls == 1:
                    return Connection(), None
                if latched is not None and self.calls == 2:
                    self_test.assertTrue(served.wait(10))
                    for _ in range(1000):                 # the worker sets its flag after serving
                        if not latched or len(messages) > 1:
                            break
                        time.sleep(0.01)
                    if latched:
                        return Connection(), None
                raise primary

        class Connection:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def close(self):
                pass

        self_test, served = self, threading.Event()

        def reserve(subject, r):
            served.set()
            raise ReceiptError('JOURNAL_POISONED' if latched else 'JOURNAL_BUSY')

        def close():
            if close_error is not None:
                raise close_error
        journal = SimpleNamespace(recover=lambda: 0, close=close, reserve=reserve, latched=bool(latched))
        messages = self.capture_log()
        fake_socket = SimpleNamespace(socket=lambda *a: Listener(), AF_UNIX=1,
                                      SOCK_STREAM=socket_module.SOCK_STREAM)
        with mock.patch.object(linux_ipc, 'supported', lambda: True), \
                mock.patch.object(linux_ipc.os, 'geteuid', lambda: 1000, create=True), \
                mock.patch.object(linux_ipc, 'verify_directory', lambda d: base), \
                mock.patch.object(linux_ipc, 'socket', fake_socket), \
                mock.patch.object(linux_ipc.stat, 'S_ISSOCK', lambda m: True), \
                mock.patch.object(linux_ipc, 'serve_connection_acked', lambda c, b, j: self.refuse(j)), \
                mock.patch.object(linux_ipc, 'ReceiptJournal', lambda p, exclusive_owner: journal):
            exc = self.caught(lambda: linux_ipc.serve_forever(str(base), receipt_journal='x'))
        if latched:
            self.assertEqual((type(exc), str(exc)), (RuntimeError, 'UDX_WORKER_FAULT'))
        else:
            self.assertIs(exc, primary)
        self.assertFalse(path.exists())
        return messages

    @staticmethod
    def refuse(journal):
        try:
            linux_ipc._journal_call(journal.reserve, SUBJECT, rid())
        except ReceiptError:
            pass

    def test_a_latched_journal_ends_the_server_visibly(self):
        """Only a restart can clear a latch: end like a worker fault, do not stay
        alive refusing everything."""
        self.assertEqual(self.serve(None, latched=True),
                         ['UDX_JOURNAL_POISONED', 'UDX_JOURNAL_LATCHED: admission suspended'])

    def test_a_briefly_locked_journal_does_not_end_the_server(self):
        self.assertEqual(self.serve(None, latched=False), ['UDX_JOURNAL_BUSY'])

    def test_close_failure_keeps_the_primary_error_and_removes_the_socket(self):
        self.assertEqual(self.serve(ReceiptError('JOURNAL_CLOSE_FAILED')), ['UDX_JOURNAL_CLOSE_FAILED'])

    def test_clean_close_logs_nothing(self):
        self.assertEqual(self.serve(None), [])


if __name__ == '__main__':
    unittest.main()
