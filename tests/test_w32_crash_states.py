"""W32: power-loss crash states of the receipt journal (tools/w32_crash_states.py).

Unit tests pin the trace parser, the persistence model, the oracle and every
fail-closed refusal on synthetic input (portable). The integration tests trace
the real acknowledged lane under strace (Linux with strace only): production
settings must show no violation, while synchronous=OFF and a model that
ignores fsync or directory fsync must show violations (discriminating controls).
"""
import json
import os
import random
import shutil
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
try:
    import w32_crash_states as w
finally:
    sys.path.pop(0)

STORE = '/s/store'
RID = '3f2b8c1e-5d4a-4e6f-9a7b-1c2d3e4f5a6b'


def hx(data: bytes) -> str:
    return ''.join('\\x%02x' % b for b in data)


def fd(n, path):
    return f'{n}<{hx(path.encode())}>'


def line(name, *args, ret='0'):
    return f'{name}({", ".join(args)}) = {ret}'


def frame(obj) -> bytes:
    payload = json.dumps(obj).encode()
    return len(payload).to_bytes(4, 'big') + payload


def states(model, seed=1):
    return list(model.crash_states(random.Random(seed)))


def pick(model, label):
    return [files for strategy, files in states(model) if strategy == label]


class Parser(unittest.TestCase):
    def test_socket_annotation_with_arrow_and_comma(self):
        args = w.split_args('6<UNIX-STREAM:[33->13,"\\x2f\\x73"]>, "\\x00\\x01", 2, 0, NULL, 0')
        self.assertEqual(len(args), 6)
        self.assertEqual(w.fd_arg(args[0]), (6, 'socket'))
        self.assertEqual(w.string_arg(args[1]), b'\x00\x01')

    def test_device_and_pipe_annotations_are_not_files(self):
        self.assertEqual(w.fd_arg('6<' + hx(b'/dev/urandom') + '<char 1:9>>'), (6, 'other'))
        self.assertEqual(w.fd_arg('1<pipe:[123]>'), (1, 'other'))
        self.assertEqual(w.fd_arg(fd(3, '/s/store/receipts.db')), (3, '/s/store/receipts.db'))
        self.assertEqual(w.fd_arg('AT_FDCWD<' + hx(b'/cwd') + '>'), ('AT_FDCWD', '/cwd'))

    def test_refusals(self):
        for bad, code in (('"\\x41"...', 'TRUNCATED_STRING'), ('NULL', 'NOT_A_STRING'), ('"AB"', 'NOT_HEX_ENCODED')):
            with self.assertRaises(w.TraceError) as cm:
                w.string_arg(bad)
            self.assertEqual(str(cm.exception), code)
        with self.assertRaises(w.TraceError):
            w.fd_arg('x<y>')
        with self.assertRaisesRegex(w.TraceError, 'UNBALANCED'):
            w.split_args('3<abc, 4')
        with self.assertRaisesRegex(w.TraceError, 'UNFINISHED_CALL'):
            w.parse_trace('pwrite64(3</a>, "\\x00", 1, 0 <unfinished ...>')
        with self.assertRaisesRegex(w.TraceError, 'UNPARSED_LINE'):
            w.parse_trace('garbage line')

    def test_signals_and_exit_lines_are_skipped_and_errors_kept(self):
        calls = w.parse_trace('--- SIGCHLD {si_signo=SIGCHLD} ---\n+++ exited with 0 +++\n'
                              'unlink("\\x2f\\x78") = -1 ENOENT (No such file or directory)\n')
        self.assertEqual([(c['name'], c['ret']) for c in calls], [('unlink', -1)])


class Normalize(unittest.TestCase):
    def ev(self, *lines):
        return w.normalize(w.parse_trace('\n'.join(lines)), STORE)

    def test_journal_io_and_sends(self):
        db = f'{STORE}/receipts.db'
        events = self.ev(
            line('openat', 'AT_FDCWD<' + hx(b'/cwd') + '>', f'"{hx(db.encode())}"', 'O_RDWR|O_CREAT', '0644',
                 ret=fd(3, db)),
            line('pwrite64', fd(3, db), f'"{hx(b"abcd")}"', '4', '8', ret='4'),
            line('pwrite64', fd(3, db), f'"{hx(b"xyz")}"', '3', '0', ret='2'),       # partial write
            line('fdatasync', fd(3, db)),
            line('openat', 'AT_FDCWD<' + hx(b'/cwd') + '>', f'"{hx(STORE.encode())}"', 'O_RDONLY', ret=fd(4, STORE)),
            line('fdatasync', fd(4, STORE)),
            line('ftruncate', fd(3, db), '6'),
            line('sendto', '7<UNIX-STREAM:[1->2]>', f'"{hx(b"hi")}"', '2', '0', 'NULL', '0', ret='2'),
            line('unlinkat', 'AT_FDCWD<' + hx(b'/cwd') + '>', f'"{hx((STORE + "/receipts.db-wal").encode())}"', '0'),
            line('openat', 'AT_FDCWD<' + hx(b'/cwd') + '>', f'"{hx(b"/other/x")}"', 'O_RDWR|O_CREAT', ret=fd(5, '/other/x')),
            line('pwrite64', fd(5, '/other/x'), f'"{hx(b"zz")}"', '2', '0', ret='2'),
        )
        self.assertEqual(events, [('open', db, True, False), ('write', db, 8, b'abcd'), ('write', db, 0, b'xy'),
                                  ('fsync', db), ('dirsync',), ('truncate', db, 6), ('send', 7, b'hi'),
                                  ('unlink', f'{STORE}/receipts.db-wal')])

    def test_relative_paths_resolve_against_the_dirfd(self):
        events = self.ev(line('openat', 'AT_FDCWD<' + hx(STORE.encode()) + '>', f'"{hx(b"receipts.db")}"',
                              'O_RDWR|O_CREAT', ret=fd(3, STORE + '/receipts.db')))
        self.assertEqual(events, [('open', STORE + '/receipts.db', True, False)])

    def test_fail_closed_on_unsupported_journal_calls(self):
        db = f'{STORE}/receipts.db'
        opened = line('openat', 'AT_FDCWD<' + hx(b'/cwd') + '>', f'"{hx(db.encode())}"', 'O_RDWR', ret=fd(3, db))
        for bad, code in (
                (line('mmap', 'NULL', '4096', 'PROT_READ|PROT_WRITE', 'MAP_SHARED', fd(3, db), '0', ret='0x7f00'),
                 'UNSUPPORTED_MMAP'),
                (line('writev', fd(3, db), '[{iov_base="\\x00", iov_len=1}]', '1', ret='1'), 'UNSUPPORTED_CALL:writev'),
                (line('dup', fd(3, db), ret='9'), 'UNSUPPORTED_DUP'),
                (line('pwrite64', fd(3, db), f'"{hx(b"a")}"', '1', '0', ret='-1 EIO (Input/output error)'),
                 'FAILED_JOURNAL_IO:pwrite64'),
                (line('sendmsg', '7<UNIX-STREAM:[1->2]>', '{msg_name=NULL}', '0', ret='3'), 'UNSUPPORTED_SENDMSG')):
            with self.assertRaises(w.TraceError) as cm:
                self.ev(opened, bad)
            self.assertEqual(str(cm.exception), code)
        with self.assertRaisesRegex(w.TraceError, 'RELATIVE_PATH'):
            self.ev(line('unlink', f'"{hx(b"rel")}"'))
        # PR #13 Codex P2: pathname-based mutations were classified as 'other'.
        cwd = 'AT_FDCWD<' + hx(b'/cwd') + '>'
        for bad, code in ((line('truncate', f'"{hx(db.encode())}"', '0'), 'UNSUPPORTED_CALL:truncate'),
                          (line('link', f'"{hx(b"/x/y")}"', f'"{hx(db.encode())}"'), 'UNSUPPORTED_CALL:link'),
                          (line('link', f'"{hx(db.encode())}"', f'"{hx(b"/x/y")}"'), 'UNSUPPORTED_CALL:link'),
                          (line('linkat', cwd, f'"{hx(b"/x/y")}"', cwd, f'"{hx(db.encode())}"', '0'),
                           'UNSUPPORTED_CALL:linkat')):
            with self.assertRaises(w.TraceError) as cm:
                self.ev(opened, bad)
            self.assertEqual(str(cm.exception), code)
        # positive control: the same calls outside the journal directory pass
        self.assertEqual(self.ev(opened, line('truncate', f'"{hx(b"/x/y")}"', '0'),
                                 line('linkat', cwd, f'"{hx(b"/x/y")}"', cwd, f'"{hx(b"/x/z")}"', '0')),
                         [('open', db, False, False)])
        # an anonymous mmap is not a journal mapping
        self.assertEqual(self.ev(opened, line('mmap', 'NULL', '4096', 'PROT_READ', 'MAP_PRIVATE|MAP_ANONYMOUS', '-1',
                                              '0', ret='0x7f00')), [('open', db, False, False)])


class PersistenceModel(unittest.TestCase):
    db = f'{STORE}/receipts.db'

    def model(self, *events, **kw):
        m = w.Model(**kw)
        for e in events:
            m.apply(e)
        return m

    def test_unsynced_write_is_lost_only_under_power_loss(self):
        m = self.model(('open', self.db, True, False), ('dirsync',), ('write', self.db, 0, b'AB'))
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_durable'), [{'receipts.db': b''}])
        self.assertEqual(pick(m, 'process_crash+dir_volatile'), [{'receipts.db': b'AB'}])

    def test_fsync_makes_writes_durable(self):
        m = self.model(('open', self.db, True, False), ('dirsync',), ('write', self.db, 2, b'AB'), ('fsync', self.db))
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_durable'), [{'receipts.db': b'\0\0AB'}])

    def test_new_file_needs_a_directory_fsync(self):
        m = self.model(('open', self.db, True, False), ('write', self.db, 0, b'A'), ('fsync', self.db))
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_durable'), [{}])
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_volatile'), [{'receipts.db': b'A'}])

    def test_unlink_and_rename_are_pending_until_directory_fsync(self):
        wal = self.db + '-wal'
        m = self.model(('open', wal, True, False), ('write', wal, 0, b'W'), ('fsync', wal), ('dirsync',),
                       ('unlink', wal))
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_durable'), [{'receipts.db-wal': b'W'}])
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_volatile'), [{}])
        m = self.model(('open', wal, True, False), ('dirsync',), ('rename', wal, self.db))
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_durable'), [{'receipts.db-wal': b''}])
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_volatile'), [{'receipts.db': b''}])
        m.apply(('dirsync',))
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_durable'), [{'receipts.db': b''}])

    def test_truncate_and_o_trunc(self):
        m = self.model(('open', self.db, True, False), ('dirsync',), ('write', self.db, 0, b'ABCDEF'),
                       ('fsync', self.db), ('truncate', self.db, 2), ('fsync', self.db), ('truncate', self.db, 4))
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_durable'), [{'receipts.db': b'AB'}])
        self.assertEqual(pick(m, 'process_crash+dir_volatile'), [{'receipts.db': b'AB\0\0'}])
        m.apply(('open', self.db, False, True))
        self.assertEqual(pick(m, 'process_crash+dir_volatile'), [{'receipts.db': b''}])

    def test_ordered_prefixes_reordering_and_torn_writes(self):
        big = bytes(range(256)) * 8                          # 2048 bytes = 4 sectors
        m = self.model(('open', self.db, True, False), ('dirsync',), ('write', self.db, 0, b'1'),
                       ('write', self.db, 1, b'2'), ('write', self.db, 2, big))
        prefixes = [f['receipts.db'] for f in pick(m, 'ordered_prefix+dir_durable')]
        self.assertEqual(prefixes, [b'1', b'12'])
        torn = sorted(f['receipts.db'] for f in pick(m, 'torn_write+dir_durable'))
        self.assertEqual(torn, sorted([b'12' + big[:512], b'12' + big[:1024]]))
        subsets = {f['receipts.db'] for f in pick(m, 'reordered_subset+dir_durable')}
        self.assertTrue(subsets <= {b'', b'1', b'\x002', b'12', b'\0\0' + big, b'1\0' + big, b'\x002' + big,
                                    b'12' + big})
        self.assertEqual(len(pick(m, 'reordered_subset+dir_durable')), w.RANDOM_SUBSETS)

    def test_directory_prefixes(self):
        wal = self.db + '-wal'
        m = self.model(('open', self.db, True, False), ('open', wal, True, False), ('unlink', wal))
        self.assertEqual([sorted(f) for f in pick(m, 'lazyfs_drop_unsynced+dir_prefix')],
                         [['receipts.db'], ['receipts.db', 'receipts.db-wal']])

    def test_sync_all_and_controls(self):
        m = self.model(('open', self.db, True, False), ('write', self.db, 0, b'A'), ('syncall',))
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_durable'), [{'receipts.db': b'A'}])
        m = self.model(('open', self.db, True, False), ('dirsync',), ('write', self.db, 0, b'A'), ('fsync', self.db),
                       ignore_fsync=True)
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_durable'), [{'receipts.db': b''}])
        m = self.model(('open', self.db, True, False), ('dirsync',), ignore_dirsync=True)
        self.assertEqual(pick(m, 'lazyfs_drop_unsynced+dir_durable'), [{}])

    def test_model_refusals(self):
        with self.assertRaisesRegex(w.TraceError, 'OPEN_OF_UNKNOWN_FILE'):
            self.model(('open', self.db, False, False))
        with self.assertRaisesRegex(w.TraceError, 'IO_ON_UNKNOWN_FILE'):
            self.model(('write', self.db, 0, b'x'))
        with self.assertRaisesRegex(w.TraceError, 'UNKNOWN_EVENT'):
            self.model(('chmod', self.db))


class Oracle(unittest.TestCase):
    def test_frames_across_sends_and_kinds(self):
        response = {'version': 'udx/0.1', 'request_id': RID, 'status': 'OK', 'code': 'OK', 'data': {}}
        stream = bytearray()
        raw = frame(response) + frame({'version': 'udx-ack/1', 'request_id': RID, 'receipt': 'DELIVERED'})
        stream.extend(raw[:5])
        self.assertEqual(w.promises_from_send(stream), [])
        stream.extend(raw[5:])
        digest = __import__('hashlib').sha256(json.dumps(response).encode()).hexdigest()
        self.assertEqual(w.promises_from_send(stream), [('responded', RID, digest), ('receipt', RID, 'DELIVERED')])
        self.assertEqual(stream, bytearray())

    def test_replay_null_id_and_refusals(self):
        replay = {'version': 'udx/0.1', 'request_id': RID, 'status': 'DENIED', 'code': 'REPLAY_REJECTED', 'data': None}
        bad_id = {'version': 'udx/0.1', 'request_id': None, 'status': 'DENIED', 'code': 'MALFORMED_JSON', 'data': None}
        self.assertEqual(w.promises_from_send(bytearray(frame(replay) + frame(bad_id))), [('known', RID, None)])
        for obj, code in (({'request_id': RID, 'status': 'DENIED', 'code': 'JOURNAL_FULL'}, 'UNCLASSIFIED_RESPONSE'),
                          ({'request_id': RID}, 'UNKNOWN_FRAME')):
            with self.assertRaisesRegex(w.TraceError, code):
                w.promises_from_send(bytearray(frame(obj)))

    def test_violations(self):
        facts = {'integrity': 'ok', 'open_error': None, 'rows': {RID: ('DELIVERED', 'a' * 64)}}
        self.assertEqual(w.violations(facts, [('known', RID, None), ('responded', RID, 'a' * 64),
                                              ('receipt', RID, 'DELIVERED')]), [])
        self.assertEqual(w.violations(facts, [('responded', RID, 'b' * 64)]), ['DIGEST_MISMATCH:' + RID])
        self.assertEqual(w.violations(facts, [('receipt', RID, 'CLIENT_REJECTED')]),
                         [f'RECEIPT_STATE_LOST:{RID}:CLIENT_REJECTED->DELIVERED'])
        other = '00000000-0000-4000-8000-000000000000'
        self.assertEqual(w.violations(facts, [('known', other, None), ('responded', other, 'a'),
                                              ('receipt', other, 'DELIVERED')]),
                         ['LOST_RESERVATION:' + other, 'LOST_RESPONDING:' + other, 'LOST_RECEIPT:' + other])
        self.assertEqual(w.violations(dict(facts, integrity='*** in database main ***'), []),
                         ['CORRUPT:*** in database main ***'])
        self.assertEqual(w.violations(dict(facts, open_error='SCHEMA_MISMATCH'), [('known', RID, None)]),
                         ['OPEN_FAILED:SCHEMA_MISMATCH'])

    @unittest.skipUnless(os.name == 'posix', 'journal facts need the POSIX journal')
    def test_every_category_counts_a_shared_violating_state(self):
        # PR #13 Codex P2: the application-crash state below has the same bytes
        # as a power-loss state explored first; it must still count as violating.
        db = f'{STORE}/receipts.db'
        r = w.explore([('open', db, True, False), ('dirsync',), ('write', db, 0, b'garbage' * 600)], os.geteuid())
        self.assertGreater(r['per_strategy']['application_crash']['states'], 0)
        self.assertGreater(r['application_crash_violating'], 0)
        self.assertGreater(r['power_loss_violating'], 0)
        self.assertLess(r['checked_pairs'], sum(s['states'] for s in r['per_strategy'].values()))   # still cached

    @unittest.skipUnless(os.name == 'posix', 'journal facts need the POSIX journal')
    def test_journal_facts_on_real_bytes(self):
        import tempfile
        from udx_ref.delivery_receipts import ReceiptJournal
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        os.chmod(tmp, 0o700)
        j = ReceiptJournal(os.path.join(tmp, w.DB_NAME), exclusive_owner=True)
        subject = f'uid:{os.geteuid()}'
        j.reserve(subject, RID)
        j.respond(subject, RID, 'c' * 64)
        j.close()
        data = Path(tmp, w.DB_NAME).read_bytes()
        facts = w.journal_facts({w.DB_NAME: data}, os.geteuid())
        self.assertEqual((facts['integrity'], facts['open_error']), ('ok', None))
        self.assertEqual(facts['rows'], {RID: ('UNCERTAIN', 'c' * 64)})      # recover() ran on the copy
        self.assertEqual(facts['recovered'], 1)
        self.assertEqual(w.journal_facts({}, os.geteuid())['rows'], {})          # nothing durable: fresh journal
        broken = w.journal_facts({w.DB_NAME: data[:100] + b'\xff' * 3996 + data[4096:]}, os.geteuid())
        self.assertTrue(broken['integrity'] != 'ok' or broken['open_error'] is not None)


LINUX_STRACE = sys.platform.startswith('linux') and shutil.which('strace') is not None and os.name == 'posix'


@unittest.skipUnless(LINUX_STRACE, 'needs Linux and strace (CI job power-loss-crash-states)')
class TracedLane(unittest.TestCase):
    """The real acknowledged lane under strace."""

    @classmethod
    def setUpClass(cls):
        cls.full = w.run('FULL', model_controls=True)
        cls.off = w.run('OFF')

    def test_workload_reached_every_outcome(self):
        self.assertEqual(self.full['client_outcomes'],
                         ['DELIVERED', 'DELIVERED', 'DELIVERED', 'NOT_JOURNALED', 'REPLAY_REJECTED', 'DELIVERED'])
        r = self.full['model_strict']
        self.assertEqual(r['promises'], 14)
        self.assertGreaterEqual(r['event_kinds'].get('dirsync', 0), 2)
        self.assertGreaterEqual(r['event_kinds'].get('unlink', 0), 1)
        for kind in ('lazyfs_drop_unsynced', 'ordered_prefix', 'reordered_subset', 'torn_write'):
            self.assertTrue(any(k.startswith(kind) and v['states'] > 0 for k, v in r['per_strategy'].items()), kind)

    def test_production_settings_survive_every_modelled_power_cut(self):
        r = self.full['model_strict']
        self.assertEqual((r['power_loss_violating'], r['application_crash_violating']), (0, 0), r['examples'][:3])

    def test_synchronous_off_loses_promises_only_on_power_loss(self):
        r = self.off['model_strict']
        self.assertGreater(r['power_loss_violating'], 0)
        # the application-crash bucket must exist and be filled, else 0 is vacuous (DK14)
        self.assertGreater(r['per_strategy']['application_crash']['states'], 0)
        self.assertEqual(r['application_crash_violating'], 0)        # SQLite: durable across app crashes
        self.assertTrue(any(v.startswith('LOST_') for e in r['examples'] for v in e['violations']))

    def test_model_controls_are_discriminating(self):
        self.assertGreater(self.full['control_ignore_fsync']['power_loss_violating'], 0)
        self.assertGreater(self.full['control_ignore_dirsync']['power_loss_violating'], 0)


if __name__ == '__main__':
    unittest.main()
