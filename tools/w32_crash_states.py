"""W32: power-loss crash states of the receipt journal (research tooling, Linux).

Method (ALICE, Pillai et al., OSDI '14; persistence model as in LazyFS,
Ramos et al., VLDB '24): run the real acknowledged lane
(``linux_ipc.serve_connection_acked`` with ``ReceiptJournal(exclusive_owner=True)``)
as one traced process under ``strace``, rebuild from the system-call trace every
on-disk state a power cut could leave after each call, and check each state
against what the server had already promised to its clients *before* that call.

Persistence model (strict POSIX, no file-system specific ordering assumed):

* file data and size are durable only up to the last ``fsync``/``fdatasync`` of
  that file; writes after it may be lost entirely, kept as an ordered prefix,
  kept as an arbitrary subset (reordering) or the last kept write may be torn at
  a 512-byte sector boundary;
* a directory entry (create, unlink, rename) is durable only after an
  ``fsync``/``fdatasync`` of the directory itself; pending entry changes are
  kept as an ordered prefix;
* ``-shm`` and ``mmap`` writes are not modelled: the production journal runs in
  ``locking_mode=EXCLUSIVE`` and uses no shared-memory index; an ``mmap`` of a
  journal file aborts the analysis.

Oracle (derived from the trace alone, never from the workload script): a
response frame sent for a request id promises a receipt row with exactly that
response digest; a receipt frame promises exactly that receipt state; a
``REPLAY_REJECTED`` frame promises that the request id is known. Every state
must also pass ``PRAGMA integrity_check``, open as a journal and survive
``recover()``.

Fail closed: an unknown call on a journal file, a truncated string, an
unclassified response code or an unfinished call aborts the analysis
(``TraceError``); it never counts as a pass.

Not covered: real hardware (volatile write caches that ignore flushes), file
systems that persist more than the model (the model is the weaker one, so a
state it allows may never occur, not the other way round), and the server
process's own page cache beyond the journal files.

Usage:
  python tools/w32_crash_states.py --run [--synchronous FULL|NORMAL|OFF] [--json out.json]
  python tools/w32_crash_states.py --analyze TRACE --store DIR [--json out.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath   # trace paths are Linux paths on every host (W32 CI: Windows read them as \\s\\store)
import random
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

SECTOR = 512
RANDOM_SUBSETS = 8
SEED = 32
STRACE_CALLS = ('openat,open,creat,close,write,pwrite64,writev,pwritev,pwritev2,ftruncate,truncate,'
                'fsync,fdatasync,sync,syncfs,sync_file_range,unlink,unlinkat,rename,renameat,renameat2,'
                'link,linkat,lseek,sendto,sendmsg,mmap,dup,dup2,dup3,fcntl')
# Response codes the workload's broker produces and which are journaled before
# the response leaves (W31 write-ahead): the frame promises its digest.
JOURNALED_CODES = frozenset(('OK', 'OBJECT_ACCESS_DENIED'))
DB_NAME = 'receipts.db'


class TraceError(RuntimeError):
    """The trace cannot be analysed soundly; never a pass."""


# --------------------------------------------------------------------------- parsing

_LINE = re.compile(r'^(?P<name>[a-z0-9_]+)\((?P<args>.*)\)\s+=\s+(?P<ret>.*)$')
_HEX = re.compile(r'\\x([0-9a-f]{2})')


def _unhex(text: str) -> bytes:
    """Decode a strace ``-xx`` string body (every byte is ``\\xHH``)."""
    out = bytes(int(h, 16) for h in _HEX.findall(text))
    if len(out) * 4 != len(text):
        raise TraceError('NOT_HEX_ENCODED')
    return out


def split_args(args: str) -> list:
    """Split a strace argument list at top-level commas (strings and ``<...>``
    annotations may contain commas)."""
    # A socket annotation reads 6<UNIX-STREAM:[3384->1343,...]>; with -xx every
    # string byte is hex-escaped, so a literal "->" can only come from there.
    args = args.replace('->', '~~')
    parts, depth, cur, i, in_str = [], 0, [], 0, False
    while i < len(args):
        c = args[i]
        if in_str:
            cur.append(c)
            if c == '\\':
                cur.append(args[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"' and depth == 0:
            in_str = True
            cur.append(c)
        elif c in '<[{':
            depth += 1
            cur.append(c)
        elif c in '>]}':
            depth -= 1
            cur.append(c)
        elif c == ',' and depth == 0:
            parts.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    if in_str or depth != 0:
        raise TraceError('UNBALANCED_ARGUMENTS')
    if cur or parts:
        parts.append(''.join(cur).strip())
    return parts


def string_arg(token: str) -> bytes:
    if not (token.startswith('"') and token.endswith('"')):
        if token.startswith('"') and token.endswith('"...'):
            raise TraceError('TRUNCATED_STRING')
        raise TraceError('NOT_A_STRING')
    return _unhex(token[1:-1])


def fd_arg(token: str):
    """``3</path>`` -> (3, 'path'); ``6<UNIX-STREAM:[..]>`` -> (6, 'socket');
    ``AT_FDCWD</cwd>`` -> ('AT_FDCWD', 'cwd')."""
    m = re.match(r'^(-?\d+|AT_FDCWD)<(.*)>$', token, re.S)
    if not m:
        m2 = re.match(r'^(-?\d+|AT_FDCWD)$', token)
        if m2:
            return (m2.group(1) if m2.group(1) == 'AT_FDCWD' else int(m2.group(1))), None
        raise TraceError('NOT_AN_FD')
    num = m.group(1) if m.group(1) == 'AT_FDCWD' else int(m.group(1))
    note = m.group(2)
    if note.startswith(('UNIX', 'socket:', 'TCP', 'UDP', 'NETLINK')):
        return num, 'socket'
    if note.startswith(('pipe:', 'anon_inode:')) or '<char ' in note or '<block ' in note:
        return num, 'other'                     # pipes, devices (-yy adds <char M:m>)
    try:
        return num, _unhex(note).decode('utf-8', 'surrogateescape')
    except TraceError:
        return num, 'other'


def parse_trace(text: str) -> list:
    """strace lines -> list of dicts {name, args, ret, retnote} (successful and failed calls)."""
    calls = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(('---', '+++')):
            continue
        if 'unfinished ...>' in line or 'resumed>' in line:
            raise TraceError('UNFINISHED_CALL')       # single-threaded workload only
        m = _LINE.match(line)
        if not m:
            raise TraceError('UNPARSED_LINE:' + line[:60])
        ret = m.group('ret').strip()
        rm = re.match(r'^(-?\d+|0x[0-9a-f]+)(?:<(.*)>)?', ret)
        if not rm:
            raise TraceError('UNPARSED_RETURN')
        value = int(rm.group(1), 0)
        calls.append({'name': m.group('name'), 'args': split_args(m.group('args')), 'ret': value,
                      'retfd': None})
    return calls


# --------------------------------------------------------------------------- events

def normalize(calls: list, store: str) -> list:
    """Successful calls -> journal events. Only paths directly in ``store`` (and
    ``store`` itself) are journal paths; sends go to sockets. An unsupported call
    that touches a journal path aborts."""
    store = posixpath.normpath(store)
    fds = {}                              # fd -> ('file', path) | ('dir', path) | ('socket',) | ('other',)
    offsets = {}
    events = []

    def journal_path(p):
        return p is not None and (posixpath.dirname(posixpath.normpath(p)) == store or posixpath.normpath(p) == store)

    def resolve(dirtok, ptok):
        path = string_arg(ptok).decode('utf-8', 'surrogateescape')
        if not path.startswith('/'):
            base = fd_arg(dirtok)[1] if dirtok is not None else None
            if base in (None, 'socket', 'other'):
                raise TraceError('RELATIVE_PATH')
            path = posixpath.join(base, path)
        return posixpath.normpath(path)

    for c in calls:
        name, a, ret = c['name'], c['args'], c['ret']
        if ret < 0:
            if name in ('write', 'pwrite64', 'fsync', 'fdatasync', 'ftruncate') and a and \
                    fds.get(fd_arg(a[0])[0], ('other',))[0] in ('file', 'dir'):
                raise TraceError('FAILED_JOURNAL_IO:' + name)   # the lane's error paths are out of scope here
            continue
        if name in ('openat', 'open', 'creat'):
            dirtok, ptok = (a[0], a[1]) if name == 'openat' else (None, a[0])
            path = resolve(dirtok, ptok)
            flags = a[2] if name == 'openat' else (a[1] if name == 'open' else 'O_CREAT|O_TRUNC')
            if path == store:
                fds[ret] = ('dir', path)
            elif journal_path(path):
                fds[ret] = ('file', path)
                offsets[ret] = 0
                events.append(('open', path, 'O_CREAT' in flags, 'O_TRUNC' in flags))
            else:
                fds[ret] = ('other',)
        elif name in ('dup', 'dup2', 'dup3') or (name == 'fcntl' and 'F_DUPFD' in (a[1] if len(a) > 1 else '')):
            if fds.get(fd_arg(a[0])[0], ('other',))[0] in ('file', 'dir'):
                raise TraceError('UNSUPPORTED_DUP')
            fds[ret] = fds.get(fd_arg(a[0])[0], ('other',))
        elif name == 'close':
            fd = fd_arg(a[0])[0]
            fds.pop(fd, None)
            offsets.pop(fd, None)
        elif name in ('write', 'pwrite64', 'sendto', 'sendmsg'):
            fd, note = fd_arg(a[0])
            kind = fds.get(fd, ('socket',) if note == 'socket' else ('other',))
            if kind[0] == 'socket' or note == 'socket':
                if name == 'sendmsg':
                    raise TraceError('UNSUPPORTED_SENDMSG')
                data = string_arg(a[1])[:ret]
                events.append(('send', fd, data))
            elif kind[0] == 'file':
                data = string_arg(a[1])[:ret]
                if name == 'pwrite64':
                    off = int(a[3])
                else:
                    off = offsets[fd]
                    offsets[fd] = off + len(data)
                events.append(('write', kind[1], off, data))
            elif kind[0] == 'dir' or journal_path(note):
                raise TraceError('UNTRACKED_JOURNAL_WRITE')
        elif name == 'lseek':
            fd = fd_arg(a[0])[0]
            if fds.get(fd, ('other',))[0] == 'file':
                offsets[fd] = ret
        elif name in ('fsync', 'fdatasync'):
            kind = fds.get(fd_arg(a[0])[0], ('other',))
            if kind[0] == 'file':
                events.append(('fsync', kind[1]))
            elif kind[0] == 'dir':
                events.append(('dirsync',))
        elif name == 'ftruncate':
            kind = fds.get(fd_arg(a[0])[0], ('other',))
            if kind[0] == 'file':
                events.append(('truncate', kind[1], int(a[1])))
        elif name in ('unlink', 'unlinkat'):
            path = resolve(a[0], a[1]) if name == 'unlinkat' else resolve(None, a[0])
            if journal_path(path):
                events.append(('unlink', path))
        elif name in ('rename', 'renameat', 'renameat2'):
            src = resolve(a[0], a[1]) if name != 'rename' else resolve(None, a[0])
            dst = resolve(a[2], a[3]) if name != 'rename' else resolve(None, a[1])
            if journal_path(src) or journal_path(dst):
                events.append(('rename', src, dst))
        elif name in ('sync', 'syncfs'):
            events.append(('syncall',))
        elif name == 'mmap':
            if len(a) > 4 and fds.get(fd_arg(a[4])[0], ('other',))[0] == 'file':
                raise TraceError('UNSUPPORTED_MMAP')
        elif name in ('writev', 'pwritev', 'pwritev2', 'sync_file_range'):
            if fds.get(fd_arg(a[0])[0], ('other',))[0] in ('file', 'dir'):
                raise TraceError('UNSUPPORTED_CALL:' + name)
        elif name in ('truncate', 'link', 'linkat'):
            # Pathname based (PR #13 Codex P2): resolve every path argument,
            # including the linkat destination; never let them pass as "other".
            paths = {'truncate': lambda: [resolve(None, a[0])],
                     'link': lambda: [resolve(None, a[0]), resolve(None, a[1])],
                     'linkat': lambda: [resolve(a[0], a[1]), resolve(a[2], a[3])]}[name]()
            if any(journal_path(p) for p in paths):
                raise TraceError('UNSUPPORTED_CALL:' + name)
    return events


# --------------------------------------------------------------------------- model

class Model:
    """Volatile and durable view of the journal directory. Inodes carry durable
    bytes plus pending ops (gid, op); the directory carries a durable name map
    plus pending entry ops. ``ignore_fsync`` / ``ignore_dirsync`` are
    negative-control switches (the model then persists less than the kernel)."""

    def __init__(self, ignore_fsync=False, ignore_dirsync=False):
        self.inodes = {}                   # ino -> {'durable': bytearray, 'pending': [(gid, op)]}
        self.names = {}                    # volatile name -> ino
        self.dir_durable = {}              # durable name -> ino
        self.dir_pending = []              # [(gid, op)]
        self.next_ino = 1
        self.gid = 0
        self.ignore_fsync = ignore_fsync
        self.ignore_dirsync = ignore_dirsync

    def _new_gid(self):
        self.gid += 1
        return self.gid

    def apply(self, ev):
        kind = ev[0]
        if kind == 'open':
            _, path, create, trunc = ev
            name = posixpath.basename(path)
            if name not in self.names:
                if not create:
                    raise TraceError('OPEN_OF_UNKNOWN_FILE')
                ino = self.next_ino
                self.next_ino += 1
                self.inodes[ino] = {'durable': bytearray(), 'pending': []}
                self.names[name] = ino
                self.dir_pending.append((self._new_gid(), ('link', name, ino)))
            if trunc:
                self.inodes[self.names[name]]['pending'].append((self._new_gid(), ('t', 0)))
        elif kind == 'write':
            _, path, off, data = ev
            self.inodes[self._ino(path)]['pending'].append((self._new_gid(), ('w', off, bytes(data))))
        elif kind == 'truncate':
            _, path, size = ev
            self.inodes[self._ino(path)]['pending'].append((self._new_gid(), ('t', size)))
        elif kind == 'fsync':
            if not self.ignore_fsync:
                node = self.inodes[self._ino(ev[1])]
                node['durable'] = bytearray(_apply_ops(node['durable'], [op for _, op in node['pending']]))
                node['pending'] = []
        elif kind == 'dirsync':
            if not self.ignore_dirsync:
                self.dir_durable = _apply_dir(self.dir_durable, [op for _, op in self.dir_pending])
                self.dir_pending = []
        elif kind == 'syncall':
            if not self.ignore_fsync:
                for node in self.inodes.values():
                    node['durable'] = bytearray(_apply_ops(node['durable'], [op for _, op in node['pending']]))
                    node['pending'] = []
            if not self.ignore_dirsync:
                self.dir_durable = _apply_dir(self.dir_durable, [op for _, op in self.dir_pending])
                self.dir_pending = []
        elif kind == 'unlink':
            name = posixpath.basename(ev[1])
            if name in self.names:
                del self.names[name]
                self.dir_pending.append((self._new_gid(), ('unlink', name)))
        elif kind == 'rename':
            src, dst = posixpath.basename(ev[1]), posixpath.basename(ev[2])
            if src in self.names:
                self.names[dst] = self.names.pop(src)
                self.dir_pending.append((self._new_gid(), ('rename', src, dst)))
        elif kind == 'send':
            pass
        else:
            raise TraceError('UNKNOWN_EVENT:' + kind)

    def _ino(self, path):
        name = posixpath.basename(path)
        if name not in self.names:
            raise TraceError('IO_ON_UNKNOWN_FILE')
        return self.names[name]

    def crash_states(self, rng):
        """Yield (strategy, {name: bytes}) for a power cut at this point."""
        pending = sorted(((gid, ino, op) for ino, n in self.inodes.items() for gid, op in n['pending']))
        gids = [g for g, _, _ in pending]
        data_choices = [('lazyfs_drop_unsynced', frozenset(), None), ('process_crash', frozenset(gids), None)]
        for cut in range(1, len(gids)):
            data_choices.append(('ordered_prefix', frozenset(gids[:cut]), None))
        for cut, (gid, _, op) in enumerate(pending):
            if op[0] == 'w' and len(op[2]) > SECTOR:
                for keep in sorted({SECTOR, (len(op[2]) // SECTOR // 2) * SECTOR}):
                    if 0 < keep < len(op[2]):
                        data_choices.append(('torn_write', frozenset(gids[:cut]), (gid, keep)))
        for _ in range(RANDOM_SUBSETS if len(gids) > 1 else 0):
            data_choices.append(('reordered_subset', frozenset(g for g in gids if rng.random() < 0.5), None))
        dir_choices = [('dir_durable', 0), ('dir_volatile', len(self.dir_pending))]
        dir_choices += [('dir_prefix', k) for k in range(1, len(self.dir_pending))]
        for dname, dk in dir_choices:
            dmap = _apply_dir(self.dir_durable, [op for _, op in self.dir_pending[:dk]])
            for sname, keep, torn in data_choices:
                files = {}
                for name, ino in dmap.items():
                    node = self.inodes[ino]
                    ops = []
                    for gid, op in node['pending']:
                        if gid in keep:
                            ops.append(op)
                        elif torn is not None and gid == torn[0]:
                            ops.append(('w', op[1], op[2][:torn[1]]))
                    files[name] = bytes(_apply_ops(node['durable'], ops))
                yield f'{sname}+{dname}', files


def _apply_ops(base, ops):
    buf = bytearray(base)
    for op in ops:
        if op[0] == 'w':
            _, off, data = op
            if len(buf) < off:
                buf.extend(b'\0' * (off - len(buf)))
            buf[off:off + len(data)] = data
        else:
            del buf[op[1]:]
            if len(buf) < op[1]:
                buf.extend(b'\0' * (op[1] - len(buf)))
    return buf


def _apply_dir(base, ops):
    out = dict(base)
    for op in ops:
        if op[0] == 'link':
            out[op[1]] = op[2]
        elif op[0] == 'unlink':
            out.pop(op[1], None)
        else:
            if op[1] in out:
                out[op[2]] = out.pop(op[1])
    return out


# --------------------------------------------------------------------------- oracle

def promises_from_send(stream: bytearray):
    """Consume complete frames from a socket byte stream; yield promises."""
    out = []
    while len(stream) >= 4:
        size = int.from_bytes(stream[:4], 'big')
        if len(stream) < 4 + size:
            break
        payload = bytes(stream[4:4 + size])
        del stream[:4 + size]
        obj = json.loads(payload)
        rid = obj.get('request_id')
        if 'receipt' in obj:
            out.append(('receipt', rid, obj['receipt']))
        elif 'status' in obj:
            if rid is None:
                continue                                  # not journaled (no canonical id)
            if obj['code'] == 'REPLAY_REJECTED':
                out.append(('known', rid, None))
            elif obj['code'] in JOURNALED_CODES:
                out.append(('responded', rid, hashlib.sha256(payload).hexdigest()))
            else:
                raise TraceError('UNCLASSIFIED_RESPONSE:' + str(obj['code']))
        else:
            raise TraceError('UNKNOWN_FRAME')
    return out


def journal_facts(files: dict, subject_uid: int) -> dict:
    """Materialize a crash state and read it back: integrity, journal open,
    recover(), rows. Keyed by content, so callers cache it."""
    from udx_ref.delivery_receipts import ReceiptError, ReceiptJournal
    tmp = tempfile.mkdtemp(prefix='udx-w32-state-')
    try:
        os.chmod(tmp, 0o700)
        for name, data in files.items():
            fd = os.open(os.path.join(tmp, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as fh:
                fh.write(data)
        db = os.path.join(tmp, DB_NAME)
        facts = {'integrity': None, 'open_error': None, 'rows': {}, 'recovered': None}
        if os.path.exists(db):
            try:
                con = sqlite3.connect(db)
                try:
                    facts['integrity'] = con.execute('PRAGMA integrity_check').fetchone()[0]
                finally:
                    con.close()
            except sqlite3.Error as exc:
                facts['integrity'] = 'ERROR:' + type(exc).__name__
        else:
            facts['integrity'] = 'ok'                    # nothing durable yet: a fresh journal
        try:
            j = ReceiptJournal(db, exclusive_owner=True)
            try:
                facts['recovered'] = j.recover()
            finally:
                j.close()
            con = sqlite3.connect(db)
            try:
                for subj, rid, state, digest in con.execute(
                        'SELECT subject, request_id, state, response_sha256 FROM receipts'):
                    if subj == f'uid:{subject_uid}':
                        facts['rows'][rid] = (state, digest)
            finally:
                con.close()
        except (ReceiptError, sqlite3.Error) as exc:
            facts['open_error'] = getattr(exc, 'code', type(exc).__name__)
        return facts
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def violations(facts: dict, promises: list) -> list:
    out = []
    if facts['integrity'] != 'ok':
        out.append('CORRUPT:' + str(facts['integrity']))
    if facts['open_error'] is not None:
        out.append('OPEN_FAILED:' + facts['open_error'])
        return out
    rows = facts['rows']
    for kind, rid, value in promises:
        row = rows.get(rid)
        if row is None:
            out.append({'known': 'LOST_RESERVATION', 'responded': 'LOST_RESPONDING',
                        'receipt': 'LOST_RECEIPT'}[kind] + ':' + rid)
        elif kind == 'responded' and row[1] != value:
            out.append('DIGEST_MISMATCH:' + rid)
        elif kind == 'receipt' and row[0] != value:
            out.append(f'RECEIPT_STATE_LOST:{rid}:{value}->{row[0]}')
    return out


def explore(events: list, subject_uid: int, *, ignore_fsync=False, ignore_dirsync=False, seed=SEED) -> dict:
    model = Model(ignore_fsync=ignore_fsync, ignore_dirsync=ignore_dirsync)
    rng = random.Random(seed)
    streams, promises = {}, []
    cache, verdicts = {}, {}
    per_strategy, found = {}, []
    points = 0
    for index in range(-1, len(events)):
        if index >= 0:
            ev = events[index]
            model.apply(ev)
            if ev[0] == 'send':
                buf = streams.setdefault(ev[1], bytearray())
                buf.extend(ev[2])
                promises.extend(promises_from_send(buf))
        points += 1
        pkey = hashlib.sha256(json.dumps(promises).encode()).hexdigest()
        for strategy, files in model.crash_states(rng):
            skey = hashlib.sha256(b''.join(n.encode() + b'\0' + hashlib.sha256(d).digest()
                                           for n, d in sorted(files.items()))).hexdigest()
            # 'process_crash+dir_volatile' keeps every write and every entry: that
            # is an application crash (the kernel survives), reported on its own.
            label = 'application_crash' if strategy == 'process_crash+dir_volatile' else strategy
            stat = per_strategy.setdefault(label, {'states': 0, 'violating': 0})
            stat['states'] += 1
            # The verdict is cached per (state, promises) pair, but counted for
            # every strategy that produces the pair: an application-crash state
            # first met under a power-loss strategy must still count as a
            # violating application crash (PR #13 Codex P2).
            first = (skey, pkey) not in verdicts
            if first:
                if skey not in cache:
                    cache[skey] = journal_facts(files, subject_uid)
                verdicts[(skey, pkey)] = violations(cache[skey], promises)
            bad = verdicts[(skey, pkey)]
            if bad:
                stat['violating'] += 1
                if first and len(found) < 50:
                    found.append({'after_event': index, 'event': events[index][0] if index >= 0 else None,
                                  'strategy': strategy, 'violations': bad[:5]})
    power_loss = {k: v for k, v in per_strategy.items() if k != 'application_crash'}
    return {'events': len(events), 'crash_points': points, 'unique_states': len(cache),
            'power_loss_violating': sum(s['violating'] for s in power_loss.values()),
            'application_crash_violating': per_strategy.get('application_crash', {}).get('violating', 0),
            'checked_pairs': len(verdicts), 'promises': len(promises), 'per_strategy': per_strategy,
            'violating_pairs': sum(s['violating'] for s in per_strategy.values()), 'examples': found,
            'event_kinds': {k: sum(1 for e in events if e[0] == k) for k in sorted({e[0] for e in events})}}


# --------------------------------------------------------------------------- workload

def serve(store: str, sock_path: str, synchronous: str, phase_sizes: str):
    """Traced server: real ReceiptJournal(exclusive_owner=True) + the real
    serve_connection_acked, single-threaded; journal closed and reopened between
    phases (a restart inside one trace, with recover())."""
    from udx_ref import linux_ipc
    from udx_ref.core import Broker, FixtureAdapter, ObjectMetadata, Policy
    from udx_ref.delivery_receipts import ReceiptJournal
    owner = f'uid:{os.geteuid()}'
    broker = Broker(FixtureAdapter({'sample-1': ObjectMetadata('sample-1', owner, 42, 'fixture')}),
                    Policy({owner: {'udx.discover', 'udx.metadata.read'}}))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(sock_path)
        listener.listen(4)
        for phase, n in enumerate(int(x) for x in phase_sizes.split(',')):
            journal = ReceiptJournal(os.path.join(store, DB_NAME), exclusive_owner=True)
            if synchronous != 'FULL':
                # NEGATIVE CONTROL ONLY: weaken the production setting after the check.
                journal.db.execute(f'PRAGMA synchronous={synchronous}')
            journal.recover()
            if phase == 0:
                os.write(1, b'READY\n')
            for _ in range(n):
                conn, _ = listener.accept()
                with conn:
                    linux_ipc.serve_connection_acked(conn, broker, journal)
            journal.close()


def _request(rid=None, obj='sample-1'):
    return json.dumps({'version': 'udx/0.1', 'request_id': rid or str(uuid.uuid4()),
                       'capability': 'object.metadata.read', 'params': {'object_id': obj}}).encode()


def _scripted(sock_path, wire, mode):
    """mode: 'reject' (ACK REJECTED), 'drop' (close without ACK), 'baddigest'."""
    from udx_ref import linux_ipc
    from udx_ref.delivery_receipts import encode_ack, response_digest
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
        c.settimeout(5)
        c.connect(sock_path)
        c.sendall(linux_ipc.HEADER.pack(len(wire)) + wire)
        size = linux_ipc.HEADER.unpack(linux_ipc.recv_exact(c, 4, deadline=time.monotonic() + 5))[0]
        reply = linux_ipc.recv_exact(c, size, deadline=time.monotonic() + 5)
        if mode == 'drop':
            return
        rid = json.loads(wire)['request_id']
        digest = '0' * 64 if mode == 'baddigest' else response_digest(reply)
        ack = encode_ack(rid, digest, 'REJECTED' if mode == 'reject' else 'ACCEPTED')
        c.sendall(linux_ipc.HEADER.pack(len(ack)) + ack)
        try:
            c.recv(1024)
        except OSError:
            pass


def client_workload(sock_path):
    from udx_ref.linux_ipc import request_on_socket_acked
    first = _request()
    outcomes = []
    # phase 0: 7 connections
    outcomes.append(request_on_socket_acked(sock_path, first, timeout=5)[1])
    outcomes.append(request_on_socket_acked(sock_path, _request(), timeout=5)[1])
    outcomes.append(request_on_socket_acked(sock_path, _request(obj='absent'), timeout=5)[1])
    _scripted(sock_path, _request(), 'reject')
    _scripted(sock_path, _request(), 'drop')
    _scripted(sock_path, _request(), 'baddigest')
    outcomes.append(request_on_socket_acked(sock_path, b'{"version":"udx/0.1"}', timeout=5)[1])
    # phase 1 (after close + reopen + recover): 3 connections
    outcomes.append(request_on_socket_acked(sock_path, first, timeout=5)[0]['code'])
    outcomes.append(request_on_socket_acked(sock_path, _request(), timeout=5)[1])
    _scripted(sock_path, _request(), 'drop')
    return outcomes


PHASES = '7,3'


def run(synchronous='FULL', python=None, keep=None, model_controls=False) -> dict:
    if not sys.platform.startswith('linux') or shutil.which('strace') is None:
        raise TraceError('LINUX_WITH_STRACE_REQUIRED')
    work = Path(tempfile.mkdtemp(prefix='udx-w32-'))
    try:
        os.chmod(work, 0o700)
        store = work / 'store'
        store.mkdir(mode=0o700)
        sock = work / 's.sock'
        trace = work / 'trace.txt'
        cmd = ['strace', '-qq', '-yy', '-xx', '-s', '1048576', '-o', str(trace), '-e', 'trace=' + STRACE_CALLS,
               '-e', 'signal=none', python or sys.executable, '-I', str(Path(__file__).resolve()), '--serve',
               str(store), str(sock), synchronous, PHASES]
        server = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            if server.stdout.readline() != b'READY\n':
                raise TraceError('SERVER_NOT_READY:' + server.stderr.read().decode(errors='replace')[-300:])
            outcomes = client_workload(str(sock))
            if server.wait(timeout=60) != 0:
                raise TraceError('SERVER_FAILED:' + server.stderr.read().decode(errors='replace')[-300:])
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()
            server.stdout.close()
            server.stderr.close()
        text = trace.read_text(encoding='ascii')
        if keep:
            shutil.copy(trace, keep)
        events = normalize(parse_trace(text), str(store))
        result = {'synchronous': synchronous, 'client_outcomes': outcomes,
                  'sqlite': sqlite3.sqlite_version, 'python': sys.version.split()[0]}
        variants = [('model_strict', {})]
        if model_controls:
            variants += [('control_ignore_fsync', {'ignore_fsync': True}),
                         ('control_ignore_dirsync', {'ignore_dirsync': True})]
        for label, kw in variants:
            result[label] = explore(events, os.geteuid(), **kw)
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description='W32 power-loss crash states of the receipt journal')
    ap.add_argument('--run', action='store_true')
    ap.add_argument('--serve', nargs=4, metavar=('STORE', 'SOCK', 'SYNC', 'PHASES'))
    ap.add_argument('--synchronous', default='FULL', choices=('FULL', 'NORMAL', 'OFF'))
    ap.add_argument('--model-controls', action='store_true',
                    help='also explore with fsync / directory fsync ignored (negative controls)')
    ap.add_argument('--keep-trace')
    ap.add_argument('--json')
    args = ap.parse_args(argv)
    if args.serve:
        serve(*args.serve)
        return 0
    if not args.run:
        ap.error('--run or --serve')
    result = run(args.synchronous, keep=args.keep_trace, model_controls=args.model_controls)
    text = json.dumps(result, indent=1, sort_keys=True)
    print(text)
    if args.json:
        Path(args.json).write_text(text + '\n', encoding='utf-8')
    return 0 if result['model_strict']['violating_pairs'] == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
