"""W10 internal-only, fail-closed durable one-use FD handoff admission.

NOT a user-consent authority and NOT exposed on public UDX IPC.
A caller MUST be an authenticated, trusted host, after real OS consent.
SQLite WAL+FULL is local resilience, NOT a tamper-proof ledger.
"""
from __future__ import annotations
import os
import secrets
import sqlite3
import stat
import time
import threading
from contextlib import contextmanager
from pathlib import Path
from .fd_reader import MAX_READ, ApprovedFdReader

# Largest accepted clock value: room for the 300 s TTL below 2**63 - 1 (W28).
MAX_CLOCK_NS = 2**63 - 1 - 300 * 10**9
# POSIX uid_t is 32 bit; (uid_t)-1 is the "unchanged" sentinel of chown/setreuid
# and never a real user (W28.1, UDX28-03).
MAX_UID = 2**32 - 2


def _valid_uid(value) -> bool:
    """An exact int in the uid_t range. bool and float are refused: the grant
    journal compares principals with ==, where True == 1 and 1000.0 == 1000."""
    return type(value) is int and 0 <= value <= MAX_UID

class GrantDenied(RuntimeError):
    pass

_STATES = frozenset(('ISSUED','INFLIGHT','COMPLETED','REVOKED','REVOKED_INFLIGHT','QUARANTINED','EXPIRED'))


def _secure_store(path: str):
    # W12: the owner/mode checks below are POSIX semantics. On Windows os.getuid is
    # absent and st_mode does not express a DACL, so deny with a typed reason instead
    # of an AttributeError (or a vacuous check on an emulated mode).
    if os.name != 'posix' or not hasattr(os, 'getuid'):
        raise GrantDenied('UNSUPPORTED_PLATFORM')
    p = Path(path)
    if not p.is_absolute() or p.name in ('', '.', '..'):
        raise GrantDenied('ABSOLUTE_STORE_PATH_REQUIRED')
    parent = p.parent
    info = os.lstat(parent)
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != os.getuid() or (info.st_mode & 0o077):
        raise GrantDenied('UNSAFE_STORE_DIRECTORY')
    try:
        fd = os.open(p, os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_CLOEXEC',0),0o600)
        os.close(fd)
    except FileExistsError:
        pass
    info = os.lstat(p)
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or
        info.st_uid != os.getuid() or (info.st_mode & 0o077) or info.st_nlink != 1):
        raise GrantDenied('UNSAFE_STORE_FILE')
    return str(p)


def _fd_properties(fd: int, owner_uid: int):
    if type(owner_uid) is not int or owner_uid < 0:
        raise GrantDenied('BAD_OWNER')
    try:
        with ApprovedFdReader(fd, expected_uid=owner_uid) as reader:
            # Reverify observable source stability at admission, not atomic snapshot proof.
            reader.read()
            info = os.fstat(fd)
            return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
    except (OSError, RuntimeError) as e:
        raise GrantDenied('INVALID_SOURCE_HANDLE') from e


def _rollback_keep_primary(store, primary: BaseException, *, committing: bool = False) -> None:
    """Roll back after ``primary`` without ever replacing it (R6 B1/B2, I1).

    ROLLBACK runs only while a transaction is still open. If the state check or
    the ROLLBACK itself fails, the transaction state is unknown: the store is
    poisoned (every later transaction is refused with JOURNAL_POISONED) and its
    connection is closed, which discards uncommitted changes. The cleanup error
    is attached to ``primary`` as a note only; ``primary`` is re-raised by the
    caller. Shared by DurableGrantStore and delivery_receipts.ReceiptJournal.

    R13-NR05: ``committing`` means ``primary`` came from COMMIT. If SQLite has
    then already ended the transaction, whether the COMMIT took effect is not
    known to this connection (I/O or fsync error after the WAL write): the
    store is poisoned as well. A COMMIT refused with the transaction still open
    (e.g. a deferred constraint) is rolled back here and is a known state.
    """
    try:
        if store.db.in_transaction:
            store.db.execute('ROLLBACK')
        elif committing:
            store._poisoned = True
            primary.add_note('JOURNAL_COMMIT_OUTCOME_UNKNOWN')
    except BaseException as cleanup:
        store._poisoned = True
        primary.add_note(f'JOURNAL_ROLLBACK_FAILED: {type(cleanup).__name__}')
        try:
            store.db.close()
        except BaseException as close_error:
            primary.add_note(f'JOURNAL_CLOSE_FAILED: {type(close_error).__name__}')


def _is_busy(exc) -> bool:
    """SQLITE_BUSY / SQLITE_LOCKED, including their extended codes."""
    return (isinstance(exc, sqlite3.Error)
            and (getattr(exc, 'sqlite_errorcode', 0) & 0xff) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED))


# SQLite result codes at BEGIN that can heal without a restart:
# NOMEM, INTERRUPT, IOERR, FULL, CANTOPEN, PROTOCOL (including extended codes).
_TRANSIENT_CODES = frozenset((7, 9, 10, 13, 14, 15))
# ... but not these IOERR kinds: a failed fsync (FSYNC, DIR_FSYNC) or damaged
# data (DATA, CORRUPTFS) also questions what was written before.
_DAMAGE_CODES = frozenset((1034, 1290, 8202, 8458))


def _is_transient(exc) -> bool:
    code = getattr(exc, 'sqlite_errorcode', 0)
    return (code & 0xff) in _TRANSIENT_CODES and code not in _DAMAGE_CODES


def _begin_refusal_code(store, primary: BaseException):
    """Typed code for a BEGIN that SQLite refused (None: not a SQLite error).

    Call after ``_rollback_keep_primary``. A refused BEGIN has changed no row.
    A lock held by somebody else (BUSY/LOCKED) is JOURNAL_BUSY, a fault that can
    go away by itself (``_is_transient``) is JOURNAL_STORAGE_FAULT; in both cases
    the next call may try again. Latching there would also refuse the ACK of
    every other request in flight. Everything else (closed, corrupt, a failed
    fsync, a stray open transaction, a failed clean-up) latches the store:
    JOURNAL_STORAGE_FAULT now, JOURNAL_POISONED afterwards. Shared by
    DurableGrantStore and delivery_receipts.ReceiptJournal.
    """
    if not isinstance(primary, sqlite3.Error):
        return None
    if not getattr(store, '_poisoned', False):
        if _is_busy(primary):
            return 'JOURNAL_BUSY'
        if _is_transient(primary):
            return 'JOURNAL_STORAGE_FAULT'
    store._poisoned = True
    return 'JOURNAL_STORAGE_FAULT'


def _valid_stored_clock(value) -> bool:
    """The stored high-water mark is an exact positive int. A text value raised
    TypeError, a negative one silently switched the rollback check off."""
    return type(value) is int and value > 0


class DurableGrantStore:
    _in_tx = False

    def __init__(self, db_path: str, *, clock_ns=None):
        self._tx_lock=threading.RLock()
        self.path = _secure_store(db_path)
        self._now = clock_ns if clock_ns is not None else time.time_ns
        self.db = sqlite3.connect(self.path,timeout=3, isolation_level=None,check_same_thread=False)
        self.db.execute('PRAGMA busy_timeout=3000')
        if self.db.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower() != 'wal':
            raise GrantDenied('WAL_REQUIRED')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('PRAGMA foreign_keys=ON')
        if self.db.execute('PRAGMA synchronous').fetchone()[0] != 2:
            raise GrantDenied('FULL_SYNC_REQUIRED')
        self.db.execute('''CREATE TABLE IF NOT EXISTS grants (
          grant_id TEXT PRIMARY KEY, issuer_uid INTEGER NOT NULL, recipient_uid INTEGER NOT NULL,
          dev INTEGER NOT NULL, ino INTEGER NOT NULL, size INTEGER NOT NULL,
          mtime_ns INTEGER NOT NULL, ctime_ns INTEGER NOT NULL,
          expires_ns INTEGER NOT NULL, state TEXT NOT NULL,
          request_id TEXT UNIQUE, CHECK(state IN ('ISSUED','INFLIGHT','COMPLETED','REVOKED','REVOKED_INFLIGHT','QUARANTINED','EXPIRED'))
        )''')
        self.db.execute('''CREATE TABLE IF NOT EXISTS clock_guard (id INTEGER PRIMARY KEY CHECK(id=1), high_ns INTEGER NOT NULL)''')
    @contextmanager
    def _tx(self):
        # One sqlite connection is shared across threads: never interleave txns.
        with self._tx_lock:
            if getattr(self, '_poisoned', False):
                raise GrantDenied('JOURNAL_POISONED')
            if self._in_tx:
                # The lock is re-entrant: a callback (clock) of this thread got here.
                raise GrantDenied('JOURNAL_REENTRANT')
            stage = 'BEGIN'
            try:
                self._in_tx = True
                # Inside the try: an interrupt right after BEGIN must not leave the
                # transaction (and its write lock) open.
                self.db.execute('BEGIN IMMEDIATE')
                stage = 'BODY'
                yield
                stage = 'COMMIT'
                self.db.execute('COMMIT')
            except BaseException as primary:
                # R6 B1: the primary error reaches the caller unchanged. SQLite may
                # already have ended the transaction (trigger RAISE(ROLLBACK), some
                # I/O and full errors); a blind ROLLBACK then raised "no transaction
                # is active" and masked the IntegrityError.
                _rollback_keep_primary(self, primary, committing=stage == 'COMMIT')
                code = _begin_refusal_code(self, primary) if stage == 'BEGIN' else None
                if code is not None:
                    raise GrantDenied(code) from primary
                raise
            finally:
                self._in_tx = False
    def _clock(self):
        now = self._now()
        # W28 (UDX28-02): the journal stores nanoseconds (and now + 300 s) in a
        # signed 64-bit SQLite INTEGER; a larger clock raised OverflowError there.
        if type(now) is not int or not 0 < now <= MAX_CLOCK_NS:
            raise GrantDenied('INVALID_CLOCK')
        last = self.db.execute('SELECT high_ns FROM clock_guard WHERE id=1').fetchone()
        if last is not None and not _valid_stored_clock(last[0]):
            self._poisoned = True
            raise GrantDenied('JOURNAL_INVALID_STORED_CLOCK')
        if last is not None and now < last[0]:
            raise GrantDenied('CLOCK_ROLLBACK')
        self.db.execute('INSERT INTO clock_guard(id,high_ns) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET high_ns=excluded.high_ns',(now,))
        return now
    def issue(self, fd: int, *, issuer_uid: int, recipient_uid: int, ttl_seconds: int=60):
        if not _valid_uid(issuer_uid) or not _valid_uid(recipient_uid):
            raise GrantDenied('BAD_PRINCIPAL')
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 300:
            raise GrantDenied('BAD_TTL')
        props = _fd_properties(fd,issuer_uid)
        gid = secrets.token_hex(20)
        with self._tx():
            now = self._clock()
            self.db.execute('INSERT INTO grants VALUES(?,?,?,?,?,?,?,?,?,?,NULL)',
                            (gid,issuer_uid,recipient_uid,*props,now+ttl_seconds*10**9,'ISSUED'))
        return gid
    def claim(self, grant_id: str, fd: int, *, issuer_uid: int, recipient_uid: int, request_id: str):
        import uuid
        if type(grant_id) is not str or len(grant_id)!=40 or any(ch not in '0123456789abcdef' for ch in grant_id):
            raise GrantDenied('BAD_GRANT_ID')
        try:
            if type(request_id) is not str or str(uuid.UUID(request_id)) != request_id:
                raise ValueError
        except (ValueError,AttributeError):
            raise GrantDenied('BAD_REQUEST_ID') from None
        # The issuer is bound to the descriptor owner by _fd_properties (BAD_OWNER,
        # pinned since W27); the recipient was compared with == only (W28.1).
        if not _valid_uid(recipient_uid):
            raise GrantDenied('BAD_PRINCIPAL')
        props = _fd_properties(fd,issuer_uid)
        expired = False
        with self._tx():
            now = self._clock()
            row = self.db.execute('SELECT issuer_uid, recipient_uid,dev,ino,size,mtime_ns,ctime_ns,expires_ns,state FROM grants WHERE grant_id=?',(grant_id,)).fetchone()
            if row is None:raise GrantDenied('UNKNOWN_GRANT')
            if now >= row[7]:
                if row[8]=='ISSUED':self.db.execute('UPDATE grants SET state=? WHERE grant_id=?',('EXPIRED',grant_id))
                expired = True
            elif row[8]!='ISSUED':raise GrantDenied('NOT_ISSUED')
            elif row[:2]!=(issuer_uid,recipient_uid) or row[2:7]!=props:
                raise GrantDenied('SCOPE_MISMATCH')
            else:
                try:
                    self.db.execute('UPDATE grants SET state=?,request_id=? WHERE grant_id=?',('INFLIGHT',request_id,grant_id))
                except sqlite3.IntegrityError as e:
                    raise GrantDenied('REQUEST_REPLAY') from e
        if expired:raise GrantDenied('EXPIRED')
    def finish(self, grant_id: str, request_id: str):
        with self._tx():
            now=self._clock()
            row=self.db.execute('SELECT state,request_id,expires_ns FROM grants WHERE grant_id=?',(grant_id,)).fetchone()
            if row is None or row[1]!=request_id or row[0]!='INFLIGHT' or now>=row[2]:
                # We cannot safely assert success; caller should quarantine.
                raise GrantDenied('UNCERTAIN_OR_REVOKED')
            self.db.execute('UPDATE grants SET state=? WHERE grant_id=?',('COMPLETED',grant_id))
    def revoke(self, grant_id: str):
        with self._tx():
            self._clock()
            row=self.db.execute('SELECT state FROM grants WHERE grant_id=?',(grant_id,)).fetchone()
            if row is None:raise GrantDenied('UNKNOWN_GRANT')
            if row[0]=='ISSUED': self.db.execute('UPDATE grants SET state=? WHERE grant_id=?',('REVOKED',grant_id))
            elif row[0]=='INFLIGHT':self.db.execute('UPDATE grants SET state=? WHERE grant_id=?',('REVOKED_INFLIGHT',grant_id))
            else:raise GrantDenied('NOT_REVOCABLE')
    def quarantine(self, grant_id: str):
        with self._tx():
            self._clock()
            self.db.execute("UPDATE grants SET state='QUARANTINED' WHERE grant_id=? AND state IN ('INFLIGHT','REVOKED_INFLIGHT')",(grant_id,))
    def recover_inflight(self):
        """Explicit supervisor-start operation. NEVER silently redispatch."""
        with self._tx():
            self._clock()
            count=self.db.execute("SELECT count(*) FROM grants WHERE state IN ('INFLIGHT','REVOKED_INFLIGHT')").fetchone()[0]
            self.db.execute("UPDATE grants SET state='QUARANTINED' WHERE state IN ('INFLIGHT','REVOKED_INFLIGHT')")
            return count
    def state(self, grant_id: str):
        with self._tx_lock:
            row=self.db.execute('SELECT state FROM grants WHERE grant_id=?',(grant_id,)).fetchone()
            return row[0] if row else None
    def close(self):
        with self._tx_lock:
            self.db.close()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
