"""Structured unittest worker of tools/guard_sweep.py (W29.1, K7 kill identity).

RESEARCH TOOLING. Cross-family review 1208/1216 (UDX-R6-01/02, K7 veto on #11):
the sweep read kills from the text of ``python -m unittest``. ``FAILED
(failures=1)`` without any test header counted as a kill, and a re-run was
"confirmed" by any failure at all, of any class and any cause.

This worker runs the given test names exactly as ``python -m unittest NAME...``
would load them (``TestLoader.loadTestsFromNames``) but records every outcome
through a ``unittest.TestResult`` subclass and writes one JSON record:

* one event per test and per subtest: ``key`` (test id, subtest description,
  ``#n`` for a repeated identical description), ``outcome`` PASS / FAIL / ERROR
  / SKIP / XFAIL / XPASS, ``structural`` (import failure, ``setUpClass`` /
  ``setUpModule`` and their teardowns: says nothing about a test);
* for FAIL and ERROR: the exception class, the ``origin`` of the exception
  (``test`` = raised by the test itself or one of the unittest assert helpers it
  called; ``code`` = escaped from code under test, e.g. a production
  ``assert``), the ``site`` (file:line:function, relative to the work copy) and a
  normalized reason, bound together in a SHA-256 ``fingerprint``;
* ``reads_source`` (W29.4): this test opened a file of an ``--expect-module`` as
  text or bytes before the event. See ``SourceReads``.

The record is written atomically and only after the whole run completed; a
killed or crashed worker leaves no record. The worker decides nothing; the
verdict is made by ``guard_sweep.judge_*``.

Usage (by guard_sweep only):
  python -B tools/guard_sweep_runner.py --out FILE [--expect-module M]... -- NAME...
"""
from __future__ import annotations

import argparse
import hashlib
import json
import linecache
import os
import platform
import re
import sys
import tempfile
import time
import traceback
import unittest
import warnings

SCHEMA = 'udx-guard-run/1'
OUTCOMES = ('PASS', 'FAIL', 'ERROR', 'SKIP', 'XFAIL', 'XPASS')
REASON_MAX = 2000
_UUID = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')
_ADDR = re.compile(r'0x[0-9a-fA-F]+')
_HEX = re.compile(r'\b[0-9a-fA-F]{16,}\b')
_FLOAT = re.compile(r'(?<![\w.])\d+\.\d+(?:[eE][-+]?\d+)?')
_BIGINT = re.compile(r'(?<![\w.])\d{4,}(?![\w.])')
_WS = re.compile(r'\s+')


def _norm_path(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def _under(path: str, root: str) -> bool:
    p, r = _norm_path(path), _norm_path(root)
    return p == r or p.startswith(r.rstrip(os.sep) + os.sep)


def normalize_reason(text: str, work: str) -> str:
    """Run-specific noise out, identity in.

    Paths of the work copy and the temp dir, UUIDs (pipe names are uuid4 per
    test), addresses, long hex, decimals and integers of four or more digits
    (pids, handles, milliseconds) are replaced by placeholders. Short integers
    and all words stay: they are what distinguishes one failure from another.
    """
    out = str(text)
    for root, mark in ((work, '<WORK>'), (tempfile.gettempdir(), '<TMP>')):
        for variant in {root, root.replace('\\', '/'), root.replace('/', '\\'), _norm_path(root)}:
            if variant:
                out = re.sub(re.escape(variant), mark, out, flags=re.IGNORECASE)
    out = _UUID.sub('<UUID>', out)
    out = _ADDR.sub('<ADDR>', out)
    out = _HEX.sub('<HEX>', out)
    out = _FLOAT.sub('<F>', out)
    out = _BIGINT.sub('<N>', out)
    return _WS.sub(' ', out).strip()[:REASON_MAX]


def origin_and_site(tb, work: str) -> tuple:
    """(``test`` | ``code`` | ``unittest``, ``file:line:function``) of an exception.

    Trailing frames inside the unittest package (assertEqual, fail, mock's
    assert_called_with) are the assert helpers a test called; the frame below
    them is the asserting statement. ``test`` means that frame is inside the
    ``tests`` directory of the work copy; anything else is ``code``.
    """
    frames = traceback.extract_tb(tb)
    helpers = os.path.dirname(unittest.__file__)
    while frames and _under(frames[-1].filename, helpers):
        frames.pop()
    if not frames:
        return 'unittest', ''
    last = frames[-1]
    try:
        rel = os.path.relpath(_norm_path(last.filename), _norm_path(work)).replace('\\', '/')
    except ValueError:                                  # other drive on Windows
        rel = os.path.basename(last.filename)
    kind = 'test' if _under(last.filename, os.path.join(work, 'tests')) else 'code'
    return kind, f'{rel}:{last.lineno}:{last.name}'


def fingerprint(key: str, outcome: str, exc_type: str, origin: str, site: str, reason: str) -> str:
    blob = json.dumps([key, outcome, exc_type, origin, site, reason], ensure_ascii=True, separators=(',', ':'))
    return hashlib.sha256(blob.encode('ascii')).hexdigest()


def _structural(test) -> bool:
    name = type(test).__name__
    return name in ('_ErrorHolder', '_FailedTest')


class SourceReads:
    """Which tests opened a watched source file as data (W29.4). An audit hook.

    A test that reads the text of the swept module sees every mutant, whether or
    not the behaviour changed, so its failure is no evidence about a guard. The
    reads are observed while the test runs, not declared by name: a read through
    a helper or a tool counts for the test that called it.

    Not a read: the import of the module, and a traceback or warning that prints
    a source line. A read outside a test (import of a test module, class or
    module fixture) counts for every test of the ``tests`` modules on the stack.

    Not seen: a child process that reads the file, and a text that an earlier
    test read and kept (``linecache``, used by ``inspect.getsource``, is emptied
    before each test).
    """

    _DISPLAY = ('traceback', 'warnings', '_py_warnings', 'threading')
    # The frozen loader carries the first name until somebody imports importlib, then the second.
    _LOADER = ('_frozen_importlib_external', 'importlib._bootstrap_external')

    def __init__(self, paths):
        self.paths = {_norm_path(p) for p in paths}
        self.names = {os.path.basename(p) for p in self.paths}
        self.current = None                             # test id between startTest and stopTest
        self.tests, self.modules = set(), set()

    def audit(self, event, args):
        if event != 'open' or not args or not isinstance(args[0], (str, bytes, os.PathLike)):
            return
        path = os.fsdecode(args[0])
        if os.path.normcase(os.path.basename(path)) not in self.names or _norm_path(path) not in self.paths:
            return
        frame, stack = sys._getframe(1), []
        while frame is not None:
            stack.append((str(frame.f_globals.get('__name__', '')), frame.f_code.co_name))
            frame = frame.f_back
        if [name for m, name in stack[:2] if m in self._LOADER] == ['get_data', 'get_code']:
            return                                      # importlib loads the module
        opener = next((m for m, _ in stack if m not in ('linecache', 'tokenize')), '')
        if opener in self._DISPLAY:
            return
        if self.current is not None:
            self.tests.add(self.current)
        else:
            self.modules.update(m for m, _ in stack if m.startswith('tests.'))

    def seen(self, test_id: str) -> bool:
        return test_id in self.tests or '.'.join(test_id.split('.')[:2]) in self.modules


class EventResult(unittest.TestResult):
    """TestResult that keeps one structured event per outcome (and the usual lists)."""

    def __init__(self, work: str, reads=None):
        super().__init__()
        self.work = work
        self.reads = reads or SourceReads(())
        self.events = []
        self._seen = {}
        self._started = {}
        self._active_ids = {}

    def startTest(self, test):
        super().startTest(test)
        # W29.2: read the id before setUp runs. A test may shadow TestCase.id by an
        # attribute (tests/test_w8_fd_handoff.py: self.id = str(uuid4())); calling it
        # afterwards raised TypeError and the worker died without a record.
        parent = test.id()
        self._active_ids[id(test)] = parent
        self._started[parent] = time.perf_counter()
        linecache.clearcache()                          # a cached text would hide the next read
        self.reads.current = parent

    def stopTest(self, test):
        self.reads.current = None
        self._active_ids.pop(id(test), None)
        super().stopTest(test)

    def _parent_id(self, test):
        """The id at startTest; an _ErrorHolder (setUpClass ...) is reported without one."""
        active = self._active_ids.get(id(test))
        return test.id() if active is None else active

    def _ident(self, test) -> tuple:
        if isinstance(test, unittest.case._SubTest):
            parent, sub = self._parent_id(test.test_case), test._subDescription()
        else:
            parent, sub = self._parent_id(test), None
        base = parent if sub is None else f'{parent} {sub}'
        n = self._seen[base] = self._seen.get(base, 0) + 1
        return parent, sub, (base if n == 1 else f'{base}#{n}')

    def _event(self, test, outcome: str, err=None, skip_reason=None) -> None:
        parent, sub, key = self._ident(test)
        ev = {'key': key, 'test_id': parent, 'subtest': sub, 'outcome': outcome,
              'structural': _structural(test), 'reads_source': self.reads.seen(parent)}
        started = self._started.get(parent)
        if started is not None:
            ev['duration_s'] = round(time.perf_counter() - started, 3)
        if err is not None:
            etype, value, tb = err
            exc_type = f'{etype.__module__}.{etype.__qualname__}'
            origin, site = origin_and_site(tb, self.work)
            reason = normalize_reason(value if value is not None else '', self.work)
            ev.update(exc_type=exc_type, origin=origin, site=site, reason=reason,
                      fingerprint=fingerprint(key, outcome, exc_type, origin, site, reason))
        if skip_reason is not None:
            ev['skip_reason'] = normalize_reason(skip_reason, self.work)
        self.events.append(ev)

    def _fail_or_error(self, test, err) -> str:
        return 'FAIL' if issubclass(err[0], getattr(test, 'failureException', AssertionError)) else 'ERROR'

    def addSuccess(self, test):
        super().addSuccess(test)
        self._event(test, 'PASS')

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._event(test, 'FAIL', err)

    def addError(self, test, err):
        super().addError(test, err)
        # unittest itself routes failureException to addFailure; anything here is an ERROR
        self._event(test, 'ERROR', err)

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._event(test, 'SKIP', skip_reason=reason)

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self._event(test, 'XFAIL')

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self._event(test, 'XPASS')

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is None:
            self._event(subtest, 'PASS')
        else:
            self._event(subtest, self._fail_or_error(test, err), err)


def _leaves(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from _leaves(test)
        else:
            yield test.id()


def run(names: list, out: str, expect_modules: list, work: str) -> int:
    if not names:
        raise SystemExit('EMPTY_SELECTION: refusing to run an empty test selection')
    reads = SourceReads([os.path.join(work, *m.split('.')) + '.py' for m in expect_modules])
    if expect_modules:
        sys.addaudithook(reads.audit)                   # before the test modules are imported
    suite = unittest.defaultTestLoader.loadTestsFromNames(names)
    collected = list(_leaves(suite))
    result = EventResult(work, reads)
    with warnings.catch_warnings():
        if not sys.warnoptions:                       # like unittest.main / TextTestRunner
            warnings.simplefilter('default')
        result.startTestRun()
        try:
            suite(result)
        finally:
            result.stopTestRun()
    record = {'schema': SCHEMA, 'completed': True, 'names': names, 'collected': collected,
              'tests_run': result.testsRun, 'events': result.events,
              'was_successful': result.wasSuccessful(),
              'modules_loaded': {m: m in sys.modules for m in expect_modules},
              'python': platform.python_version(), 'platform': sys.platform}
    part = out + '.part'
    with open(part, 'w', encoding='utf-8') as fh:
        json.dump(record, fh, sort_keys=True)
    os.replace(part, out)
    return 0 if result.wasSuccessful() and result.testsRun else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description='structured unittest worker of guard_sweep')
    p.add_argument('--out', required=True)
    p.add_argument('--expect-module', action='append', default=[])
    p.add_argument('names', nargs='*')
    args = p.parse_args(argv)
    work = os.getcwd()
    # ``python -m unittest`` puts the working directory first on sys.path, not
    # the directory of this script: the tools of the work copy must win.
    if sys.path and _norm_path(sys.path[0] or '.') == _norm_path(os.path.dirname(os.path.abspath(__file__))):
        sys.path[0] = work
    return run(args.names, args.out, args.expect_module, work)


if __name__ == '__main__':
    sys.exit(main())
