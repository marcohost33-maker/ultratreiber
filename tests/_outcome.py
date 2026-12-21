"""W29.3: compare the observed outcome of a guard, instead of letting it escape.

The guard sweep counts a mutant as killed only if a named test *fails*
(docs/W29_1_KILL_IDENTITY.md). ``assertRaises(Refusal)`` compares nothing when
another exception comes out: that exception escapes and the test *errors*. The
same holds for a positive control whose call is suddenly refused. In both cases
the test had an expectation about the outcome and never stated it.

Three forms, all built on ``failureException`` (they also work under ``-O``):

``refused(test, Type, regex)``   the block must raise ``Type`` with that reason;
                                 no exception or any other one is a failure
                                 that names the observed type.
``accepted(test, Type, ...)``    the block must not be refused with one of these
                                 types. A type that is not listed is not judged
                                 here: it escapes and turns the test red as itself.
``outcome(fn, ...)``             the return value, or ``'raised <type>: <text>'``,
                                 for ``assertEqual`` against the expected value.

Never translated: ``AssertionError`` (an ``assert`` in code under test must keep
its origin ``code``, otherwise a production assert would be laundered into a kill
of the test), ``SkipTest``, and everything that is not an ``Exception``.

The caller's file and line are part of the message. The raise site of the failure
is this file for every caller, and the kill fingerprint binds the site.
"""
import os
import re
import sys
import traceback
import unittest

_PASS_THROUGH = (AssertionError, unittest.SkipTest)


def describe(exc) -> str:
    kind = type(exc)
    return f'{kind.__module__}.{kind.__qualname__}: {exc}'


def _names(types) -> str:
    return '/'.join(t.__name__ for t in types)


class _Block:
    def __init__(self, test, types, depth=0):
        if not types or not all(isinstance(t, type) and issubclass(t, Exception) for t in types):
            raise TypeError('at least one exception type is required')
        if any(issubclass(p, t) for t in types for p in _PASS_THROUGH):
            raise TypeError('name the refusal type, not a base class that covers assertions')
        self.test, self.types = test, types
        caller = sys._getframe(2 + depth)               # 0: the ``with`` statement; 1: the caller of its function
        self.where = f'{os.path.basename(caller.f_code.co_filename)}:{caller.f_lineno}'

    def __enter__(self):
        return self

    def _failure(self, text):
        return self.test.failureException(f'{self.where}: {text}')


class refused(_Block):
    """``with refused(self, HandoffError, '^BAD_ARGUMENT$') as ctx: ...``; then ``ctx.exception``."""

    def __init__(self, test, expected, regex='', depth=0):
        super().__init__(test, (expected,), depth)
        self.regex = regex
        self.exception = None

    def __exit__(self, etype, exc, tb):
        want = _names(self.types) + (f' matching {self.regex!r}' if self.regex else '')
        if exc is None:
            raise self._failure(f'expected {want}, observed no exception')
        if isinstance(exc, _PASS_THROUGH) or not isinstance(exc, Exception):
            return False
        if not isinstance(exc, self.types) or re.search(self.regex, str(exc)) is None:
            raise self._failure(f'expected {want}, observed {describe(exc)}') from exc
        traceback.clear_frames(tb)                      # like assertRaises: do not keep locals alive
        self.exception = exc.with_traceback(None)
        return True


class accepted(_Block):
    """``with accepted(self, HandoffError): ...`` for a positive control."""

    def __init__(self, test, *refusals):
        super().__init__(test, refusals)

    def __exit__(self, etype, exc, tb):
        if exc is not None and isinstance(exc, self.types) and not isinstance(exc, _PASS_THROUGH):
            raise self._failure(f'positive control refused, observed {describe(exc)}') from exc
        return False


def outcome(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except _PASS_THROUGH:
        raise
    except Exception as exc:
        return f'raised {describe(exc)}'
