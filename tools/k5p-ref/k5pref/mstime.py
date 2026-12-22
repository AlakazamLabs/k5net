"""§10's clock in whole milliseconds.

Machines are handed `now` in seconds as ms / 1000. Every comparison of two
instants, and every ordering of events, is made on integer milliseconds, so
0.05 + 0.01 and 0.06 are one instant (where §10's rule then orders the
machines) and never two that differ by a rounding error.
"""


def ms(t):
    """An instant or a duration in seconds, as whole milliseconds. It must be
    one: anything more than a nanosecond off a whole millisecond is a bug."""
    m = round(t * 1000)
    assert abs(t * 1000 - m) < 1e-6, "not a whole millisecond: %r" % t
    return m


def sec(m):
    """Whole milliseconds as the seconds a machine is handed."""
    assert isinstance(m, int)
    return m / 1000
