# Guard nio's Olm machine against malformed keys and messages from other devices
# (see nio_hardening.py). Done on import: every bot imports this package before
# its first sync, so the bots need no code change.
from . import nio_hardening as _nio_hardening

_nio_hardening.apply()
