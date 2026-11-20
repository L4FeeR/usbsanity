"""M8 bridge -- the socket between the root daemon and the user's UI.

The daemon streams events out through `EventServer`; the UI reads them with
`EventClient` and sends back the only two commands a person gives, allow and
block, which the policy engine turns into actions. `protocol` is the shared
newline-JSON vocabulary both ends speak.
"""

from . import protocol
from .client import EventClient
from .server import EventServer, peer_uid

__all__ = ["EventServer", "EventClient", "peer_uid", "protocol"]
