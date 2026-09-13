"""M1 -- interceptor: notice devices early, and hold the kernel-level gate."""

from .authorization import (
    Authorizer,
    AuthorizationError,
    connected_devices,
    is_authorized,
    require_root,
    root_hubs,
    unlock_all,
)
from .monitor import DeviceMonitor, basic_device

__all__ = [
    "Authorizer", "AuthorizationError", "connected_devices", "is_authorized",
    "require_root", "root_hubs", "unlock_all",
    "DeviceMonitor", "basic_device",
]
