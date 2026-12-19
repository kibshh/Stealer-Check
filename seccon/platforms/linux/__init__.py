"""Linux adapters: shared behaviour in base.py, one module per distribution family.
To support a new family, add a module with a LinuxPlatform subclass and list it
in DISTROS (seccon/platforms/__init__.py picks it by os-release ID / ID_LIKE)."""
from .arch import ArchPlatform
from .base import LinuxPlatform
from .debian import DebianPlatform
from .fedora import FedoraPlatform
from .opensuse import OpenSUSEPlatform

DISTROS: list[type[LinuxPlatform]] = [DebianPlatform, FedoraPlatform, OpenSUSEPlatform, ArchPlatform]

__all__ = ["DISTROS", "LinuxPlatform", "DebianPlatform", "FedoraPlatform", "OpenSUSEPlatform", "ArchPlatform"]
