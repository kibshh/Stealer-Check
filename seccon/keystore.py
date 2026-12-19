"""The HIBP API key is kept in the OS keyring (Secret Service such as GNOME Keyring or KWallet / Windows
Credential Manager / macOS Keychain), never in a file and never in the repo.
SECCON_HIBP_API_KEY in the environment overrides it."""
from __future__ import annotations

import os

SERVICE = "seccon"
HIBP_KEY_NAME = "hibp_api_key"
ENV_VAR = "SECCON_HIBP_API_KEY"


def get_hibp_key() -> tuple[str | None, str]:
    """Returns (key, where_it_came_from)."""
    env = os.environ.get(ENV_VAR, "").strip()
    if env:
        return env, "environment variable"
    try:
        import keyring

        value = keyring.get_password(SERVICE, HIBP_KEY_NAME)
        if value:
            return value, "OS keyring"
    except Exception:
        pass
    return None, "not set"


def set_hibp_key(value: str) -> str | None:
    """Returns an error message, or None on success."""
    try:
        import keyring

        keyring.set_password(SERVICE, HIBP_KEY_NAME, value.strip())
        return None
    except Exception as exc:  # no keyring backend available
        return (
            f"Could not store the key in the OS keyring ({exc.__class__.__name__}). "
            f"Set the environment variable {ENV_VAR} instead."
        )


def delete_hibp_key() -> None:
    try:
        import keyring

        keyring.delete_password(SERVICE, HIBP_KEY_NAME)
    except Exception:
        pass
