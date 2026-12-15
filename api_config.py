import json
import os
import tempfile
from pathlib import Path


API_KEY_ENVIRONMENTS = {
    "virustotal": "VIRUSTOTAL_API_KEY",
    "google_safe_browsing": "GOOGLE_SAFE_BROWSING_API_KEY",
}
CONFIG_PATH = Path.home() / ".safe_download_advisor.json"


def _read_saved_keys():
    try:
        with CONFIG_PATH.open(encoding="utf-8") as file:
            keys = json.load(file)
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError as error:
        raise RuntimeError("Saved API key file is invalid: {}".format(CONFIG_PATH)) from error

    if not isinstance(keys, dict) or any(
        provider not in API_KEY_ENVIRONMENTS or not isinstance(key, str)
        for provider, key in keys.items()
    ):
        raise RuntimeError("Saved API key file has an invalid format: {}".format(CONFIG_PATH))
    return keys


def _save_keys(keys):
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=CONFIG_PATH.parent, delete=False) as file:
            temp_path = Path(file.name)
            json.dump(keys, file)
            file.flush()
            os.fsync(file.fileno())

        if os.name != "nt":
            os.chmod(temp_path, 0o600)
        os.replace(temp_path, CONFIG_PATH)
    except OSError as error:
        if temp_path is not None:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass
        raise RuntimeError("Could not save API keys to {}: {}".format(CONFIG_PATH, error)) from error


def get_api_key(provider):
    """Get a key from the environment or saved settings."""
    env_name = API_KEY_ENVIRONMENTS.get(provider)
    if env_name is None:
        raise ValueError("Unsupported API provider: {}".format(provider))
    return os.environ.get(env_name) or _read_saved_keys().get(provider)


def set_api_key(provider, api_key):
    """Save a key locally and make it available in this process."""
    env_name = API_KEY_ENVIRONMENTS.get(provider)
    if env_name is None:
        raise ValueError("Unsupported API provider: {}".format(provider))
    if not api_key or not api_key.strip():
        raise ValueError("API key cannot be empty.")
    saved_keys = _read_saved_keys()
    saved_keys[provider] = api_key.strip()
    _save_keys(saved_keys)
    os.environ[env_name] = api_key.strip()


def clear_api_key(provider):
    """Remove a key from the environment and saved settings."""
    env_name = API_KEY_ENVIRONMENTS.get(provider)
    if env_name is None:
        raise ValueError("Unsupported API provider: {}".format(provider))
    os.environ.pop(env_name, None)
    saved_keys = _read_saved_keys()
    if saved_keys.pop(provider, None) is not None:
        _save_keys(saved_keys)


def api_key_is_set(provider):
    return bool(get_api_key(provider))
