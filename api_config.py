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
        with CONFIG_PATH.open("r", encoding="utf-8") as config_file:
            keys = json.load(config_file)
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError as error:
        raise RuntimeError(
            "Saved API key file is invalid: {}".format(CONFIG_PATH)
        ) from error

    if not isinstance(keys, dict) or any(
        provider not in API_KEY_ENVIRONMENTS or not isinstance(key, str)
        for provider, key in keys.items()
    ):
        raise RuntimeError(
            "Saved API key file has an invalid format: {}".format(CONFIG_PATH)
        )
    return keys


def _save_keys(keys):
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=str(CONFIG_PATH.parent),
            delete=False,
        ) as config_file:
            temporary_path = Path(config_file.name)
            json.dump(keys, config_file)
            config_file.flush()
            os.fsync(config_file.fileno())

        if os.name != "nt":
            os.chmod(str(temporary_path), 0o600)
        os.replace(str(temporary_path), str(CONFIG_PATH))
    except OSError as error:
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
        raise RuntimeError(
            "Could not save API keys to {}: {}".format(CONFIG_PATH, error)
        ) from error


def get_api_key(provider):
    """Return the environment or saved key, or None when it is not configured."""
    if provider not in API_KEY_ENVIRONMENTS:
        raise ValueError("Unsupported API provider: {}".format(provider))
    environment_key = os.environ.get(API_KEY_ENVIRONMENTS[provider])
    if environment_key:
        return environment_key
    return _read_saved_keys().get(provider)


def set_api_key(provider, api_key):
    """Save an API key locally and make it available in this process."""
    if provider not in API_KEY_ENVIRONMENTS:
        raise ValueError("Unsupported API provider: {}".format(provider))
    if not api_key or not api_key.strip():
        raise ValueError("API key cannot be empty.")
    saved_keys = _read_saved_keys()
    saved_keys[provider] = api_key.strip()
    _save_keys(saved_keys)
    os.environ[API_KEY_ENVIRONMENTS[provider]] = api_key.strip()


def clear_api_key(provider):
    """Remove a key from the process environment and local config file."""
    if provider not in API_KEY_ENVIRONMENTS:
        raise ValueError("Unsupported API provider: {}".format(provider))
    os.environ.pop(API_KEY_ENVIRONMENTS[provider], None)
    saved_keys = _read_saved_keys()
    if provider in saved_keys:
        del saved_keys[provider]
        _save_keys(saved_keys)


def api_key_is_set(provider):
    return bool(get_api_key(provider))
