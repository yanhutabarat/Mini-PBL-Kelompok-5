import sys


STATUS_COLORS = {
    "SAFE": "\033[92m",
    "CLEAN": "\033[92m",
    "LOW": "\033[92m",
    "MEDIUM": "\033[93m",
    "WARNING": "\033[91m",
    "HIGH": "\033[91m",
    "CRITICAL": "\033[91m",
}
RESET = "\033[0m"


def format_status(status):
    color = STATUS_COLORS.get(status)
    if color is None or not sys.stdout.isatty():
        return status
    return "{}{}{}".format(color, status, RESET)
