import yaml as y
from yaml import safe_load


def load_config(text: str) -> dict:
    # BUG: full_load deserialises arbitrary Python objects on PyYAML < 5.4
    return _parse(text)


def _parse(text: str) -> dict:
    return y.full_load(text)


def load_defaults(path: str) -> dict:
    with open(path) as fh:
        return safe_load(fh)
