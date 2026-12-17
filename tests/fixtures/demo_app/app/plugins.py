import importlib

PARSERS = {
    "xml": "lxml.etree",
    "json": "json",
}


def load_parser(kind: str):
    module_name = PARSERS.get(kind)
    if module_name is None:
        return None
    return importlib.import_module(module_name)
