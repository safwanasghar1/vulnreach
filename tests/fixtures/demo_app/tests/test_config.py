from pygments import highlight
from pygments.formatters import TerminalFormatter
from pygments.lexers import YamlLexer

from app.config import load_defaults


def _show(text: str) -> str:
    return highlight(text, YamlLexer(), TerminalFormatter())


def test_defaults(tmp_path):
    p = tmp_path / "defaults.yaml"
    p.write_text("a: 1")
    print(_show(p.read_text()))
    assert load_defaults(str(p)) == {"a": 1}
