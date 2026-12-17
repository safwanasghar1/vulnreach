from jinja2 import Environment

_env = Environment(autoescape=True)


def render_report(cfg: dict) -> str:
    return _env.from_string("<h1>{{ cfg.title }}</h1>").render(cfg=cfg)
