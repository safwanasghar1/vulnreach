from flask import Flask, request

from app import load_config
from app.notify import Notifier
from app.render import render_report
from app.plugins import load_parser

app = Flask(__name__)
notifier = Notifier("https://hooks.example.com/ci")


@app.route("/config", methods=["POST"])
def upload_config():
    cfg = load_config(request.data.decode())
    notifier.send({"event": "config", "keys": list(cfg)})
    return render_report(cfg)


@app.route("/parse/<kind>", methods=["POST"])
def parse(kind: str):
    parser = load_parser(kind)
    return {"ok": parser is not None}


if __name__ == "__main__":
    app.run(debug=True)
