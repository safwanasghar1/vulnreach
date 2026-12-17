import requests


class Notifier:
    def __init__(self, url: str):
        self.url = url
        self.session = requests.Session()

    def send(self, payload: dict) -> None:
        self.session.post(self.url, json=payload, timeout=5)
