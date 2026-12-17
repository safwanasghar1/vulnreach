"""Rebuild the trimmed offline OSV fixture DB used by the tests from PyPI's JSON API.

Records are simplified (single range `introduced: 0 -> fixed`, details truncated) and only
include the advisories the tests reason about. Run: python tests/fixtures/osv/build_fixture_db.py
"""
import json
import urllib.request
from pathlib import Path

WANTED = {
    ("pyyaml", "5.3.1"): ["GHSA-8q59-q68h-6hv4"],
    ("jinja2", "2.10"): ["GHSA-462w-v97r-4m45", "GHSA-g3rq-g295-4j3m"],
    ("requests", "2.25.1"): ["GHSA-j8r2-6x86-q33q"],
    ("urllib3", "1.26.4"): ["GHSA-v845-jxx5-vc9f"],
    ("idna", "2.10"): ["GHSA-jjg7-2v4v-x38h"],
    ("werkzeug", "2.3.7"): ["GHSA-hrfv-mqp8-q5rw"],
    ("pillow", "9.0.0"): ["GHSA-3f63-hfp8-52jq"],
    ("lxml", "4.6.3"): ["GHSA-wrxv-2j5q-m38w"],
    ("babel", "2.9.0"): ["GHSA-h4m5-qpfp-3mpv"],
    ("gunicorn", "20.1.0"): ["GHSA-w3h3-4rj7-4ph4"],
    ("pygments", "2.7.3"): ["GHSA-pq64-v7f5-gqh8"],
}
# only vectors we are sure of; the rest stay unscored in the fixture
VECTORS = {"GHSA-8q59-q68h-6hv4": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}

out = Path(__file__).parent
for (name, version), ids in WANTED.items():
    data = json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json"))
    for v in data["vulnerabilities"]:
        if v["id"] not in ids:
            continue
        rec = {
            "schema_version": "1.6.0",
            "id": v["id"],
            "aliases": v["aliases"],
            "summary": (v.get("summary") or "").strip() or None,
            "details": (v.get("details") or "")[:600],
            "affected": [{
                "package": {"ecosystem": "PyPI", "name": name},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, *[{"fixed": f} for f in v["fixed_in"]]]}],
            }],
            "references": [{"type": "ADVISORY", "url": v["link"]}],
        }
        if v["id"] in VECTORS:
            rec["severity"] = [{"type": "CVSS_V3", "score": VECTORS[v["id"]]}]
        (out / f"{v['id']}.json").write_text(json.dumps(rec, indent=2) + "\n")
        print("wrote", v["id"])
