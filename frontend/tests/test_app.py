"""Streamlit UI tests using AppTest with the backend HTTP calls mocked."""

from pathlib import Path
from unittest import mock

import pytest
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / "app.py")

ANALYSIS = {
    "status": "success",
    "severity": "High",
    "severity_score": 72,
    "attack_story": "SQL injection from 198.51.100.7",
    "explanation": "SQL injection from 198.51.100.7",
    "potential_impact": "Data exposure",
    "recommendations": ["Block 198.51.100.7"],
    "cves": [],
    "metrics": {"event_distribution": {"failed": 2}, "top_ips": [["198.51.100.7", 2]], "timestamps": []},
    "mitre_summary": {},
    "attack_details": [],
    "correlation_results": [{"verdict": "TRUE_POSITIVE", "confidence": 90, "events": ["a", "b"]}],
}


class Resp:
    def __init__(self, status, body=None, content=b"%PDF-1.4"):
        self.status_code = status
        self._body = body or {}
        self.content = content
        self.text = str(body)

    def json(self):
        return self._body


@pytest.fixture(autouse=True)
def env(monkeypatch):
    monkeypatch.setenv("SOC_API_KEY", "frontend-key")
    monkeypatch.setenv("API_URL", "http://backend.test/api/chat/")


def _loaded_app():
    at = AppTest.from_file(APP, default_timeout=30)
    at.session_state["report"] = {
        "severity": "High",
        "severity_score": 72,
        "attack_story": "x",
        "explanation": "x",
        "potential_impact": "x",
        "recommendations": [],
        "cves": [],
        "metrics": {},
    }
    at.session_state["full_analysis"] = ANALYSIS
    at.session_state["report_pdf_bytes"] = b"%PDF-1.4"
    at.session_state["messages"] = []
    return at


def test_chat_sends_api_key_and_full_analysis():
    with mock.patch("requests.post", return_value=Resp(200, {"answer": "Defensive answer"})) as post:
        at = _loaded_app().run()
        at.chat_input[0].set_value("What did 198.51.100.7 do?").run()

    assert not at.exception
    url = post.call_args.args[0]
    kwargs = post.call_args.kwargs
    assert url == "http://backend.test/api/chat/ask"
    assert kwargs["headers"] == {"X-API-Key": "frontend-key"}
    assert kwargs["timeout"] > 0
    # correlation results reach the chat context, overlaid by the display report
    assert kwargs["json"]["report"]["correlation_results"] == ANALYSIS["correlation_results"]
    assert kwargs["json"]["report"]["severity_score"] == 72
    assert any("Defensive answer" in m.value for m in at.markdown)


def test_chat_shows_backend_error_detail():
    with mock.patch("requests.post", return_value=Resp(429, {"detail": "Rate limit exceeded. Try again in a minute."})):
        at = _loaded_app().run()
        at.chat_input[0].set_value("status?").run()

    assert not at.exception
    assert any("Rate limit exceeded" in m.value for m in at.markdown)


def test_chat_handles_backend_unreachable():
    import requests

    with mock.patch("requests.post", side_effect=requests.ConnectionError("down")):
        at = _loaded_app().run()
        at.chat_input[0].set_value("status?").run()

    assert not at.exception
    assert any("Could not reach the backend" in m.value for m in at.markdown)


def test_pdf_request_sends_api_key():
    with mock.patch("requests.post", return_value=Resp(200)) as post:
        at = _loaded_app()
        at.session_state["report_pdf_bytes"] = None
        at.run()

    assert not at.exception
    assert post.call_args.args[0] == "http://backend.test/api/chat/report/pdf"
    assert post.call_args.kwargs["headers"] == {"X-API-Key": "frontend-key"}
