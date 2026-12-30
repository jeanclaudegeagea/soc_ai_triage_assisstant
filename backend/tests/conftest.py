import os
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

# Must be set before backend modules are imported.
os.environ.setdefault("GROQ_API_KEY", "test-dummy-key")
os.environ["MAX_LOG_CHARS"] = "50000"
os.environ["MAX_QUESTION_CHARS"] = "500"

from langchain_core.messages import AIMessage  # noqa: E402
from langchain_core.runnables import RunnableLambda  # noqa: E402


class FakeLLM:
    """
    Stand-in for ChatGroq that records prompts and returns scripted text.

    `responder(prompt_text) -> str` decides the reply; the default returns a
    JSON TRUE_POSITIVE verdict so correlation parsing has something valid.
    """

    DEFAULT = (
        '{"verdict": "TRUE_POSITIVE", "confidence": 80, "reasoning": "test", '
        '"attack_campaign": "test", "recommendations": ["Block source"]}'
    )

    def __init__(self, responder=None):
        self.prompts = []
        self.responder = responder or (lambda prompt: self.DEFAULT)
        self.runnable = RunnableLambda(self._call)

    def _call(self, prompt_value):
        text = prompt_value.to_string() if hasattr(prompt_value, "to_string") else str(prompt_value)
        self.prompts.append(text)
        return AIMessage(content=self.responder(text))


@pytest.fixture
def fake_llm():
    return FakeLLM()


@pytest.fixture
def make_orchestrator():
    from services.orchestrator import SOCOrchestrator

    def _make(llm=None):
        llm = llm or FakeLLM()
        return SOCOrchestrator(llm.runnable), llm

    return _make


@pytest.fixture
def client(monkeypatch):
    from fastapi.testclient import TestClient
    import app as app_module
    import security
    import services.llm as llm_module
    from routers import chat
    from services.orchestrator import SOCOrchestrator

    llm = FakeLLM(lambda prompt: "Defensive answer. " + FakeLLM.DEFAULT)
    monkeypatch.setenv("SOC_API_KEY", "secret-key")
    monkeypatch.setattr(chat, "orchestrator", SOCOrchestrator(llm.runnable))
    monkeypatch.setattr(llm_module, "llm", llm.runnable)
    for limiter in (security.analyze_rate_limit, security.ask_rate_limit, security.pdf_rate_limit):
        limiter.reset()

    test_client = TestClient(app_module.app)
    test_client.fake_llm = llm
    return test_client


AUTH = {"X-API-Key": "secret-key"}
