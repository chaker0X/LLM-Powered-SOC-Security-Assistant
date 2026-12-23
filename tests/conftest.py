"""Make every test independent of the developer's machine and of the network:
no local LLM (Ollama port blocked),
no real .env file, no API key or provider override from the shell, and no connection to
anything but this machine (so a test can never reach Groq or consume API quota)."""

import socket

import pytest

from soc_assistant import config
from soc_assistant.llm.client import LEDGER
from soc_assistant.llm.pacing import reset_pacers

LLM_ENV = ["LLM_PROVIDER", "LLM_TIMEOUT_S", "GROQ_API_KEY", "GROQ_MODEL", "GROQ_BASE_URL", "GROQ_TIMEOUT_S",
           "LLM_API_KEY", "LLM_API_BASE_URL", "LLM_API_MODEL", "OLLAMA_BASE_URL", "OLLAMA_MODEL",
           "BACKUP_API_URL", "BACKUP_API_MODEL", "BACKUP_API_KEY"]
LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost"}
OLLAMA_PORT = 11434


@pytest.fixture(autouse=True)
def no_real_secrets(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "ENV_FILE", tmp_path / "no-such.env")
    for name in LLM_ENV:
        monkeypatch.delenv(name, raising=False)
    LEDGER.reset()
    reset_pacers()
    yield
    LEDGER.reset()
    reset_pacers()


@pytest.fixture(autouse=True)
def no_external_network(monkeypatch):
    real_connect = socket.socket.connect

    def guarded(self, address):
        host = address[0] if isinstance(address, tuple) else None
        if host is not None and host not in LOCAL_HOSTS:
            raise ConnectionRefusedError(f"tests must not reach the network (tried {host})")
        if isinstance(address, tuple) and len(address) > 1 and address[1] == OLLAMA_PORT:
            raise ConnectionRefusedError("tests must not reach the local LLM service (Ollama)")
        return real_connect(self, address)
    monkeypatch.setattr(socket.socket, "connect", guarded)
