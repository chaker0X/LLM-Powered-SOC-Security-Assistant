"""Load the local retrieval configuration and the fixed Groq generation profile."""

from __future__ import annotations

import copy
import os
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = PROJECT_ROOT / "config.yaml"
ENV_FILE = PROJECT_ROOT / ".env"      # secrets such as GROQ_API_KEY; git-ignored, never committed

PROVIDERS = ("groq",)
BACKUP = "backup"                     # optional second company, used only when Groq cannot answer
CLOUD_PROVIDERS = frozenset((*PROVIDERS, BACKUP))
PROVIDER_LABELS = {"groq": "Groq", BACKUP: "Backup"}
GROQ_MODEL = "openai/gpt-oss-120b"
GROQ_FALLBACK_MODELS = ("openai/gpt-oss-20b",)     # same key, but Groq counts its limits separately
GROQ_URL = "https://api.groq.com/openai/v1"
ENV_OVERRIDES = {"LLM_TIMEOUT_S": ("timeout_s",), "GROQ_TIMEOUT_S": ("groq", "timeout_s")}
_NUMERIC = {("timeout_s",), ("groq", "timeout_s")}


class ConfigError(ValueError):
    """The LLM configuration is invalid. The message never contains a secret."""


def load_env(path: Path | None = None) -> None:
    """Copy KEY=VALUE lines of the .env file into os.environ (a variable that is already
    set wins). Values are never printed or logged. A missing file is fine.
    This is a dependency-free equivalent of python-dotenv's `load_dotenv(override=False)`."""
    path = ENV_FILE if path is None else path
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip().removeprefix("export ").strip(), value.strip().strip("\"'")
        if key and value:
            os.environ.setdefault(key, value)


@lru_cache(maxsize=None)
def load_config(path: str | Path = DEFAULT_CONFIG) -> dict[str, Any]:
    """The committed config.yaml, as written (no environment overrides)."""
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def llm_config(base: Mapping[str, Any] | None = None, env: Mapping[str, str] | None = None,
               validate: bool = True) -> dict[str, Any]:
    """The `llm` section with environment overrides applied, validated. Not cached, so a
    changed .env or environment is seen on the next call (Streamlit reruns, tests)."""
    if env is None:
        load_env(ENV_FILE)
        env = os.environ
    cfg = copy.deepcopy(dict(base if base is not None else load_config()["llm"]))
    for name, path in ENV_OVERRIDES.items():
        value = (env.get(name) or "").strip()
        if not value:
            continue
        node = cfg
        for key in path[:-1]:
            node = node.setdefault(key, {})
        if path in _NUMERIC:
            try:
                node[path[-1]] = float(value)
            except ValueError:
                raise ConfigError(f"{name} must be a number of seconds") from None
        else:
            node[path[-1]] = value
    url, model = (env.get("BACKUP_API_URL") or "").strip(), (env.get("BACKUP_API_MODEL") or "").strip()
    if url and model and (env.get("BACKUP_API_KEY") or "").strip():
        cfg[BACKUP] = {**{k: cfg["groq"][k] for k in ("max_completion_tokens", "max_prompt_tokens", "context_tokens")},
                       "base_url": url, "model": model, "api_key_env": "BACKUP_API_KEY"}
    if validate:
        validate_llm_config(cfg)
    return cfg


def validate_llm_config(cfg: Mapping[str, Any]) -> None:
    """Raise ConfigError on a setting that would fail later in a confusing way."""
    provider = cfg.get("provider")
    if provider not in PROVIDERS:
        raise ConfigError(f"Unknown LLM provider {provider!r}: use one of {', '.join(PROVIDERS)} "
                          "(llm.provider in config.yaml or LLM_PROVIDER).")
    if not 0 <= float(cfg.get("temperature", 0)) <= 2:
        raise ConfigError("llm.temperature must be between 0 and 2")
    if float(cfg.get("timeout_s", 0)) <= 0:
        raise ConfigError("llm.timeout_s must be positive")
    section = cfg.get(provider)
    if not isinstance(section, Mapping) or not section.get("model") or not section.get("base_url"):
        raise ConfigError(f"llm.{provider} needs a base_url and a model in config.yaml")
    if section["model"] != GROQ_MODEL or section["base_url"] != GROQ_URL or section.get("api_key_env") != "GROQ_API_KEY":
        raise ConfigError("Only Groq openai/gpt-oss-120b is supported.")
    if not set(section.get("fallback_models") or ()) <= set(GROQ_FALLBACK_MODELS):
        raise ConfigError(f"llm.groq.fallback_models accepts only {', '.join(GROQ_FALLBACK_MODELS)}")
    if backup := cfg.get(BACKUP):
        host = urlsplit(backup["base_url"])
        if host.scheme != "https" or not host.hostname or host.username:
            raise ConfigError("BACKUP_API_URL must be an https address")
        if host.hostname == "groq.com" or host.hostname.endswith(".groq.com"):
            raise ConfigError("BACKUP_API_URL must be another provider: Groq limits an organisation, and a second Groq "
                              "account would only get around that limit")
    if provider == "groq":
        for key in ("max_completion_tokens", "max_prompt_tokens", "context_tokens"):
            if key in section and int(section[key]) <= 0:
                raise ConfigError(f"llm.groq.{key} must be positive")
        effort = model_profile(section, section["model"]).get("reasoning_effort")
        allowed = reasoning_efforts(section["model"])
        if effort is not None and allowed and effort not in allowed:
            raise ConfigError(f"reasoning_effort {effort!r} is not accepted by {section['model']} "
                              f"(allowed: {', '.join(allowed)})")


def reasoning_efforts(model: str) -> tuple[str, ...]:
    """reasoning_effort values Groq accepts, per model family (Groq docs, 2026-12)."""
    if model.startswith("openai/gpt-oss"):
        return ("low", "medium", "high")
    return ()


def model_profile(section: Mapping[str, Any], model: str) -> dict[str, Any]:
    """Per-model settings of a cloud provider (`model_profiles` in config.yaml)."""
    return dict((section.get("model_profiles") or {}).get(model) or {})


def api_key_for(cfg: Mapping[str, Any], provider: str) -> str | None:
    """The key of ONE provider, read from its own variable only (GROQ_API_KEY for groq,
    LLM_API_KEY for api), so a key is never sent to another provider's server."""
    if provider not in CLOUD_PROVIDERS:
        return None
    load_env(ENV_FILE)
    return (os.environ.get(cfg[provider]["api_key_env"]) or "").strip() or None


def provider_status(cfg: Mapping[str, Any], provider: str | None = None) -> dict[str, Any]:
    """What the sidebar shows: provider, model, local or cloud, and whether it is usable."""
    provider = provider or cfg["provider"]
    section = cfg.get(provider) or {}
    cloud = provider in CLOUD_PROVIDERS
    problems = []
    if cloud and not api_key_for(cfg, provider):
        problems.append(f"no API key: set {section.get('api_key_env')} in .env")
    return {"provider": provider, "label": PROVIDER_LABELS.get(provider, provider),
            "model": section.get("model"), "cloud": cloud, "ready": not problems, "problems": problems}
