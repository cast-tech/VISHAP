"""Optional Claude second tier: re-reviews findings with a Claude model through the Anthropic API.

The local Ollama triage stays the first tier. This module sends the same triage prompt to
Claude and stores its verdict next to the local one (Finding.second_tier_*), so both are
visible. Requests go to Anthropic's servers: the prompt contains the finding's source
snippets, and every request is billed to the key's account.
"""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from orchestrator.prompts import build_triage_prompt
from orchestrator.triage import _parse_triage_response
from schema.models import Finding, TriageStatus

KEY_FILE = Path.home() / ".config" / "vishap" / "anthropic.env"

# USD per million input / output tokens.
MODELS = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-opus-5-5": (4.00, 20.00),
}
DEFAULT_MODEL = "claude-haiku-5-5"
EFFORTS = ["low", "medium", "high"]
MAX_TOKENS = 8000
DEFAULT_WORKERS = 4

# Server-side refusal fallback is available for these models only.
_FALLBACK_MODELS = {"claude-sonnet-5-5", "claude-opus-5-5"}
_FALLBACK_BETA = "server-side-fallback-2026-07-01"


def load_saved_key() -> str:
    if os.environ.get("ANTHROPIC_API_KEY"):
        return os.environ["ANTHROPIC_API_KEY"]
    try:
        for line in KEY_FILE.read_text().splitlines():
            if line.startswith("ANTHROPIC_API_KEY="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def save_key(key: str) -> Path:
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"ANTHROPIC_API_KEY={key.strip()}\n")
    os.chmod(KEY_FILE, 0o600)
    return KEY_FILE


@dataclass
class ReviewResult:
    reviewed: int = 0
    failed: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    errors: list[str] = field(default_factory=list)

    def cost_usd(self, model: str) -> float:
        p_in, p_out = MODELS.get(model, (0.0, 0.0))
        return (self.input_tokens * p_in + self.output_tokens * p_out) / 1e6


@dataclass
class SecondTierConfig:
    api_key: str
    model: str = DEFAULT_MODEL
    effort: str = "low"


class SecondTierAuthError(RuntimeError):
    pass


def _review_one(client, finding: Finding, model: str, effort: str):
    import anthropic

    kwargs = dict(
        model=model,
        max_tokens=MAX_TOKENS,
        output_config={"effort": effort},
        messages=[{"role": "user", "content": build_triage_prompt(finding)}],
    )
    if model in _FALLBACK_MODELS:
        resp = client.beta.messages.create(betas=[_FALLBACK_BETA], fallbacks="default", **kwargs)
    else:
        resp = client.messages.create(**kwargs)

    if resp.stop_reason == "refusal":
        status, text = TriageStatus.needs_review, "Claude declined to review this finding."
    else:
        text = "".join(b.text for b in resp.content if b.type == "text")
        if resp.stop_reason == "max_tokens" and "STATUS:" not in text.upper():
            status, text = TriageStatus.needs_review, "Claude's answer was cut off before a verdict."
        else:
            status, text = _parse_triage_response(text, finding.cwe_id)
    return status, text, resp.model, resp.usage.input_tokens, resp.usage.output_tokens


def claude_review(
    findings: list[Finding],
    api_key: str,
    model: str = DEFAULT_MODEL,
    effort: str = "low",
    workers: int = DEFAULT_WORKERS,
    progress: Optional[Callable[[str], None]] = None,
    on_done: Optional[Callable[[Finding], None]] = None,
) -> ReviewResult:
    """Sets second_tier_status/explanation/model on each finding. Raises SecondTierAuthError
    if the key is rejected, so the caller can stop instead of failing every request."""
    import anthropic

    if not api_key:
        raise SecondTierAuthError("No Anthropic API key set.")
    client = anthropic.Anthropic(api_key=api_key, max_retries=5)
    result = ReviewResult()
    total = len(findings)
    report_every = max(1, total // 50)

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(_review_one, client, f, model, effort): f for f in findings}
        for i, fut in enumerate(as_completed(futures), start=1):
            f = futures[fut]
            try:
                status, text, served_by, t_in, t_out = fut.result()
            except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as e:
                for other in futures:
                    other.cancel()
                raise SecondTierAuthError(f"Anthropic rejected the API key: {e.message}") from e
            except anthropic.NotFoundError as e:
                for other in futures:
                    other.cancel()
                raise SecondTierAuthError(f"Model {model} is not available for this key: {e.message}") from e
            except anthropic.APIError as e:
                result.failed += 1
                result.errors.append(f"{f.cwe_id} {f.sink_file}:{f.sink_line}: {e}")
                continue
            f.second_tier_status = status
            f.second_tier_explanation = text
            f.second_tier_model = served_by
            result.reviewed += 1
            result.input_tokens += t_in
            result.output_tokens += t_out
            if on_done is not None:
                on_done(f)
            if progress is not None and (i % report_every == 0 or i == total):
                progress(f"Claude reviewed {i}/{total} (spent so far: ${result.cost_usd(model):.4f})")
    return result
