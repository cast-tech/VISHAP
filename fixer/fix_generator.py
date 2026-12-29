from __future__ import annotations

import re

from fixer.llm_client import OllamaClient
from orchestrator.prompts import build_fix_prompt
from schema.models import Finding, FixSuggestion

_DIFF_RE = re.compile(r"DIFF:\s*\n(.*?)\nEXPLANATION:", re.DOTALL | re.IGNORECASE)
_EXPLANATION_RE = re.compile(r"EXPLANATION:\s*(.*)", re.DOTALL | re.IGNORECASE)

def _parse_fix_response(response: str) -> tuple[str, str]:
    diff_match = _DIFF_RE.search(response)
    explanation_match = _EXPLANATION_RE.search(response)

    diff = diff_match.group(1).strip() if diff_match else response.strip()
    explanation = explanation_match.group(1).strip() if explanation_match else ""
    return diff, explanation

class FixGenerator:
    def __init__(self, llm: OllamaClient, num_ctx: int = 8192, temperature: float = 0.2):
        self.llm = llm
        self.num_ctx = num_ctx
        self.temperature = temperature

    def generate_fix(self, finding: Finding) -> FixSuggestion:
        prompt = build_fix_prompt(finding)
        response = self.llm.generate(prompt, num_ctx=self.num_ctx, temperature=self.temperature)
        diff, explanation = _parse_fix_response(response)
        return FixSuggestion(diff=diff, explanation=explanation, model_name=self.llm.model)
