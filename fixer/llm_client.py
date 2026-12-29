from __future__ import annotations

import requests

class OllamaClient:
    def __init__(self, host: str, model: str):
        self.host = host.rstrip("/")
        self.model = model

    def generate(
        self,
        prompt: str,
        *,
        num_ctx: int,
        temperature: float,
        timeout: int = 300,
        num_predict: int | None = None,
    ) -> str:
        options: dict[str, float | int] = {"num_ctx": num_ctx, "temperature": temperature}
        if num_predict is not None:
            options["num_predict"] = num_predict
        resp = requests.post(
            f"{self.host}/api/generate",
            json={
                "model": self.model,
                "prompt": prompt,
                "stream": False,
                "options": options,
            },
            timeout=timeout,
        )
        resp.raise_for_status()
        return resp.json()["response"]

class OpenAIChatClient:

    def __init__(self, base_url: str, model: str):
        self.base_url = base_url.rstrip("/")
        self.model = model

    def generate(
        self,
        prompt: str,
        *,
        num_ctx: int,
        temperature: float,
        timeout: int = 300,
        num_predict: int | None = None,
    ) -> str:
        payload: dict = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": temperature,
        }
        if num_predict is not None:
            payload["max_tokens"] = num_predict
        resp = requests.post(
            f"{self.base_url}/v1/chat/completions",
            headers={"Content-Type": "application/json"},
            json=payload,
            timeout=timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"]
