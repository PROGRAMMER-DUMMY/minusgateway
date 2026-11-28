# minusgateway

Unified OpenAI-compatible multi-key pooling gateway for borrowed API keys across Google Gemini, NVIDIA NIM, and any extra OpenAI-compatible providers.

## Features

- No tier system or virtual pools: fetches and exposes the entire live `/models` catalog from every configured provider so clients can select any model directly.
- Single OpenAI-compatible endpoint (`http://127.0.0.1:8000/v1`) and single `GATEWAY_API_KEY` for LangChain (`ChatOpenAI`), LangGraph, OpenAI SDK, or any OpenAI-compatible tool.
- Direct `.env` comma-separated key loading (`GEMINI_API_KEYS`, `NVIDIA_API_KEY`, `NVIDIA_API_KEYS`, `GROQ_API_KEYS`, `OPENROUTER_API_KEYS`, `CEREBRAS_API_KEYS`, `EXTRA_OPENAI_PROVIDERS`) with automatic deduplication and optional `group|key` bucket tagging.
- SQLite-backed sliding-window RPM/TPM + Pacific-Time RPD ledger with headroom-first selection and concurrent in-flight spread across all keys for the selected model's provider.
- Automatic pre-headers failover on `429` / `5xx` / `401` / `403` for both standard and `stream=True` SSE requests.
- Fail-open Langfuse v5 tracing.

## Quick Start

Inspect parsed `.env` keys:

```bash
python -m minusgateway status
```

Inspect the entire live model catalog:

```bash
python -m minusgateway models
```

Run a non-destructive live `/models` check across every key:

```bash
python -m minusgateway probe
```

Start the gateway:

```bash
python -m minusgateway serve
```

## Using with LangChain

Select any model from `/v1/models` directly (for example `models/gemini-3.5-flash-lite`, `gemini-4-hydrogen`, `nvidia/nemotron-3.5-lightning-30b-a3b`, or `moonshotai/kimi-k3.1-pro`):

```python
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    model="models/gemini-3.5-flash-lite",
    base_url="http://127.0.0.1:8000/v1",
    api_key="mgw-minusgateway-local",
)
print(llm.invoke("Hello!").content)
```

## API Endpoints

- `GET /health`
- `GET /v1/models` (supports `?refresh=true`)
- `GET /v1/quotas`
- `POST /v1/chat/completions`
- `POST /v1/embeddings`
