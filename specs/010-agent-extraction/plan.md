# Plan 010: Agent report ingestion and TTP extraction

## Approach
1. `forge/agent/report.py`: file and `https` fetch (`urllib`/`http.client`, no new dependency) with address checks on every hop (connect to the checked IP, SNI and `Host` from the name), `Content-Type` check before the body, streamed read capped at 200 KB + 1, HTML-to-text with `html.parser`, normalization (D-20).
2. `forge/agent/model.py`: `ModelClient` protocol (`extract(system, user, schema, model, max_tokens) -> ModelResult`), `AnthropicClient` on the official `anthropic` Python SDK (`client.beta.messages.create` with `betas=["server-side-fallback-2026-07-01"]`, `fallbacks="default"`, `output_config={"format": {"type": "json_schema", "schema": ...}}`; token counting with `client.messages.count_tokens`), and `CassetteClient` (replay; record only with `--record`). The `anthropic` dependency is added to `uv.lock`, pinned.
3. `forge/agent/extract.py`: prompt assembly with delimiters (AC-5), stop-reason handling (AC-6, AC-7), mechanical checks (AC-8, AC-9), output and trace (AC-10, AC-12).
4. `agent/prompts/extract_v1.md`, `agent/schemas/extraction.schema.json` (§6.3 plus `dropped`, `model`, `prompt_version`), `agent/prices.json`.
5. `forge agent extract` in `forge/cli.py`.

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `forge/agent/report.py` | New | Ingestion, HTML stripping, normalization |
| `forge/agent/model.py` | New | `ModelClient`, Anthropic and cassette clients |
| `forge/agent/extract.py` | New | Prompt, call, checks, output, trace |
| `agent/prompts/extract_v1.md`, `agent/schemas/extraction.schema.json`, `agent/prices.json` | New | Versioned prompt, schema, price table |
| `tests/agent/fixtures/` | New | Fictional test reports and cassettes (not under `agent/eval/`, D-11) |
| `pyproject.toml`, `uv.lock` | Changed | `anthropic` dependency |
| `tests/unit/test_agent_report.py`, `test_agent_extract.py` | New | AC-1–AC-14 |

## Test approach
| Acceptance criterion | Test type | Location |
|---|---|---|
| AC-1–AC-3 | Unit, local HTTP server for URL cases | `test_agent_report.py` |
| AC-4–AC-7, AC-11 | Unit with a stub `ModelClient` asserting the request shape | `test_agent_extract.py` |
| AC-8–AC-10, AC-14 | Cassette replay on the fictional reports | `test_agent_extract.py` |
| AC-12 | Trace record schema and absence of secrets | `test_agent_extract.py` |
| AC-13 | Missing cassette fails; no network in CI | `test_agent_extract.py`, `test.yml` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| Safety classifiers decline security reports | Server-side fallback (D-19); refusals recorded and measured in spec 013 |
| Quote check too strict (layout, hyphenation) | NFKC, quote and dash mapping, whitespace collapse; dropped behaviors are logged, so the eval shows the loss |
| Quote check too loose (short generic quotes) | 15-character minimum |
| SSRF to internal or metadata addresses | Address check on every hop, connect to the checked IP (no re-resolution) |
| A hostile page exploits the HTML parser | Standard-library parser only, 200 KB cap, no script execution, text-only output |
| SDK or API drift | Pinned SDK version; request shape asserted in unit tests; recording is a manual step |
