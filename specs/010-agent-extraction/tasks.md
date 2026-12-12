# Tasks 010: Agent report ingestion and TTP extraction

- [x] T1: Ingestion, HTML stripping, normalization and caps; tests (AC-1–AC-3, AC-14 ingestion rows)
- [x] T2: `ModelClient`, cassette client and Anthropic client; pinned SDK; request-shape tests (AC-4–AC-7, AC-13)
- [x] T3: Mechanical checks, `detectable_with_current_sources`, output schema (AC-8–AC-10)
- [x] T4: Budget pre-check and trace record (AC-11, AC-12)
- [ ] T5 (partial: fictional report, refusal and fallback shapes done; real recorded kept-behavior and `max_tokens` cassettes still needed from the maintainer): Fictional test reports and cassettes under `tests/agent/fixtures/`; the full AC-14 table. The kept-behavior and `max_tokens` cassettes are recorded from the real API (needs a key in the maintainer's environment) before Done; only refusal and fallback shapes may be hand-written, and are marked
- [x] T6: `forge agent extract` command and README section
