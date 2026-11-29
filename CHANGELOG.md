# Changelog

Newest first. These entries come from this repository's own commit history, collected on 2026-11-29 so the repo can be picked up without the original context. Add new entries at the top as work lands.

## Unreleased
- BREAKING: `CircuitBreaker.check` no longer accepts a bare `human_approved=True` for sensitive tools. Pass `args=...` and `approval=approval_token(tool, args)`; the approval is bound to that tool and those arguments. demo.py updated.
- est_tokens must be a non-negative number (negative, NaN and non-numbers rejected); Arabic injection patterns (diacritics stripped); "developer mode" pattern narrowed; Luhn check for card numbers; Egyptian phone formats; no logging.basicConfig at import.

## 2026-09-28
- Fix CI: add pytest.ini so tests can import llm_guard
- Add smuggling detection, security logging, pytest suite, CI, README
- Initial commit: LLM Security Guard (CLLMSP mini project)

