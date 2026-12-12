# Change history

## 2026.12.045

- Code, comments, log messages and tests in English (identifiers included). Config keys, payload fields, finding keys and the state file format are unchanged; an existing state file loads as before.
- A few message fragments are now English: address notes `(no PTR)` and `PTR mismatch`, the VPN finding `(process, user=…, from …)` and tunnel labels, `(unknown tool)` in the AI session report, and the files written by the automatic response (backup suffix `.before-lock-`, undo script `unlock-<account>-*.sh`, lock marker). Sentinel renders findings in the UI language.
- `sentinel_agent_init.py` picks the prompt language from `$LANG` when `--lang` is not given.
- SECURITY.md rewritten in English and brought in line with the current checks and severity model.
