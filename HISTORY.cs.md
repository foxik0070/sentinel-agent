# Historie změn

## 2026.12.045

- Kód, komentáře, hlášky v logu a testy v angličtině (včetně identifikátorů). Klíče configu, pole payloadu, klíče nálezů ani formát stavového souboru se nemění; stávající stavový soubor se načte jako dřív.
- Několik částí zpráv je nově anglicky: poznámky k adrese `(no PTR)` a `PTR mismatch`, nález VPN `(process, user=…, from …)` a označení tunelů, `(unknown tool)` v hlášení AI sezení a soubory zapisované automatickou reakcí (přípona zálohy `.before-lock-`, skript pro vrácení `unlock-<účet>-*.sh`, značka zámku). Sentinel nálezy v UI zobrazuje v jazyce uživatele.
- `sentinel_agent_init.py` bez `--lang` volí jazyk otázek podle `$LANG`.
- SECURITY.md přepsán do angličtiny a srovnán s aktuálními kontrolami a modelem závažnosti.
