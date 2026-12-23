# ADR 002 (D2) — Exact UTF-8 byte-keyed tokens and `[\TYPE_NN]` bracket escaping

- **Status:** Accepted
- **Context:** Adversarial or pasted text can already contain literal placeholder strings such as `[SSN_01]` or `[\PER_02]`. Naive string substitution either collides with vault entries or fails byte-exact restoration over NFC/NFD Unicode diacritics and OCR line wraps.
- **Decision:** Escape every pre-existing literal matching `\[(\\*)(PER|SSN|CLM|DOB|PHN|EMAIL|ADDR|BANK|MED)_([0-9]{2,})\]` by inserting one backslash immediately after `[` before inserting vault placeholders. Key vault assignments by `(entity_class, exact_utf8_bytes)` in first-seen byte order so identical surface mentions share `[TYPE_NN]` while surface variants keep distinct tokens and `restore_outbound(mask(raw)) == raw` holds for all UTF-8 byte sequences. Unknown or truncated outbound tokens fail closed (`422 restoration_token_invalid`).
- **Consequences:** Input masking and restoration form an exact bijection over arbitrary UTF-8 inputs with zero cross-token spoofing.
