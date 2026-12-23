# ADR 005 (D5) — Live deterministic structured-claim rules template for custom restoration

- **Status:** Accepted
- **Context:** No live LLM runs on the public host, and substituting a pre-recorded preset answer onto arbitrary custom visitor text would misrepresent how restoration works.
- **Decision:** Route masked custom visitor text through `INTAKE_RULE_V1`, a deterministic structured-claim rules template operating solely on typed `[TYPE_NN]` placeholders and escaped literals, explicitly labelled `Deterministic masking only · no model runs on visitor text`, followed by live byte-exact restoration and SHA-256 input round-trip verification.
- **Consequences:** Visitors exercise genuine end-to-end masking, placeholder-preserving transformation, and byte-exact restoration on arbitrary synthetic inputs with zero model credentials or fake responses.
