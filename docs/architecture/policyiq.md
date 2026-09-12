# PolicyIQ Governance Compiler

**PolicyIQ** automates the ingestion, extraction, compilation, and distribution of regulatory governance policies into machine-executable OPA Rego rules.

---

## Processing Pipeline

```
Regulatory Sources ──► Document Ingestion ──► Clause Extraction ──► AST Generator ──► Rego Compiler ──► Bundle Distribution
(NIST, EU AI, OWASP)   (HTML / Markdown)      (NLP / Heuristics)    (Intermediate)    (Syntax & Tests)  (OPA Bundle API)
```

### 1. Ingestion & Preprocessing
Ingests compliance standards from HTML, Markdown, and text formats. Normalizes whitespace, removes boilerplate headers/footers, and segments legal structures (Articles, Sections, Controls).

### 2. Heuristic & LLM Extraction
Extracts normative obligations using modal verbs (`shall`, `must`, `prohibited`, `required`).
- **LLM Mode (Ollama / Llama3)**: Extracts structured attributes (Subject, Action, Target, Constraint, Enforcement Tier).
- **Offline Fallback**: When LLM inference is unreachable, an intelligent heuristic engine extracts candidate rules with domain-specific classifier tags.

### 3. Rego AST & Code Generation
Translates parsed clauses into deterministic Open Policy Agent (OPA) Rego rules.
- Validates syntax using OPA check utilities.
- Packages rules into versioned policy bundles (`bundles/v1/bundle.tar.gz`) along with cryptographic SHA-256 hashes and version metadata.
