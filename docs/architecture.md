# Architecture

```mermaid
flowchart TD
    L[Log upload] --> P[Parser and schema]
    P --> F[Features] --> A[Anomaly detection]
    P --> C[Correlation]
    P --> G[Service graph]
    Z[Source ZIP] --> S[Safe reader and TF-IDF index]
    P --> H[Hypothesis rules]
    G --> H
    S --> H
    A --> E[Redacted evidence packet]
    H --> E
    G --> E
    E --> R[Markdown and JSON reports]
    E --> Q[Rule-based answers]
    E -. opt-in .-> M[Claude or GPT]
    C --> U[Streamlit UI]
    A --> U
    H --> U
    G --> U
```

Analysis lives in `faultline/`, presentation in `ui/`. Uploaded content is treated as untrusted data.
