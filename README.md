# FAULTLINE

**AI-Assisted Software Incident Investigator**

FAULTLINE is an AI-assisted software incident investigation tool that helps developers analyze application logs, detect unusual events, correlate related errors, and investigate incidents through timelines, source-code search, and service dependency maps.

Its goal is to make debugging faster, more structured, and evidence-driven.

## Problem

Modern applications generate large volumes of logs across multiple services. Identifying the earliest unusual event, tracing cascading failures, and finding relevant source code manually can be time-consuming.

FAULTLINE brings these investigation steps together in one interface.

## Features

- **Log Ingestion:** Supports text, JSON Lines, and CSV log files.
- **Log Normalization:** Converts different log formats into a consistent event structure.
- **Anomaly Detection:** Uses Isolation Forest with a rule-based fallback to identify unusual events.
- **Event Correlation:** Groups related events using trace IDs, services, hosts, and message patterns.
- **Incident Timeline:** Displays events chronologically to support investigation.
- **Evidence-Based Investigation:** Generates root-cause hypotheses with supporting and counter-evidence.
- **Source Code Search:** Searches uploaded source-code ZIP files using TF-IDF, with pattern-based secret redaction.
- **Service Map:** Visualizes observed and inferred relationships between services.
- **AI Investigator:** Provides rule-based answers and optional Claude or GPT integration.
- **Investigation Reports:** Generates Markdown and JSON evidence reports.

## Screenshots

### Overview
![FAULTLINE Overview](screenshots/overview.png.png)

### Anomaly Detection
![Anomaly Detection](screenshots/anomaly-detection.png)

### Flagged Events
![Flagged Events](screenshots/flagged%20events.png)

### Incident Investigation
![Incident Investigation](screenshots/incident-investigation.png)

### Service Map
![Service Map](screenshots/service-map.png)

## Technology Stack

- **Language:** Python
- **Frontend:** Streamlit
- **Data Processing:** Pandas, NumPy
- **Machine Learning:** Scikit-learn, Isolation Forest
- **Text Processing:** TF-IDF and cosine similarity
- **Service Relationships:** NetworkX
- **Data Validation:** Pydantic
- **Visualization:** Plotly
- **Testing:** Pytest

## Project Structure

```text
FAULTLINE/
├── app.py
├── config/
├── data/
│   └── sample_logs/
├── docs/
│   ├── architecture.md
│   └── demo_script.md
├── faultline/
├── screenshots/
├── tests/
├── ui/
├── requirements.txt
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Uzmaba/FAULTLINE.git
cd FAULTLINE
```

### 2. Create a virtual environment

```powershell
python -m venv .venv
```

### 3. Install dependencies

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 4. Run the application

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Open `http://localhost:8501` in your browser.

## Testing

Run the test suite:

```powershell
.\.venv\Scripts\python.exe -m pytest
```

Current test status: **22 tests passing**.

## Sample Data

The repository includes synthetic incident data for demonstrating log analysis and investigation.

- `data/sample_logs/incident.log`
- `data/sample_logs/incident_large.log`
- `data/sample_source.zip`

## Optional AI Integration

FAULTLINE works without a paid AI API.

Optional Claude or GPT integration can be configured using environment variables:

- `LLM_PROVIDER`
- `LLM_API_KEY`
- `LLM_MODEL` (for OpenAI)

Never commit actual API keys or `.env` files.

## Limitations

- This is a portfolio MVP, not a production observability platform.
- Sample data is synthetic; accuracy has not been established on real incidents.
- Anomaly scores are rankings, not probabilities.
- Unusual events do not automatically establish root cause.
- Hypotheses are generated using transparent rules and should be verified.
- Secret redaction is pattern-based and may miss secrets.
- Timestamps without timezone information are assumed to be UTC.
- Reports are session-based and there is no PDF export.

## Future Enhancements

- Evaluation using labelled public log datasets.
- Persistent investigation history.
- PDF report generation.
- Live log streaming.
- Improved investigation accuracy and evaluation.

## Documentation

- [System Architecture](docs/architecture.md)
- [Three-Minute Demo Script](docs/demo_script.md)

## Author

**Uzma Bagwan**

GitHub: [Uzmaba](https://github.com/Uzmaba)

---

*FAULTLINE — Turning application logs into actionable incident insights.* q q