# FAULTLINE

**AI-Assisted Software Incident Investigator**

FAULTLINE is a software incident investigation tool designed to help developers analyze application logs, detect unusual events, correlate related errors, and investigate incidents through timelines and service dependency maps.

The goal is to make debugging and incident investigation faster, more structured, and easier to understand.

## Features

- **Log Ingestion:** Supports text, JSON Lines, and CSV log files.
- **Log Normalization:** Converts different log formats into a consistent event structure.
- **Anomaly Detection:** Uses Isolation Forest with a rule-based fallback to identify unusual events.
- **Event Correlation:** Groups related events to help investigate incidents.
- **Incident Timeline:** Displays events in chronological order for investigation.
- **Source Code Search:** Searches uploaded source-code ZIP files with secret redaction.
- **Service Map:** Visualizes relationships and dependencies between services.
- **Interactive Dashboard:** Provides a Streamlit interface for exploring logs and incidents.

## Screenshots

### Overview
![FAULTLINE Overview](screenshots/overview.png)

### Anomaly Detection
![Anomaly Detection](screenshots/anomaly-detection.png)

### Incident Investigation
![Incident Investigation](screenshots/incident-investigation.png)

### Service Map
![Service Map](screenshots/service-map.png)

## Technology Stack

- **Language:** Python
- **Frontend:** Streamlit
- **Data Processing:** Pandas, NumPy
- **Machine Learning:** Scikit-learn
- **Anomaly Detection:** Isolation Forest
- **Text Processing:** TF-IDF
- **Similarity Analysis:** Cosine Similarity
- **Service Relationships:** NetworkX
- **Testing:** Pytest

## Project Structure

```text
FAULTLINE/
├── app.py
├── config/
├── data/
├── faultline/
├── tests/
├── ui/
├── screenshots/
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

### 3. Activate the environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```powershell
python -m pip install -r requirements.txt
```

### 5. Run tests

```powershell
python -m pytest
```

### 6. Start the application

```powershell
python -m streamlit run app.py
```

The application will be available at:

`http://localhost:8501`

## Current Limitations

- Anomaly scores are prioritization signals, not probabilities.
- Correlated events do not automatically establish the root cause.
- Uploaded source ZIP persistence across page navigation needs improvement.
- Automated root-cause hypotheses and AI-assisted report generation are planned enhancements.

## Future Enhancements

- Evidence-based root-cause analysis.
- Improved source-code investigation.
- AI-assisted incident summaries.
- Automated investigation report generation.
- Persistent incident and source-code storage.

## Testing

The project currently has **16 passing tests** covering log parsing, anomaly detection, and Phase 3 functionality.

## Author

**Uzma Bagwan**

GitHub: [Uzmaba](https://github.com/Uzmaba)

---

*FAULTLINE — Turning application logs into actionable incident insights.*