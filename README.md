
# Mini-SIEM: Security Monitoring Dashboard

## Project Overview
A Mini Security Information and Event Management (SIEM) system built using Python and Streamlit.

This project simulates security event monitoring by generating login events, collecting logs, detecting suspicious login activity, and displaying security alerts through a real-time dashboard.

## Features
- Automated login event generation
- Log ingestion and normalization
- Real-time security monitoring dashboard
- Successful and failed login tracking
- Failed login detection by source IP
- Top suspicious IP address tracking
- LOW, MEDIUM, and HIGH alert severity classification
- Automatic dashboard refresh

## Technologies Used
- Python
- Streamlit
- Pandas
- JSON
- Linux (Ubuntu)

## Project Structure
```text
siem-project/
├── app.py
├── detection_engine.py
├── log_generator.py
├── logs/
│   └── auth.log
├── requirements.txt
└── README.md
```

## Installation

Clone the repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd siem-project
```

Create a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Running the Project

Start the log generator in one terminal:

```bash
python3 log_generator.py
```

Start the dashboard in another terminal:

```bash
streamlit run app.py
```

Open:

```text
http://localhost:8501
```

## Alert Severity Levels

| Failed Attempts | Severity |
|---|---|
| 3–4 | LOW |
| 5–9 | MEDIUM |
| 10 or more | HIGH |

## Learning Objectives
- Understand SIEM fundamentals
- Practice log ingestion and normalization
- Learn security event monitoring
- Detect suspicious login activity
- Understand alert severity classification

## Disclaimer
This is an educational security monitoring project using simulated login events. It is not a production SIEM system.
