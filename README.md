# Insider Threat Detection System

## 1. Project Title
Insider Threat Detection System

## 2. Overview
This project is a production-oriented Python pipeline for detecting potential insider threats from enterprise activity logs. It combines behavioral analytics, policy-based controls, explainable multi-agent risk scoring, alerting, RBAC-aware visibility, and forensic evidence collection with integrity hashing.

The system is designed to be clear, modular, and testable, with pytest coverage across all major modules.

## 3. Features
- Multi-source CSV data loading and dataset merging
- Data cleaning, normalization, timestamp conversion, and sorting
- Feature engineering for temporal and activity-based metrics
- Behavioral baseline modeling and anomaly scoring
- Rule-based policy engine with weighted policy risk scoring
- Agentic AI layer for behavior, policy, and context risk aggregation
- Alert generation for medium/high risk users only
- Alert routing to security roles (e.g., CISO, Security Analyst)
- Forensic evidence generation in JSON with SHA-256 integrity hashing
- Evidence tamper detection and directory integrity verification
- Role-based access control (RBAC) for dashboard output
- End-to-end CLI demo flow and final readiness summary

## 4. Architecture (Pipeline Explanation)
The pipeline runs in this order:

1. **Load Logs**: Read all available CSV files in the data folder.
2. **Merge & Preprocess**: Merge on `user_id`, normalize fields, handle missing values, and sort by timestamp.
3. **Feature Engineering**: Derive hour/weekday/after-hours fields and user-day activity metrics.
4. **Behavior Modeling**: Build per-user baselines, compute deviations, and generate anomaly scores.
5. **Policy Engine**: Evaluate configurable policy violations and compute weighted policy risk.
6. **Agentic Risk Layer**:
   - BehaviorMonitoringAgent
   - PolicyEvaluationAgent
   - ContextAnalysisAgent
   - RiskAggregatorAgent
7. **Alerting**: Generate alerts for medium/high risk records and assign ownership.
8. **Evidence Collection**: Save evidence JSON snapshots and attach tamper-evident hashes.
9. **Dashboard + Summary**: Show role-based views and print final system readiness metrics.

## 5. Modules Breakdown
- `modules/loader.py`: CSV loading and multi-log ingestion
- `modules/preprocessing.py`: Merge, cleaning, timestamp conversion, and sorting
- `modules/features.py`: Time and daily behavioral feature creation
- `modules/behavior.py`: Baseline metrics, deviation, anomaly scoring
- `modules/policy.py`: Rule evaluation and policy risk scoring
- `modules/agents.py`: Multi-agent risk computation and final classification
- `modules/alerts.py`: Alert generation, persistence, and routing
- `modules/evidence.py`: Evidence creation, hashing, and integrity verification
- `modules/rbac.py`: Role normalization and permission checks
- `cli/dashboard.py`: RBAC-controlled summary, top risks, and alerts views
- `utils/logger.py`: Timestamped structured logging
- `utils/hashing.py`: Deterministic SHA-256 payload hashing

## 6. How To Run Project
### Prerequisites
- Python 3.10-3.12 recommended
- `pip` available

### Setup
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Run End-to-End Pipeline Demo
```bash
python main.py
```

### Verify Evidence Integrity
```bash
python main.py --verify-evidence --evidence-dir data/evidence
```

### Run Tests
```bash
pytest -q
```

## 7. Example Output
```text
=== SYSTEM READY ===
Total Records Processed: 1250
Total Alerts Generated: 48
Evidence Files Created: 48
```

Example alert line:
```text
[HIGH] User U123 (score: 93.80) -> Assigned to CISO
```

## 8. Tech Stack
- Python
- pandas
- numpy
- pytest
- Standard library modules (`argparse`, `pathlib`, `json`, `hashlib`, `datetime`)

## 9. Future Improvements
- Add streaming ingestion (Kafka or queue-based pipeline)
- Persist model outputs and alerts to a database
- Add richer ML anomaly models (Isolation Forest / autoencoder)
- Add per-department adaptive policy thresholds
- Add asynchronous evidence processing and retry queue
- Add API and web UI layer for operational monitoring
- Add CI pipeline with coverage thresholds and linting gates
