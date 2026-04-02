# Manual Testing Guide - Insider Threat Detection System

This guide gives you a complete, follow-along checklist to manually test the app from setup to verification.

## 1. Goal

By the end of this guide, you will verify:
- The app runs end-to-end successfully.
- Alerts are generated and saved.
- Evidence files are generated and integrity checks pass.
- Role-based dashboard visibility works as expected.
- Automated test suite passes on your machine.

## 2. Preconditions

- OS: macOS (works similarly on Linux).
- Python: 3.10 to 3.12 recommended.
- You are in project root directory.

Project root should contain files like:
- `main.py`
- `requirements.txt`
- `data/`
- `tests/`

## 3. One-Time Environment Setup

Run these commands from project root:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Validation checks:

```bash
python --version
pip --version
```

Expected:
- Python command resolves inside `.venv`.
- Dependencies install without errors.

## 4. Quick Sanity: Data Inputs Present

Check required CSV files exist:

```bash
ls -1 data
```

You should see at least:
- `logon.csv`
- `email.csv`
- `file.csv`
- `http.csv`
- `usb.csv`
- `employee.csv`

If missing, pipeline may load partially or stop with warning.

## 5. Manual Test Scenarios (Step-by-Step)

## Scenario A - End-to-End Pipeline Run

### A1. Start app

```bash
python main.py
```

### A2. Enter login values when prompted

You will be prompted:
- `Username:`
- `Role:`

Use for first run:
- Username: `tester`
- Role: `admin`

### A3. Observe stage-by-stage output

You should see sections similar to:
- `STEP 1: LOADING LOGS`
- `STEP 2: MERGING DATASETS`
- `STEP 3: CLEANING & PREPROCESSING`
- `STEP 4: SORTING`
- `STEP 6 ... FEATURE ENGINEERING`
- `STEP 7 ... ANOMALY DETECTION`
- `STEP 8 ... POLICY ENGINE`
- `STEP 9 ... AGENTIC AI LAYER`
- `STEP 10 ... ALERT GENERATION & CLI DASHBOARD`
- Final: `=== SYSTEM READY ===`

### A4. Pass criteria

Pass if all are true:
- Command exits without Python exception traceback.
- Final summary prints:
  - `Total Records Processed: <number>`
  - `Total Alerts Generated: <number>`
  - `Evidence Files Created: <number>`
- Alert and evidence save messages appear:
  - `Alerts saved to data/alerts`
  - `Forensic evidence saved to data/evidence`

Fail if:
- App crashes.
- Missing critical steps in output.
- Files are not generated in output folders.

## Scenario B - Verify Alert File Generation

Run after Scenario A.

### B1. Inspect alerts directory

```bash
ls -lt data/alerts | head
```

Expected:
- New file named like `alerts_YYYYMMDD_HHMMSS.csv`.

### B2. Open newest alert file

```bash
LATEST_ALERT=$(ls -t data/alerts/alerts_*.csv | head -n 1)
echo "$LATEST_ALERT"
head -n 5 "$LATEST_ALERT"
```

Expected columns include (at least):
- `user_id`
- `final_risk_score`
- `final_risk_level`
- `violation_summary`
- `date`
- `alert_id`
- `alert_level`
- `alert_message`

Pass if file exists and has header plus records (or valid empty result if no medium/high risk rows).

## Scenario C - Verify Evidence File Generation

Run after Scenario A.

### C1. Inspect evidence directory

```bash
ls -lt data/evidence | head
```

Expected:
- Files named like `evidence_<alert_id>.json`.

### C2. Open one evidence file

```bash
LATEST_EVIDENCE=$(ls -t data/evidence/evidence_*.json | head -n 1)
echo "$LATEST_EVIDENCE"
head -n 40 "$LATEST_EVIDENCE"
```

Expected JSON fields include:
- `alert_id`
- `user_id`
- `timestamp`
- `risk_score`
- `risk_level`
- `violations`
- `activity_snapshot`
- `hash`

Pass if file is valid JSON and includes `hash`.

## Scenario D - Evidence Integrity Verification Command

### D1. Run integrity verifier

```bash
python main.py --verify-evidence --evidence-dir data/evidence
```

Expected report:
- `EVIDENCE INTEGRITY REPORT`
- Counts for total/valid/invalid files.
- Usually: `Integrity check passed: no tampering detected.`
- Exit code `0` when clean.

### D2. Confirm exit code

```bash
echo $?
```

Expected:
- `0` if all evidence files are valid.
- `1` if any file tampered/invalid.

Pass if report matches file state correctly.

## Scenario E - RBAC Manual Visibility Testing

Run app multiple times with different roles and compare dashboard output.

Command each time:

```bash
python main.py
```

Use same username, change role only.

### E1. Role: admin

Expected:
- Summary visible.
- Top risks visible.
- Alerts visible.
- No `Access Denied` for these sections.

### E2. Role: security analyst

Expected:
- Summary visible.
- Top risks NOT visible (`Access Denied` for top risks section).
- Alerts visible.
- Alerts filtered to medium/high only.

### E3. Role: ciso

Expected:
- Summary visible.
- Top risks NOT visible.
- Alerts visible.
- Alerts filtered to high only.

### E4. Role: hr

Expected:
- Summary visible.
- Alerts NOT visible (`Access Denied`).
- Top risks NOT visible (`Access Denied`).

### E5. Role: employee

Expected:
- Summary NOT visible (`Access Denied`).
- Alerts NOT visible.
- Top risks NOT visible.

### E6. Invalid role input

At role prompt, type something invalid (example: `manager`).

Expected:
- App prints `Invalid role. Try one of:`
- Prompts role again until valid role entered.

Pass if behavior matches expected permission model above.

## Scenario F - Automated Test Suite

### F1. Run all tests

```bash
pytest -q
```

Expected:
- All tests pass.
- Output ends with pass summary.

### F2. If failures occur, run with details

```bash
pytest -v
```

Use failing test names to debug module-level issues.

Pass if all tests green.

## Scenario G - Repeatability Check

Goal: verify reruns do not corrupt outputs.

### G1. Run full pipeline twice

```bash
python main.py
python main.py
```

Expected:
- New alert CSV files get unique timestamped names.
- Evidence generation may skip existing alert IDs if same IDs are encountered; should not crash.
- App still reaches `SYSTEM READY`.

Pass if both runs complete successfully and output directories remain readable.

## 6. Optional Negative Test (Tamper Detection)

Use this only to validate integrity detection behavior.

### N1. Pick one evidence JSON and modify it manually

Example: change `risk_level` value in one file.

### N2. Re-run integrity verifier

```bash
python main.py --verify-evidence --evidence-dir data/evidence
```

Expected:
- Report shows at least 1 invalid file.
- Invalid path listed in report.
- Exit code `1`.

If this works, tamper detection path is validated.

## 7. Troubleshooting

## Problem: `ModuleNotFoundError` or import errors

Fix:
```bash
source .venv/bin/activate
pip install -r requirements.txt
```

## Problem: No CSV files loaded

Fix:
- Ensure required files are present under `data/`.
- Check names exactly match expected files.

## Problem: `pytest` not found

Fix:
```bash
source .venv/bin/activate
pip install -r requirements.txt
```

## Problem: No alerts generated

This can be legitimate for low-risk data.
Check:
- Final risk calculations in run output.
- Synthetic dataset richness (if using generated data).

## 8. Manual Test Run Log Template

Copy and fill this after each run.

- Date/Time:
- Tester:
- Python Version:
- Role Tested:
- Command Run:
- Result (Pass/Fail):
- Evidence Verify Exit Code:
- Notes/Observed Errors:

## 9. Final Acceptance Checklist

Mark each item after testing:

- [ ] Environment setup successful
- [ ] End-to-end pipeline runs to completion
- [ ] Alert CSV generated in `data/alerts`
- [ ] Evidence JSON generated in `data/evidence`
- [ ] Evidence integrity verification works
- [ ] RBAC behavior verified for all roles
- [ ] Test suite (`pytest -q`) passes
- [ ] Repeat run works without crash

If all boxes are checked, your app is manually validated for core functional behavior.
