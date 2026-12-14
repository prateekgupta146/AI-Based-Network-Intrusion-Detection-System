# AI-Based Network Intrusion Detection System

An AI-powered, SOC-focused Network Intrusion Detection System (NIDS) prototype that uses machine learning to classify network traffic, generate potential attack alerts, support alert investigation, and maintain persistent incident records with an activity history.

The project combines machine learning-based detection with practical Security Operations Center (SOC) workflows through an interactive Streamlit dashboard.

## Project Overview

This project demonstrates how machine learning can support network intrusion detection and security alert investigation.

Using the NSL-KDD benchmark dataset, the system analyzes network traffic records, identifies potentially malicious activity, generates alerts, and provides investigation capabilities to support analyst decision-making.

It also incorporates an incident management module backed by SQLite, allowing investigation notes, status updates, recommended actions, and activity history to be stored persistently.

**Important:** This is an offline dataset-based prototype. It does not capture live network packets or provide production-grade real-time intrusion detection.

## Key Features

- **Machine Learning-Based Detection:** Uses optimized classification models to distinguish normal and potentially malicious network traffic.
- **Multiple Model Evaluation:** Compares Logistic Regression, Decision Tree, and Random Forest classifiers.
- **Threshold Optimization:** Selects classification thresholds using validation data and the F2-score.
- **Independent Model Evaluation:** Evaluates optimized models against the official NSL-KDD test dataset.
- **Automated Alert Generation:** Generates unique alert IDs, timestamps, prediction scores, and triage priorities.
- **Alert Investigation:** Displays network evidence and decision-tree-based model explanations.
- **Incident Management:** Supports incident status updates, analyst notes, and recommended actions.
- **Persistent Storage:** Uses SQLite to preserve incident records between dashboard sessions.
- **Activity History:** Records incident creation and subsequent changes to important incident fields.
- **Interactive SOC Dashboard:** Provides detection statistics, charts, alert filtering, investigation details, and data exports.
- **Investigation Reports:** Supports downloadable investigation reports and CSV exports.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Machine Learning | Scikit-learn |
| Data Processing | Pandas, NumPy |
| Visualization | Matplotlib, Seaborn |
| Dashboard | Streamlit |
| Model Serialization | Joblib |
| Database | SQLite |
| Dataset | NSL-KDD |
| Development Environment | Visual Studio Code |

## System Architecture

The system follows this workflow:

1. **Dataset Acquisition:** Obtain the NSL-KDD training and testing datasets.
2. **Data Preprocessing:** Clean and transform network traffic records into model-ready features.
3. **Exploratory Data Analysis:** Examine traffic distributions, attack categories, protocols, services, and feature correlations.
4. **Model Training:** Train multiple machine learning classifiers.
5. **Model Optimization:** Tune classification thresholds using validation data.
6. **Independent Evaluation:** Evaluate the optimized models on the official test dataset.
7. **Detection Engine:** Analyze input traffic records and generate potential attack predictions.
8. **Alert Investigation:** Present alert details, network evidence, and model decision-path explanations.
9. **Incident Management:** Store analyst notes, investigation status, and recommended actions.
10. **Activity Tracking:** Maintain a history of incident creation and updates.
11. **SOC Dashboard:** Present detection and investigation information through Streamlit.

## Model Evaluation

The optimized models were evaluated on the independent NSL-KDD test dataset using thresholds selected on validation data.

### Independent Test Results

| Model | Accuracy | Precision | Recall | F1-Score | False Positive Rate |
|---|---:|---:|---:|---:|---:|
| Balanced Logistic Regression | 77.99% | 90.75% | 68.30% | 77.94% | 9.20% |
| Balanced Decision Tree | 82.20% | 95.96% | 71.76% | 82.11% | 4.00% |
| Balanced Random Forest | 82.19% | 96.83% | 71.04% | 81.95% | 3.07% |

### Selected Model

The Balanced Decision Tree was selected as the provisional detection model based on its slightly higher independent-test F1-score.

**Independent test performance:**

- Accuracy: 82.20%
- Precision: 95.96%
- Recall: 71.76%
- F1-Score: 82.11%
- False Positive Rate: 4.00%
- False Negative Rate: 28.24%

The Random Forest achieved a lower false positive rate and slightly higher precision, making it a useful comparison model.

These results demonstrate the trade-offs between detecting attacks and reducing false positives. The selected model still misses some attacks, so its predictions require further investigation.

## SOC Alert Investigation

The alert investigation module provides supporting evidence for analyst review, including:

- Unique alert identification.
- Predicted traffic classification.
- Model decision score.
- Triage priority.
- Original network traffic features.
- Decision-tree path conditions.
- Suggested investigation actions.
- Analyst documentation.

The decision-tree path explains the model's prediction logic. It does not independently establish that an activity is malicious.

## Incident Management and Activity History

The incident management module uses SQLite for persistent incident tracking.

It supports:

- Incident creation and storage.
- Investigation status management.
- Analyst notes.
- Recommended actions.
- Incident updates.
- Activity history for important changes.
- Individual and complete activity-history exports.

The activity history records changes made through the application. It is not a tamper-proof security audit system and does not provide authenticated analyst identity management.

## Dashboard Screenshots

### 1. Dashboard Overview

![Dashboard Overview](screenshots/01-dashboard-overview.png)

### 2. Alert Investigation

![Alert Investigation](screenshots/02-alert-investigation.png)

### 3. Incident Management

![Incident Management](screenshots/03-incident-management.png)

### 4. Incident Activity Log

![Incident Activity Log](screenshots/04-incident-activity-log.png)

## Project Structure

```text
AI-Based-Network-Intrusion-Detection-System/
│
├── dataset/
│   ├── raw/
│   └── processed/
│
├── models/
│   └── optimized/
│
├── sample_data/
│
├── src/
│   ├── inspect_dataset.py
│   ├── prepare_dataset.py
│   ├── analyze_dataset.py
│   ├── train_models.py
│   ├── optimize_models.py
│   ├── evaluate_optimized_models.py
│   ├── analyze_model.py
│   ├── create_sample_input.py
│   ├── generate_alerts.py
│   ├── explain_alert.py
│   ├── alert_investigator.py
│   ├── incident_store.py
│   └── test_*.py
│
├── reports/
│   ├── eda/
│   ├── optimization/
│   ├── alerts/
│   └── incidents/
│
├── screenshots/
│   ├── 01-dashboard-overview.png
│   ├── 02-alert-investigation.png
│   ├── 03-incident-management.png
│   └── 04-incident-activity-log.png
│
├── docs/
├── notebooks/
├── app.py
├── requirements.txt
├── .gitignore
└── README.md
```

This is a representative structure. Some generated reports, model artifacts, and supporting files may vary.

## Installation and Setup

### Prerequisites

- Python 3.10 or later, compatible with the project dependencies.
- Visual Studio Code (recommended).
- Windows, Linux, or macOS.
- GitHub repository access for project hosting.

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR-USERNAME/AI-Based-Network-Intrusion-Detection-System.git
cd AI-Based-Network-Intrusion-Detection-System
```

### 2. Create a Virtual Environment

```bash
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### 3. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Obtain the Dataset

Download the NSL-KDD dataset from:

https://zenodo.org/records/17424143

Place the required raw dataset files in:

```text
dataset/raw/
```

Run the preprocessing and model preparation scripts according to the project workflow if the processed datasets and model artifacts are not already included.

### 5. Launch the Dashboard

```bash
streamlit run app.py
```

The Streamlit dashboard will open in your browser.

**Note:** The dashboard requires the corresponding processed data, trained model artifacts, threshold configuration, and supporting files to be present in their expected locations.

## Dataset Information

This project uses the NSL-KDD benchmark dataset, a widely used dataset for network intrusion detection research.

Dataset source:

https://zenodo.org/records/17424143

The project uses the training and official test datasets for model development and evaluation.

The dataset contains labeled network traffic records and is used to evaluate binary classification between normal and attack traffic.

## Limitations and Future Improvements

### Current Limitations

- Detection is based on offline NSL-KDD records rather than live packet capture.
- NSL-KDD is an older benchmark and may not represent current enterprise network threats.
- The independent test results show that some attacks remain undetected.
- Model scores are not calibrated real-world attack probabilities.
- Triage priorities are generated using configured score thresholds and are not independently verified incident severity.
- Decision-tree explanations describe model logic rather than proving malicious intent.
- SQLite activity history is not a tamper-proof audit mechanism.

### Future Improvements

- Integrate live network traffic ingestion.
- Explore packet analysis using Zeek or Suricata.
- Add SIEM integration and centralized log ingestion.
- Introduce explainability methods such as SHAP.
- Expand evaluation using more recent network intrusion datasets.
- Improve detection of previously unseen attack patterns.
- Add authenticated analyst roles and stronger audit controls.
- Develop automated incident response workflows.

## Disclaimer

This project is developed for educational, research, and cybersecurity portfolio purposes.

All detection results are machine learning predictions based on benchmark network traffic data. Alerts should be treated as potential security events requiring analyst validation, not confirmed security incidents.

## Author

**Prateek Gupta**

Aspiring SOC Analyst | Cybersecurity | Threat Detection | Machine Learning | Incident Investigation

GitHub: https://github.com/prateekgupta146