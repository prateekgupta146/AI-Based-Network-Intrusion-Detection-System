# System Architecture

## 1. Introduction

The AI-Based Network Intrusion Detection System is an offline, machine learning-driven network traffic analysis and SOC investigation prototype.

Its architecture connects data preprocessing, machine learning, alert generation, analyst investigation, incident storage, and an interactive dashboard.

## 2. Architecture Overview

```text
              NSL-KDD Dataset
                     |
                     v
          Data Preprocessing
                     |
                     v
       Exploratory Data Analysis
                     |
                     v
           Model Training
                     |
                     v
        Model Optimization
                     |
                     v
       Independent Evaluation
                     |
                     v
          Trained Model
                     |
                     v
        Detection Engine
                     |
             +-------+-------+
             |               |
             v               v
       Normal Traffic   Potential Attack
                             |
                             v
                      Alert Generation
                             |
                             v
                     Alert Investigation
                             |
                  +----------+----------+
                  |                     |
                  v                     v
            Model Evidence       Analyst Review
                  |                     |
                  +----------+----------+
                             |
                             v
                     Incident Management
                             |
                             v
                       SQLite Database
                             |
                             v
                      Activity History
                             |
                             v
                      Streamlit Dashboard
```

## 3. Core Components

### 3.1 Dataset and Preprocessing

The system uses the NSL-KDD training and testing datasets.

The preprocessing component:
- Loads the raw network traffic records.
- Handles categorical and numerical features.
- Converts labels into binary classes.
- Separates target labels from model input features.
- Saves processed datasets for subsequent model development.

### 3.2 Machine Learning Engine

Three classification algorithms are evaluated:

- Logistic Regression
- Decision Tree
- Random Forest

The training pipeline uses:
- StandardScaler for numerical features.
- OneHotEncoder for categorical features.
- Scikit-learn pipelines for preprocessing and classification.

### 3.3 Detection Engine

The detection engine loads the selected optimized model and its stored classification threshold.

It:
- Reads network traffic feature records.
- Validates the expected feature structure.
- Generates model predictions and scores.
- Classifies records as Normal or Potential Attack.
- Generates alerts for predicted attacks.
- Assigns a triage priority using configured score thresholds.

### 3.4 Alert Investigation

The investigation component provides:
- Alert identification.
- Prediction and model score.
- Network traffic feature evidence.
- Decision-tree path conditions.
- Suggested investigation actions.
- Analyst notes and investigation documentation.

The explanation describes the model's decision path, not verified malicious intent.

### 3.5 Incident Management

The incident management component uses SQLite.

It stores:
- Alert identifiers.
- Prediction information.
- Triage priority.
- Model score.
- Incident status.
- Analyst notes.
- Recommended actions.
- Creation and update timestamps.

### 3.6 Activity History

The activity tracking component records important incident changes.

It tracks:
- Incident creation.
- Status changes.
- Analyst note updates.
- Recommended action updates.
- Changes to other tracked incident fields.

This provides an application-level history of investigation activity.

### 3.7 Streamlit Dashboard

The dashboard provides a unified interface for:
- Detection statistics.
- Alert filtering and searching.
- Alert investigation.
- Incident management.
- Activity history.
- CSV exports.
- Downloadable investigation reports.

## 4. Technology Components

| Component | Technology |
|---|---|
| Programming | Python |
| Machine Learning | Scikit-learn |
| Data Processing | Pandas, NumPy |
| Visualization | Matplotlib, Seaborn |
| Dashboard | Streamlit |
| Model Persistence | Joblib |
| Incident Storage | SQLite |

## 5. Data Flow

1. Raw NSL-KDD data is preprocessed.
2. Models are trained and optimized.
3. The selected model is stored as a serialized artifact.
4. Sample traffic records are passed to the detection engine.
5. The engine generates predictions and potential attack alerts.
6. The analyst investigates selected alerts.
7. Incident details and investigation updates are stored in SQLite.
8. Activity history records relevant changes.
9. The Streamlit dashboard displays detection and investigation information.

## 6. Architecture Scope

This architecture represents an offline dataset-based prototype.

It does not currently include:
- Live packet capture.
- Continuous network monitoring.
- Network sensor deployment.
- SIEM platform integration.
- Automated blocking or containment.

These capabilities are possible future extensions.