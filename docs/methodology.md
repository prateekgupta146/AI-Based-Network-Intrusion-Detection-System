# Methodology

## 1. Project Approach

The project follows a structured machine learning workflow to develop and evaluate a network intrusion detection prototype.

The methodology covers dataset preparation, exploratory analysis, model development, threshold optimization, independent evaluation, and integration with SOC investigation functionality.

## 2. Dataset Acquisition

The project uses the NSL-KDD dataset.

Dataset source:

https://zenodo.org/records/17424143

Files used:
- KDDTrain+.txt
- KDDTest+.txt

The training dataset contains 125,973 records, while the official test dataset contains 22,544 records.

Each network traffic record contains 41 input features, with target labels provided separately.

## 3. Data Preprocessing

The preprocessing workflow includes:

1. Loading the raw tab-separated dataset files.
2. Assigning the appropriate feature names.
3. Separating input features from target labels.
4. Converting the classification target into binary labels:
   - Normal = 0
   - Attack = 1
5. Preserving attack-family information separately in the training data.
6. Removing target information from model input features.
7. Saving the processed training and testing datasets.

## 4. Exploratory Data Analysis

Exploratory Data Analysis (EDA) was performed to understand the dataset's characteristics.

The analysis includes:
- Normal versus attack distribution.
- Attack-category distribution.
- Network protocol distribution.
- Network service distribution.
- Feature correlation analysis.

The training dataset contains:

| Class | Records | Percentage |
|---|---:|---:|
| Normal | 67,343 | 53.46% |
| Attack | 58,630 | 46.54% |

The analysis helps identify dataset patterns and understand the distribution of network traffic records.

## 5. Feature Processing

The input data contains numerical and categorical features.

The preprocessing pipeline uses:

**Numerical features**
- StandardScaler

**Categorical features**
- OneHotEncoder with unknown-category handling enabled.

These transformations are integrated into the machine learning pipelines to ensure consistent preprocessing during training and prediction.

## 6. Model Development

Three machine learning classifiers were developed and compared.

### Logistic Regression

Used as a linear classification baseline and subsequently evaluated with class balancing.

### Decision Tree

Used to learn classification rules from network traffic features. It also supports investigation through decision-path explanations.

### Random Forest

Used as an ensemble classifier to compare predictive performance and false-positive behavior.

## 7. Model Optimization

The optimized training workflow includes:

1. Splitting the training data into training and validation subsets.
2. Using stratified sampling with a fixed random state.
3. Training class-balanced model variants.
4. Generating validation-set prediction scores.
5. Searching for classification thresholds that maximize the F2-score.
6. Saving the optimized model artifacts and selected thresholds.

The validation split uses an 80:20 ratio and random state 42.

The F2-score gives greater weight to recall than precision, which is useful when missed attacks are an important concern.

## 8. Independent Evaluation

After optimization, the models were evaluated against the official NSL-KDD test dataset.

The validation-selected thresholds were applied to the independent test predictions.

Evaluation metrics include:

- Accuracy
- Precision
- Recall
- F1-score
- F2-score
- False Positive Rate
- False Negative Rate
- Confusion Matrix

The official test results are used to compare generalization performance rather than relying only on validation results.

## 9. Detection and Alert Generation

The selected optimized model is integrated into the detection engine.

The detection workflow:
1. Loads the trained model.
2. Loads the saved classification threshold.
3. Reads network traffic feature records.
4. Validates the input feature structure.
5. Generates prediction scores.
6. Applies the configured threshold.
7. Classifies records as Normal or Potential Attack.
8. Generates alert records for predicted attacks.

Alerts include identifiers, timestamps, prediction information, model scores, triage priorities, and investigation-related fields.

Triage priority is assigned using configured score ranges. It should not be interpreted as independently verified incident severity.

## 10. SOC Investigation Integration

The detection engine is connected to an investigation workflow.

The analyst can examine:
- Alert information.
- Original network traffic features.
- Model decision-tree conditions.
- Suggested investigation actions.
- Analyst notes.

The purpose is to support investigation and documentation rather than automatically confirm an attack.

## 11. Incident Management and Activity Tracking

SQLite is used to persist incident information.

The incident management workflow supports status changes, notes, and recommended actions.

The activity tracking component records important updates, including incident creation and changes to tracked fields.

This provides an application-level investigation history.

## 12. Dashboard Integration

Streamlit provides the user interface for the complete workflow.

The dashboard integrates:
- Detection overview.
- Alert statistics.
- Alert filtering.
- Investigation details.
- Incident management.
- Activity history.
- Data exports.

## 13. Methodology Limitations

- The project uses an older benchmark dataset.
- Evaluation is based on offline labeled records.
- The official test dataset shows a performance gap compared with validation results.
- The model score is not a calibrated real-world attack probability.
- Model explanations do not prove malicious intent.
- Live network traffic ingestion is not implemented.

The results should therefore be interpreted as experimental benchmark performance, not a guarantee of production detection effectiveness.