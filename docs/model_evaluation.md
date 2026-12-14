# Model Evaluation and Performance Analysis

## 1. Overview

The AI-Based Network Intrusion Detection System evaluates machine learning classifiers for identifying potentially malicious network traffic.

Three classification algorithms were implemented and compared:

- Balanced Logistic Regression
- Balanced Decision Tree
- Balanced Random Forest

The objective was to evaluate detection performance while considering the trade-off between identifying attacks and minimizing false positives.

## 2. Dataset

The project uses the NSL-KDD benchmark dataset.

| Dataset | Records |
|---|---:|
| Training dataset | 125,973 |
| Independent test dataset | 22,544 |

The training dataset was divided into training and validation subsets using an 80:20 stratified split with random state 42.

The official NSL-KDD test dataset was kept separate for independent evaluation.

The test labels were converted into binary classes:

- Normal = 0
- Attack = 1

## 3. Data Preprocessing

The preprocessing pipeline included:

- Separation of numerical and categorical features.
- StandardScaler for numerical feature transformation.
- OneHotEncoder for categorical feature encoding.
- Handling of previously unseen categorical values.
- Preservation of consistent feature ordering between training and inference.

The model input consisted of 41 network traffic features.

## 4. Model Optimization

The three classifiers were trained using balanced class-weight configurations where applicable.

Classification thresholds were optimized using the validation dataset to maximize the F2-score.

The F2-score gives greater importance to recall than precision, making it useful when missed attacks are an important concern.

The selected validation thresholds were:

| Model | Selected Threshold |
|---|---:|
| Balanced Logistic Regression | 0.1694 |
| Balanced Decision Tree | 0.5346 |
| Balanced Random Forest | 0.3000 |

These thresholds were carried forward unchanged for independent test evaluation.

## 5. Independent Test Results

The optimized models were evaluated using the official NSL-KDD test dataset.

| Metric | Balanced Logistic Regression | Balanced Decision Tree | Balanced Random Forest |
|---|---:|---:|---:|
| Accuracy | 77.99% | 82.20% | 82.19% |
| Precision | 90.75% | 95.96% | 96.83% |
| Recall | 68.30% | 71.76% | 71.04% |
| F1-Score | 77.94% | 82.11% | 81.95% |
| F2-Score | 71.86% | 75.57% | 75.03% |
| False Positive Rate | 9.20% | 4.00% | 3.07% |
| False Negative Rate | 31.70% | 28.24% | 28.96% |

## 6. Confusion Matrix Analysis

### Balanced Decision Tree

| Actual / Predicted | Normal | Attack |
|---|---:|---:|
| Normal | 9,323 | 388 |
| Attack | 3,624 | 9,209 |

Interpretation:

- True Negatives (TN): 9,323
- False Positives (FP): 388
- False Negatives (FN): 3,624
- True Positives (TP): 9,209

The model correctly identified 9,209 attack records and 9,323 normal records.

However, 3,624 attack records were classified as normal, highlighting the importance of improving attack detection recall.

### Balanced Random Forest

| Actual / Predicted | Normal | Attack |
|---|---:|---:|
| Normal | 9,413 | 298 |
| Attack | 3,717 | 9,116 |

The Random Forest generated fewer false positives than the Decision Tree but missed slightly more attack records.

## 7. Model Selection

The Balanced Decision Tree was selected as the provisional detection model.

Reasons:

1. It achieved the highest independent test accuracy.
2. It achieved the highest independent test recall.
3. It achieved the highest independent test F1-score.
4. It achieved the highest independent test F2-score.
5. Its performance provides a useful balance between precision and recall.

The Random Forest remains a competitive alternative because it achieved higher precision and a lower false positive rate.

## 8. Feature Importance

Feature importance analysis was performed using the selected Decision Tree model.

The leading features included:

| Feature | Importance |
|---|---:|
| src_bytes | 0.743349 |
| service_ecr_i | 0.080483 |
| service_http | 0.051369 |
| dst_host_same_srv_rate | 0.029869 |
| dst_bytes | 0.026249 |
| hot | 0.024087 |
| logged_in | 0.009001 |

The `src_bytes` feature had the largest impurity-based importance in this model.

These values indicate how features contributed to tree splitting. They do not establish causation or prove that a particular network feature is malicious.

## 9. Important Observations

- The Decision Tree achieved the strongest overall F1-score on the independent test dataset.
- The Random Forest produced the lowest false positive rate.
- All three models showed a noticeable gap between validation and independent test performance.
- This difference indicates that validation performance did not fully generalize to the official test dataset.
- The selected model still misses a meaningful proportion of attack records.

These findings demonstrate why independent evaluation is important when developing security detection systems.

## 10. Limitations

- NSL-KDD is an older benchmark dataset and does not fully represent modern enterprise network traffic.
- The models are evaluated on labeled benchmark records rather than live network traffic.
- The classification score is not a calibrated real-world attack probability.
- The selected model does not detect every attack.
- Feature importance and decision paths explain model behavior but do not establish malicious intent.
- Further testing on newer datasets and real-world telemetry is required.

## 11. Conclusion

The Balanced Decision Tree achieved an independent test accuracy of 82.20% and an F1-score of 82.11%.

The evaluation also demonstrated the importance of considering recall, false positive rate, and false negative rate when selecting a security detection model.

The project uses these findings to support an offline SOC-oriented alert generation and investigation workflow.

The selected classifier is a research and portfolio prototype, not a production-ready intrusion detection system.