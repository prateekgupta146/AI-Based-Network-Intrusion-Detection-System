# Alert Investigation and Incident Management

## 1. Overview

The AI-Based Network Intrusion Detection System includes an alert investigation and incident management workflow designed to demonstrate practical SOC Analyst activities.

The workflow connects machine learning-based traffic classification with alert triage, evidence review, analyst documentation, and persistent incident tracking.

## 2. Alert Generation

The detection engine processes network traffic records using the selected Balanced Decision Tree model.

For each record, the system:

- Validates the expected 41 input features.
- Generates a classification score.
- Applies the configured decision threshold.
- Classifies the record as Normal or Potential Attack.
- Generates an alert for records classified as potential attacks.
- Assigns a unique alert identifier and timestamp.
- Calculates a triage priority using configured score thresholds.

The configured priority thresholds are:

| Model Score | Triage Priority |
|---|---|
| 0.85 and above | High |
| 0.65 to below 0.85 | Medium |
| Below 0.65 | Low |

These priorities are automated triage labels based on model scores, not independently verified incident severity.

## 3. Alert Investigation

The investigation module allows an analyst to examine an individual alert.

The dashboard provides:

- Alert ID and classification.
- Model score and triage priority.
- Original network traffic features.
- Decision-tree path conditions.
- Contextual network indicators.
- Suggested investigation actions.
- Analyst investigation notes.

The decision-tree explanation identifies conditions used by the model to reach its prediction.

It should be treated as supporting evidence rather than proof of malicious activity.

## 4. Investigation Workflow

The project demonstrates the following investigation sequence:

1. Review the generated alert.
2. Examine its classification and triage priority.
3. Inspect the original network traffic features.
4. Review the model decision path.
5. Examine relevant network indicators.
6. Record analyst observations.
7. Review recommended investigation actions.
8. Create or update the corresponding incident record.

## 5. Incident Management

The incident management module uses SQLite to maintain persistent incident records.

Each record can contain:

- Alert identifier.
- Prediction.
- Triage priority.
- Model score.
- Investigation status.
- Analyst notes.
- Recommended actions.
- Creation timestamp.
- Last update timestamp.

The dashboard supports incident status management and persistent updates.

## 6. Incident Activity History

An additional activity tracking mechanism records important incident changes.

The activity history includes:

| Activity | Description |
|---|---|
| Incident Created | Records initial incident creation |
| Status Changed | Records previous and updated status |
| Analyst Notes Updated | Records changes to investigation notes |
| Recommended Actions Updated | Records changes to recommended actions |
| Other Field Changes | Records supported updates to tracked fields |

Each activity entry stores the alert identifier, activity description, previous value, new value, and timestamp.

The activity history helps demonstrate how incident investigation records evolve over time.

It is an application-level activity log, not a tamper-proof audit system.

## 7. Reporting and Export

The dashboard supports exporting investigation information and operational records.

Available outputs include:

- Traffic prediction CSV.
- Generated alert CSV.
- Incident records CSV.
- Individual incident activity history.
- Complete activity history.
- Downloadable investigation reports.

These outputs can support documentation, review, and further analysis.

## 8. SOC Workflow Demonstration

The project demonstrates several practical SOC-related capabilities:

- Security alert monitoring.
- Alert triage and prioritization.
- Network evidence review.
- Investigation documentation.
- Incident status tracking.
- Analyst notes and recommended actions.
- Activity history and reporting.

## 9. Limitations

- Alerts are generated from offline NSL-KDD benchmark records.
- A predicted attack is not necessarily a confirmed security incident.
- Model scores are not calibrated attack probabilities.
- Priority assignment is based on configured score thresholds.
- Investigation recommendations require human validation.
- Activity history does not provide authenticated analyst identity or tamper-proof storage.

## 10. Conclusion

The alert investigation and incident management modules extend the machine learning detection engine into a practical SOC-oriented workflow.

By combining alert generation, investigation evidence, persistent incident records, and activity tracking, the project demonstrates how detection outputs can be organized for analyst review and documentation.