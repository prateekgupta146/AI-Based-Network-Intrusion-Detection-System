
from pathlib import Path
import sys

import joblib
import pandas as pd
import streamlit as st


# --------------------------------------------------
# PROJECT PATHS AND IMPORTS
# --------------------------------------------------

PROJECT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_DIR / "src"))

from alert_investigator import investigate_alert

from incident_store import (
    initialize_database,
    save_incident,
    get_incident,
    get_all_incidents,
    get_incident_activity,
    get_all_activity,
)


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

PREDICTIONS_FILE = PROJECT_DIR / "reports/alerts/traffic_predictions.csv"
ALERTS_FILE = PROJECT_DIR / "reports/alerts/generated_alerts.csv"
MODEL_FILE = PROJECT_DIR / "models/optimized/best_optimized_model.joblib"

st.set_page_config(
    page_title="AI Network Intrusion Detection | SOC Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# Initialize persistent incident database and activity log.
initialize_database()


# --------------------------------------------------
# LOAD DATA AND MODEL
# --------------------------------------------------

@st.cache_data
def load_data():
    predictions = pd.read_csv(PREDICTIONS_FILE)
    alerts = pd.read_csv(ALERTS_FILE)
    return predictions, alerts


@st.cache_resource
def load_model():
    return joblib.load(MODEL_FILE)


# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.title("🛡️ AI-Based Network Intrusion Detection")

st.caption(
    "SOC Monitoring Dashboard | "
    "Machine Learning-Based Network Traffic Analysis"
)

st.info(
    "This dashboard analyzes offline NSL-KDD benchmark traffic. "
    "Predicted attacks are potential threats requiring analyst review, "
    "not confirmed incidents or live network detections."
)


# --------------------------------------------------
# FILE VALIDATION
# --------------------------------------------------

required_files = [
    PREDICTIONS_FILE,
    ALERTS_FILE,
    MODEL_FILE
]

if not all(path.exists() for path in required_files):

    st.error(
        "Required reports or model files are missing. "
        "Run the detection engine first."
    )

    st.stop()


predictions, alerts = load_data()
model = load_model()


# --------------------------------------------------
# DETECTION OVERVIEW
# --------------------------------------------------

total_records = len(predictions)

attack_count = int(predictions["predicted_class"].sum())

normal_count = total_records - attack_count

attack_rate = (
    attack_count / total_records * 100
    if total_records else 0
)

st.subheader("Detection Overview")

c1, c2, c3, c4 = st.columns(4)

c1.metric("Records Analyzed", f"{total_records:,}")

c2.metric("Potential Attacks", f"{attack_count:,}")

c3.metric("Normal Records", f"{normal_count:,}")

c4.metric("Predicted Attack Rate", f"{attack_rate:.2f}%")


# --------------------------------------------------
# ALERT PRIORITY
# --------------------------------------------------

st.divider()

st.subheader("Alert Triage Overview")

if alerts.empty:

    st.success("No potential attack alerts were generated.")

    priority_counts = pd.Series(dtype=int)

else:

    priority_counts = (
        alerts["triage_priority"]
        .value_counts()
        .reindex(["High", "Medium", "Low"], fill_value=0)
    )


p1, p2, p3 = st.columns(3)

p1.metric("High Priority", int(priority_counts.get("High", 0)))

p2.metric("Medium Priority", int(priority_counts.get("Medium", 0)))

p3.metric("Low Priority", int(priority_counts.get("Low", 0)))


# --------------------------------------------------
# NETWORK DETECTION ANALYTICS
# --------------------------------------------------

st.divider()

st.subheader("Network Detection Analytics")

left, right = st.columns(2)

with left:

    classification = pd.DataFrame({
        "Classification": ["Potential Attack", "Normal"],
        "Records": [attack_count, normal_count]
    }).set_index("Classification")

    st.markdown("**Traffic Classification**")

    st.bar_chart(classification)


with right:

    st.markdown("**Alert Priority Distribution**")

    if not priority_counts.empty:

        st.bar_chart(priority_counts)


# --------------------------------------------------
# SECURITY ALERT INVESTIGATION
# --------------------------------------------------

st.divider()

st.subheader("Security Alert Investigation")

if alerts.empty:

    st.info("No alerts are available for investigation.")

else:

    # --------------------------------------------------
    # ALERT SEARCH AND FILTER
    # --------------------------------------------------

    f1, f2 = st.columns(2)

    with f1:

        selected_priority = st.selectbox(
            "Filter by triage priority",
            ["All", "High", "Medium", "Low"]
        )

    with f2:

        search_text = st.text_input(
            "Search Alert ID",
            placeholder="Enter an alert ID..."
        )


    filtered_alerts = alerts.copy()

    if selected_priority != "All":

        filtered_alerts = filtered_alerts[
            filtered_alerts["triage_priority"] == selected_priority
        ]


    if search_text.strip():

        filtered_alerts = filtered_alerts[
            filtered_alerts["alert_id"].astype(str).str.contains(
                search_text.strip(),
                case=False,
                na=False
            )
        ]


    st.write(f"Matching alerts: {len(filtered_alerts):,}")


    display_columns = [
        "alert_id",
        "triage_priority",
        "attack_probability",
        "alert_status",
        "analysis_timestamp_utc"
    ]

    st.dataframe(
        filtered_alerts[display_columns],
        use_container_width=True,
        hide_index=True
    )


    # --------------------------------------------------
    # SELECT AN ALERT
    # --------------------------------------------------

    st.divider()

    st.subheader("Detailed Alert Investigation")

    alert_ids = filtered_alerts["alert_id"].astype(str).tolist()

    if not alert_ids:

        st.warning("No alerts match the selected filters.")

    else:

        selected_id = st.selectbox(
            "Select an alert to investigate",
            alert_ids,
            key="investigation_alert_selector"
        )

        selected_alert = filtered_alerts[
            filtered_alerts["alert_id"].astype(str) == selected_id
        ].iloc[0]


        # --------------------------------------------------
        # ALERT SUMMARY
        # --------------------------------------------------

        st.markdown("### Alert Summary")

        a1, a2, a3 = st.columns(3)

        a1.metric("Alert ID", selected_id)

        a2.metric(
            "Triage Priority",
            selected_alert["triage_priority"]
        )

        a3.metric(
            "Model Attack Score",
            f"{selected_alert['attack_probability']:.4f}"
        )

        st.caption(
            "The model attack score is not a calibrated estimate "
            "of real-world attack probability."
        )

        st.write(
            "**Current alert status:**",
            selected_alert["alert_status"]
        )

        st.write(
            "**Detection timestamp (UTC):**",
            selected_alert["analysis_timestamp_utc"]
        )


        # --------------------------------------------------
        # ORIGINAL NETWORK TRAFFIC EVIDENCE
        # --------------------------------------------------

        st.markdown("### Original Network Traffic Evidence")

        feature_columns = list(
            model.named_steps["preprocessor"].feature_names_in_
        )

        network_features = pd.DataFrame({
            "Feature": feature_columns,
            "Observed Value": [
                selected_alert[column]
                for column in feature_columns
            ]
        })

        st.dataframe(
            network_features,
            use_container_width=True,
            hide_index=True
        )


        # --------------------------------------------------
        # DECISION TREE EXPLANATION
        # --------------------------------------------------

        st.markdown("### Machine Learning Detection Explanation")

        investigation = None
        conditions = pd.DataFrame()

        try:

            investigation = investigate_alert(
                model,
                selected_alert
            )

            conditions = investigation["conditions"]

            st.write(
                f"**Decision conditions traversed:** "
                f"{len(conditions)}"
            )

            st.dataframe(
                conditions,
                use_container_width=True,
                hide_index=True
            )

            st.caption(
                "These conditions represent the selected record's "
                "path through the trained Decision Tree. They are "
                "model explanations, not proof of malicious activity."
            )

        except Exception as error:

            st.error(
                f"Could not generate explanation: {error}"
            )


        # --------------------------------------------------
        # ANALYST INVESTIGATION NOTES
        # --------------------------------------------------

        st.markdown("### Analyst Investigation Notes")

        investigation_notes = st.text_area(
            "Record your observations and investigation findings",
            key=f"investigation_notes_{selected_id}",
            placeholder=(
                "Example: Reviewed connection characteristics. "
                "Further validation is required before confirming "
                "malicious activity."
            ),
            height=130
        )

        investigation_actions = st.text_area(
            "Recommended next steps",
            key=f"investigation_actions_{selected_id}",
            placeholder=(
                "Example: Correlate with firewall logs, validate "
                "source and destination context, and review related "
                "network events."
            ),
            height=100
        )


        # --------------------------------------------------
        # INVESTIGATION REPORT EXPORT
        # --------------------------------------------------

        report = f"""
SOC ALERT INVESTIGATION REPORT
========================================

Alert ID: {selected_id}
Prediction: {selected_alert['prediction_label']}
Triage Priority: {selected_alert['triage_priority']}
Model Attack Score: {selected_alert['attack_probability']:.4f}
Detection Timestamp (UTC): {selected_alert['analysis_timestamp_utc']}

NETWORK EVIDENCE
----------------------------------------
{network_features.to_string(index=False)}

DECISION TREE CONDITIONS
----------------------------------------
{
    conditions.to_string(index=False)
    if investigation is not None
    else 'Explanation unavailable'
}

ANALYST INVESTIGATION NOTES
----------------------------------------
{
    investigation_notes
    if investigation_notes.strip()
    else 'No analyst notes entered.'
}

RECOMMENDED NEXT STEPS
----------------------------------------
{
    investigation_actions
    if investigation_actions.strip()
    else 'No recommendations entered.'
}

DISCLAIMER
----------------------------------------
This is a machine-learning-generated potential alert based on
offline NSL-KDD benchmark traffic. It is not a confirmed incident.
Analyst validation is required.
"""

        st.download_button(
            label="Download Investigation Report",
            data=report,
            file_name=f"{selected_id}_investigation_report.txt",
            mime="text/plain"
        )


# --------------------------------------------------
# PERSISTENT SOC INCIDENT MANAGEMENT
# --------------------------------------------------

st.divider()

st.header("Incident Management")

if not alerts.empty:

    incident_alert_ids = alerts["alert_id"].astype(str).tolist()

    incident_id = st.selectbox(
        "Select alert for incident management",
        incident_alert_ids,
        key="incident_management_selector"
    )

    selected_record = alerts[
        alerts["alert_id"].astype(str) == incident_id
    ].iloc[0]


    # --------------------------------------------------
    # LOAD EXISTING INCIDENT
    # --------------------------------------------------

    existing_incident = get_incident(incident_id)

    default_status = (
        existing_incident["status"]
        if existing_incident
        else "New"
    )

    default_notes = (
        existing_incident["analyst_notes"]
        if existing_incident
        else ""
    )

    default_actions = (
        existing_incident["recommended_actions"]
        if existing_incident
        else ""
    )


    # --------------------------------------------------
    # INCIDENT DETAILS
    # --------------------------------------------------

    st.markdown("### Incident Record")

    st.write("**Alert ID:**", incident_id)

    st.write(
        "**Prediction:**",
        selected_record["prediction_label"]
    )

    st.write(
        "**Triage Priority:**",
        selected_record["triage_priority"]
    )


    # --------------------------------------------------
    # INCIDENT STATUS
    # --------------------------------------------------

    status_options = [
        "New",
        "Under Investigation",
        "Escalated",
        "Resolved",
        "False Positive"
    ]

    selected_status = st.selectbox(
        "Incident Status",
        status_options,
        index=(
            status_options.index(default_status)
            if default_status in status_options
            else 0
        ),
        key=f"status_{incident_id}"
    )


    # --------------------------------------------------
    # PERSISTENT ANALYST NOTES
    # --------------------------------------------------

    persistent_notes = st.text_area(
        "Persistent Analyst Notes",
        value=default_notes,
        key=f"persistent_notes_{incident_id}"
    )

    persistent_actions = st.text_area(
        "Recommended Actions",
        value=default_actions,
        key=f"persistent_actions_{incident_id}"
    )


    # --------------------------------------------------
    # SAVE INCIDENT RECORD
    # --------------------------------------------------

    if st.button(
        "Save Incident Record",
        type="primary"
    ):

        save_incident(
            alert_id=incident_id,
            prediction=selected_record["prediction_label"],
            triage_priority=selected_record["triage_priority"],
            attack_score=selected_record["attack_probability"],
            status=selected_status,
            analyst_notes=persistent_notes,
            recommended_actions=persistent_actions
        )

        st.success(
            "Incident record and activity history saved successfully."
        )

        st.rerun()


    # --------------------------------------------------
    # SAVED INCIDENT RECORDS
    # --------------------------------------------------

    st.markdown("### Saved Incident Records")

    incident_records = get_all_incidents()

    if incident_records:

        incident_df = pd.DataFrame(incident_records)

        st.dataframe(
            incident_df,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Download Incident Database Records",
            data=incident_df.to_csv(index=False).encode("utf-8"),
            file_name="soc_incident_records.csv",
            mime="text/csv"
        )

    else:

        st.info(
            "No persistent incident records have been saved yet."
        )


    # --------------------------------------------------
    # INCIDENT ACTIVITY LOG AND AUDIT TRAIL
    # --------------------------------------------------

    st.divider()

    st.subheader("Incident Activity Log & Audit Trail")

    activity_records = get_incident_activity(incident_id)

    if activity_records:

        activity_df = pd.DataFrame(activity_records)

        st.markdown("### Selected Incident History")

        st.caption(
            f"Showing {len(activity_df)} recorded activities "
            f"for incident {incident_id}."
        )

        display_activity_columns = [
            "activity_type",
            "description",
            "previous_value",
            "new_value",
            "performed_at"
        ]

        st.dataframe(
            activity_df[display_activity_columns],
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            label="Download Selected Incident Audit Log",
            data=activity_df.to_csv(index=False).encode("utf-8"),
            file_name=f"{incident_id}_audit_log.csv",
            mime="text/csv"
        )

    else:

        st.info(
            "No activity history is available for this incident yet. "
            "Save an incident record to begin tracking activities."
        )


    # --------------------------------------------------
    # COMPLETE SOC AUDIT HISTORY
    # --------------------------------------------------

    all_activity_records = get_all_activity()

    if all_activity_records:

        all_activity_df = pd.DataFrame(all_activity_records)

        st.markdown("### Complete SOC Audit History")

        st.metric(
            "Total Recorded Activities",
            len(all_activity_df)
        )

        st.dataframe(
            all_activity_df,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            label="Download Complete SOC Audit Log",
            data=all_activity_df.to_csv(index=False).encode("utf-8"),
            file_name="complete_soc_audit_log.csv",
            mime="text/csv"
        )

    else:

        st.info("No SOC audit activities have been recorded yet.")

else:

    st.info(
        "No generated alerts are available for incident management."
    )


# --------------------------------------------------
# INVESTIGATION DATA EXPORT
# --------------------------------------------------

st.divider()

st.subheader("Investigation Data Export")

st.download_button(
    "Download All Traffic Predictions",
    data=predictions.to_csv(index=False).encode("utf-8"),
    file_name="network_traffic_predictions.csv",
    mime="text/csv"
)

st.download_button(
    "Download All Generated Alerts",
    data=alerts.to_csv(index=False).encode("utf-8"),
    file_name="generated_security_alerts.csv",
    mime="text/csv"
)


# --------------------------------------------------
# DASHBOARD FOOTER
# --------------------------------------------------

st.caption(
    "Model: Balanced Decision Tree | "
    "Validation Threshold: 0.5346 | Dataset: NSL-KDD"
)

st.caption(
    "Educational SOC prototype. Analyst validation is required "
    "before treating an alert as a confirmed incident."
)