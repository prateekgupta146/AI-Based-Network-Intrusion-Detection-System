from incident_store import (
    initialize_database,
    save_incident,
    get_incident,
    get_incident_activity
)

print("=" * 60)
print("INCIDENT ACTIVITY LOG TEST")
print("=" * 60)

initialize_database()

test_alert_id = "NIDS-AUDIT-TEST-001"

# STEP 1: Create a test incident.
save_incident(
    alert_id=test_alert_id,
    prediction="Potential Attack",
    triage_priority="High",
    attack_score=0.95,
    status="New",
    analyst_notes="Initial analyst review.",
    recommended_actions="Review related network events."
)

print("\nSTEP 1: Incident created.")

# STEP 2: Update the incident.
save_incident(
    alert_id=test_alert_id,
    prediction="Potential Attack",
    triage_priority="High",
    attack_score=0.95,
    status="Under Investigation",
    analyst_notes="Suspicious network activity requires further review.",
    recommended_actions="Correlate with firewall and endpoint logs."
)

print("STEP 2: Incident updated.")

# STEP 3: Retrieve incident.
incident = get_incident(test_alert_id)

print("\nCURRENT INCIDENT:")
print("Alert ID:", incident["alert_id"])
print("Status:", incident["status"])
print("Analyst Notes:", incident["analyst_notes"])
print("Recommended Actions:", incident["recommended_actions"])

# STEP 4: Retrieve activity history.
activities = get_incident_activity(test_alert_id)

print("\nACTIVITY HISTORY:")
for activity in activities:
    print("-" * 50)
    print("Activity:", activity["activity_type"])
    print("Description:", activity["description"])
    print("Previous Value:", activity["previous_value"])
    print("New Value:", activity["new_value"])
    print("Timestamp:", activity["performed_at"])

print("\nTotal activity records:", len(activities))

if len(activities) >= 4:
    print("\nSUCCESS: Incident activity log is working.")
else:
    print("\nWARNING: Expected activity records were not generated.")