
import pandas as pd

from incident_store import (
    initialize_database,
    save_incident,
    get_incident,
    get_all_incidents
)

ALERTS_FILE = "reports/alerts/generated_alerts.csv"


def main():
    initialize_database()

    alerts = pd.read_csv(ALERTS_FILE)

    if alerts.empty:
        print("No alerts available for testing.")
        return

    alert = alerts.iloc[0]
    alert_id = alert["alert_id"]

    # Create a test incident record.
    save_incident(
        alert_id=alert_id,
        prediction=alert["prediction_label"],
        triage_priority=alert["triage_priority"],
        attack_score=alert["attack_probability"],
        status="Under Investigation",
        analyst_notes="Test incident record. Analyst review pending.",
        recommended_actions=(
            "Review related network events and validate "
            "the observed traffic characteristics."
        )
    )

    print("\nSAVED INCIDENT")
    print("=" * 55)

    incident = get_incident(alert_id)

    for key, value in incident.items():
        print(f"{key}: {value}")

    print("\nTOTAL STORED INCIDENTS:")
    print(len(get_all_incidents()))

    print("\nIncident database test completed successfully.")


if __name__ == "__main__":
    main()