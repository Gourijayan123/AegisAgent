
def investigate_alert(alert: dict):
    """
    Investigate a security alert and recommend a response.
    """

    if not alert:
        return None

    alert_type = alert.get("alert", "UNKNOWN")
    source_ip = alert.get("source_ip", "Unknown")
    severity = alert.get("severity", "UNKNOWN")
    description = alert.get("description", "No details available")

    if alert_type == "POSSIBLE_PORT_SCAN":
        recommendation = (
            "Monitor the source IP and investigate "
            "the connection attempts. Consider blocking "
            "the source if the activity is confirmed malicious."
        )
    else:
        recommendation = (
            "Collect additional network information "
            "and investigate the suspicious activity."
        )

    investigation_report = {
        "incident_type": alert_type,
        "source_ip": source_ip,
        "severity": severity,
        "description": description,
        "recommendation": recommendation,
        "status": "INVESTIGATED",
    }

    return investigation_report
