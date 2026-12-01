import streamlit as st
import pandas as pd
import json
import os

from streamlit_autorefresh import st_autorefresh
from detection_engine import detect_failed_logins


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="Mini SIEM Dashboard",
    layout="wide"
)

# Automatic refresh every 3 seconds
st_autorefresh(interval=3000, key="siem_refresh")


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

LOG_FILE = "logs/auth.log"

st.title("Mini-SIEM: Security Monitoring Dashboard")
st.subheader("Real-Time Security Event Monitoring")


# --------------------------------------------------
# SIDEBAR SETTINGS
# --------------------------------------------------

st.sidebar.header("Detection Settings")

ALERT_THRESHOLD = st.sidebar.number_input(
    "Failed login alert threshold",
    min_value=1,
    max_value=20,
    value=3
)


# --------------------------------------------------
# LOG INGESTION AND NORMALIZATION
# --------------------------------------------------

events = []
invalid_lines = 0

if os.path.exists(LOG_FILE):

    with open(LOG_FILE, "r", encoding="utf-8") as file:

        for line in file:

            try:
                event = json.loads(line)

                if not isinstance(event, dict):
                    invalid_lines += 1
                    continue

                events.append({
                    "timestamp": event.get("timestamp", "Unknown"),
                    "username": str(event.get("username", "Unknown")),
                    "source_ip": str(event.get("source_ip", "Unknown")),
                    "event_type": str(event.get("event_type", "Unknown")),
                    "status": str(
                        event.get("status", "unknown")
                    ).strip().lower()
                })

            except (json.JSONDecodeError, TypeError):
                invalid_lines += 1

    df = pd.DataFrame(events)


    # --------------------------------------------------
    # SECURITY OVERVIEW
    # --------------------------------------------------

    if not df.empty:

        total_events = len(df)

        successful_logins = (
            df["status"] == "success"
        ).sum()

        failed_logins = (
            df["status"] == "failed"
        ).sum()

        st.subheader("Security Overview")

        col1, col2, col3 = st.columns(3)

        col1.metric("Total Events", total_events)
        col2.metric("Successful Logins", successful_logins)
        col3.metric("Failed Logins", failed_logins)

        st.caption(
            f"Invalid log entries skipped: {invalid_lines}"
        )


        # --------------------------------------------------
        # LOGIN ACTIVITY
        # --------------------------------------------------

        st.subheader("Login Activity Chart")

        st.bar_chart(df["status"].value_counts())


        # --------------------------------------------------
        # FAILED LOGIN ANALYSIS
        # --------------------------------------------------

        failed_df = df[
            df["status"] == "failed"
        ].copy()

        st.subheader("Failed Logins by Source IP")

        if not failed_df.empty:

            ip_counts = failed_df["source_ip"].value_counts()

            st.bar_chart(ip_counts)


            # --------------------------------------------------
            # TOP SOURCE IP ADDRESSES
            # --------------------------------------------------

            st.subheader("Top Source IP Addresses")

            top_ips = ip_counts.head(10).reset_index()

            top_ips.columns = [
                "Source IP",
                "Failed Attempts"
            ]

            st.dataframe(
                top_ips,
                use_container_width=True
            )


            # --------------------------------------------------
            # DETECTION ENGINE
            # --------------------------------------------------

            alerts, detection_counts = detect_failed_logins(
                LOG_FILE,
                ALERT_THRESHOLD
            )


            # --------------------------------------------------
            # SECURITY ALERTS WITH SEVERITY
            # --------------------------------------------------

            st.subheader("Security Alerts")

            if alerts:

                st.error(
                    f"{len(alerts)} detection alert(s) generated!"
                )

                updated_alerts = []

                for alert in alerts:

                    source_ip = alert["source_ip"]

                    # Use the latest total failed-attempt count
                    attempts = detection_counts.get(
                        source_ip,
                        alert["failed_attempts"]
                    )

                    # Classify alert severity
                    if attempts >= 10:
                        severity = "HIGH"

                    elif attempts >= 5:
                        severity = "MEDIUM"

                    else:
                        severity = "LOW"

                    updated_alerts.append({
                        "source_ip": source_ip,
                        "username": alert["username"],
                        "failed_attempts": attempts,
                        "severity": severity
                    })

                alert_df = pd.DataFrame(updated_alerts)

                # Display individual alerts
                for _, alert in alert_df.iterrows():

                    severity = alert["severity"]

                    message = (
                        f"{alert['source_ip']} | "
                        f"{alert['failed_attempts']} failed attempts"
                    )

                    if severity == "HIGH":

                        st.error(
                            f"HIGH ALERT: {message}"
                        )

                    elif severity == "MEDIUM":

                        st.warning(
                            f"MEDIUM ALERT: {message}"
                        )

                    else:

                        st.info(
                            f"LOW ALERT: {message}"
                        )

                st.dataframe(
                    alert_df,
                    use_container_width=True
                )

            else:

                st.success(
                    "No detection alerts found."
                )


            # --------------------------------------------------
            # SUSPICIOUS IP ADDRESSES
            # --------------------------------------------------

            suspicious_ips = ip_counts[
                ip_counts >= ALERT_THRESHOLD
            ]

            if not suspicious_ips.empty:

                st.error(
                    f"{len(suspicious_ips)} suspicious IP "
                    "address(es) detected!"
                )

        else:

            st.info("No failed login attempts found.")

            st.subheader("Security Alerts")

            st.success("No detection alerts found.")


        # --------------------------------------------------
        # RECENT SECURITY EVENTS
        # --------------------------------------------------

        st.subheader("Recent Security Events")

        st.dataframe(
            df.tail(20).iloc[::-1],
            use_container_width=True
        )


    else:

        st.warning(
            "No valid log data found. "
            "Start the log generator first."
        )


else:

    st.warning(
        "Log file not found. "
        "Start the log generator first."
    )
