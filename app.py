import streamlit as st
import ipaddress
import pandas as pd
import requests

from src.services.virustotal import check_ip as vt_check
from src.services.abuseipdb import check_ip as abuse_check


st.set_page_config(
    page_title="CyberIntel Hub",
    page_icon="🛡️",
    layout="wide"
)

st.title("CyberIntel Hub")
st.caption("Cyber Threat Intelligence Platform")

# Navigation
st.sidebar.title("Navigation")

page = st.sidebar.radio(
    "Select a module",
    [
        "Dashboard",
        "IP Investigation",
        "Domain Investigation",
        "Threat Actors",
        "File Hash Investigation"
    ]
)

# Dashboard
if page == "Dashboard":

    st.header("Threat Intelligence Overview")

    st.markdown("""
    Welcome to CyberIntel Hub.

    This platform combines multiple threat intelligence
    sources to investigate indicators of compromise (IOCs).
    """)

    col1, col2 = st.columns(2)

    col1.metric("Integrated Intelligence Sources", 2)
    col2.metric("Available Investigation Modules", 1)

    st.subheader("Intelligence Sources")

    st.write("VirusTotal")
    st.write("AbuseIPDB")

    st.info("Select IP Investigation to begin.")


# IP Investigation
elif page == "IP Investigation":

    st.header("IP Address Investigation")

    ip = st.text_input(
        "Enter an IP address",
        placeholder="8.8.8.8"
    )

    if st.button("Investigate", type="primary"):

        try:
            address = ipaddress.ip_address(ip.strip())

        except ValueError:
            st.error("Please enter a valid IP address.")
            st.stop()

        if not address.is_global:
            st.warning("Please enter a public IP address.")
            st.stop()

        with st.spinner("Collecting threat intelligence..."):

            try:
                vt_result = vt_check(str(address))
            except requests.RequestException:
                vt_result = {"error": "VirusTotal connection failed."}

            try:
                abuse_result = abuse_check(str(address))
            except requests.RequestException:
                abuse_result = {"error": "AbuseIPDB connection failed."}

        st.subheader(f"Investigation Results: {address}")

        # VirusTotal
        st.divider()
        st.subheader("VirusTotal Intelligence")

        if "error" in vt_result:

            st.error(vt_result["error"])

        else:

            attributes = vt_result.get(
                "data", {}
            ).get("attributes", {})

            stats = attributes.get(
                "last_analysis_stats", {}
            )

            col1, col2, col3, col4 = st.columns(4)

            col1.metric("Malicious", stats.get("malicious", "N/A"))
            col2.metric("Suspicious", stats.get("suspicious", "N/A"))
            col3.metric("Harmless", stats.get("harmless", "N/A"))
            col4.metric("Undetected", stats.get("undetected", "N/A"))

            if stats:
                chart_data = pd.DataFrame(
                    list(stats.items()),
                    columns=["Category", "Detections"]
                )

                st.bar_chart(
                    chart_data.set_index("Category")
                )

            st.write(
                "Network Owner:",
                attributes.get("as_owner", "Unknown")
            )

            st.write(
                "Country:",
                attributes.get("country", "Unknown")
            )

        # AbuseIPDB
        st.divider()
        st.subheader("AbuseIPDB Intelligence")

        if "error" in abuse_result:

            st.error(abuse_result["error"])

        else:

            data = abuse_result.get("data", {})

            score = data.get("abuseConfidenceScore")

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "Abuse Confidence",
                f"{score}%" if score is not None else "N/A"
            )

            col2.metric(
                "Total Reports",
                data.get("totalReports", "N/A")
            )

            col3.metric(
                "Distinct Reporters",
                data.get("numDistinctUsers", "N/A")
            )

            if score is not None:
                st.progress(score / 100)

            st.write("ISP:", data.get("isp"))
            st.write("Country:", data.get("countryCode"))
            st.write("Domain:", data.get("domain"))
            st.write("Usage Type:", data.get("usageType"))
            st.write("Whitelisted:", data.get("isWhitelisted"))
            st.write("Tor Network:", data.get("isTor"))
            st.write("Last Report:", data.get("lastReportedAt"))

        # Raw intelligence
        with st.expander("View Raw VirusTotal Intelligence"):
            st.json(vt_result)

        with st.expander("View Raw AbuseIPDB Intelligence"):
            st.json(abuse_result)


# Future modules
else:

    st.header(page)
    st.info("This module is currently under development.")
