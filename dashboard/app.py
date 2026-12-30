import streamlit as st

import pandas as pd

from dashboard.api_client import (DepLensAPI,APIError)

st.set_page_config(page_title="DepLens",page_icon="🛡️",layout="wide")

api = DepLensAPI()

st.title("DepLens")
st.caption("Dependency intelligence and vulnerability prioritization")

# Backend connectivity
try:
    api.get_readiness()
except APIError as exc:
    st.error(str(exc))
    st.button("Retry connection")
    st.stop()

st.sidebar.success("Backend connected")

# Project creation
st.sidebar.header("Projects")

with st.sidebar.form("create_project"):

    name = st.text_input("Project name",max_chars=255)
    description = st.text_area("Description",max_chars=2000)
    submitted = st.form_submit_button("Create project")


if submitted:
    if not name.strip():
        st.sidebar.error("Enter a project name")
    else:
        try:
            project = api.create_project(name.strip(),description.strip() or None)

            st.session_state["active_project_id"] = project["id"]

            st.session_state["notice"] = ("Project created successfully")

            st.rerun()
        except APIError as exc:
            st.sidebar.error(str(exc))

# Project retrieval
try:
    projects = api.get_projects()
except APIError as exc:
    st.error(str(exc))
    st.stop()

if "notice" in st.session_state:
    st.success(st.session_state.pop("notice"))

if not projects:
    st.info("Create your first project using the sidebar.")
    st.stop()

project_map = {project["id"]: project for project in projects}

if st.session_state.get("active_project_id") not in project_map:
    st.session_state["active_project_id"] = next(iter(project_map))

project_id = st.sidebar.selectbox(
    "Active project",
    options=list(project_map),
    format_func=lambda item: project_map[item]["name"],
    key="active_project_id"
)

project = project_map[project_id]

# Selected project
st.subheader(project["name"])

st.caption(f"Project ID: {project_id}")

if project["description"]:
    st.text(project["description"])

st.divider()

st.subheader("Run a new scan")

with st.form(f"scan_upload_{project_id}"):

    uploaded_file = st.file_uploader("Upload a pinned requirements file",type=["txt"])

    st.caption(
        "Maximum file size: 256 KiB. "
        "Maximum 100 unique dependencies."
    )

    scan_submitted = st.form_submit_button(
        "Run vulnerability scan",
        type="primary"
    )

if scan_submitted:
    if uploaded_file is None:
        st.warning("Upload a requirements file first.")
    else:
        try:
            with st.spinner(
                "Scanning dependencies and retrieving "
                "vulnerability intelligence..."
            ):

                result = api.run_scan(
                    project_id,
                    uploaded_file.name,
                    uploaded_file.getvalue()
                )

            st.session_state["active_scan_id"] = (result["scan_id"])

            st.session_state["notice"] = (
                f"Scan completed: "
                f"{result['dependency_count']} dependencies, "
                f"{result['finding_count']} vulnerability findings."
            )

            st.rerun()

        except APIError as exc:
            if isinstance(exc.detail, dict):
                st.error(exc.detail.get("message","Scan request failed"))

                for error in exc.detail.get("errors", []):
                    st.write(
                        f"Line {error['line']}: "
                        f"{error['error']}"
                    )

            else:
                st.error(str(exc))

st.divider()
st.subheader("Scan history")

try:
    scans = api.get_project_scans(project_id)

except APIError as exc:
    st.error(str(exc))
    st.stop()

if not scans:
    st.info(
        "No scans available for this project. "
        "Upload a manifest to run your first scan."
    )
    st.stop()

scan_map = {scan["scan_id"]: scan for scan in scans}

if st.session_state.get("active_scan_id") not in scan_map:
    st.session_state["active_scan_id"] = next(iter(scan_map))

def scan_label(scan_id):
    scan = scan_map[scan_id]

    return (
        f"#{scan_id} — "
        f"{scan['manifest_filename']} — "
        f"{scan['status'].title()}"
    )

scan_id = st.selectbox(
    "Select a scan",
    options=list(scan_map),
    format_func=scan_label,
    key="active_scan_id"
)

selected_scan = scan_map[scan_id]

st.caption(
    f"Scan ID: {scan_id} | "
    f"Started: {selected_scan['scanned_at']}"
)

if selected_scan["status"] != "completed":

    st.warning(
        f"This scan has status: "
        f"{selected_scan['status']}."
    )
    st.stop()

st.success("Scan completed")

st.divider()
st.subheader("Security overview")

try:
    summary = api.get_scan_summary(scan_id)

except APIError as exc:
    st.error(str(exc))
    st.stop()

max_score = summary["max_risk_score"]
average_score = summary["average_risk_score"]

col1, col2, col3, col4 = st.columns(4)

col1.metric("Dependencies",summary["dependency_count"])
col2.metric("Vulnerability findings",summary["finding_count"])
col3.metric("Outdated packages",summary["outdated_count"])
col4.metric("Maximum risk score",f"{max_score:.2f}" if max_score is not None else "N/A")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Vulnerable packages",summary["vulnerable_dependency_count"])
col2.metric("High / Critical findings",summary["high_risk_count"])
col3.metric("KEV-listed findings",summary["kev_count"])
col4.metric("Average risk score",f"{average_score:.2f}" if average_score is not None else "N/A")

st.subheader("Risk data completeness")

total_findings = summary["finding_count"]
incomplete = summary["incomplete_findings"]
complete = total_findings - incomplete

if total_findings > 0:

    completeness = complete / total_findings

    st.progress(completeness)

    st.caption(
        f"{complete} of {total_findings} findings "
        f"have complete risk data "
        f"({completeness:.1%})."
    )

    st.caption(
        f"Numerical risk scores available for "
        f"{summary['scored_findings']} of "
        f"{total_findings} findings."
    )

    if incomplete > 0:

        st.warning(
            f"{incomplete} findings contain "
            "incomplete risk intelligence."
        )
else:
    st.info("No vulnerability findings were identified.")

st.subheader("Risk distribution")
risk_distribution = summary["risk_distribution"]

if risk_distribution:
    risk_df = pd.DataFrame(risk_distribution)

    st.bar_chart(
        risk_df,
        x="risk_tier",
        y="finding_count",
        x_label="Risk tier",
        y_label="Number of findings"
    )
else:
    st.info("No risk distribution available.")

st.divider()
st.subheader("Dependency inventory")

outdated_only = st.checkbox("Show only outdated packages")

try:
    dependencies = api.get_dependencies(scan_id,outdated_only=outdated_only)

except APIError as exc:
    st.error(str(exc))
    st.stop()

if dependencies:
    dependency_df = pd.DataFrame(dependencies)

    dependency_df["status"] = (
        dependency_df["is_outdated"]
        .map({
            True: "Outdated",
            False: "Up to date"
        })
        .fillna("Unknown")
    )

    dependency_df["latest_version"] = (
        dependency_df["latest_version"]
        .fillna("Unknown")
    )

    display_df = dependency_df[
        [
            "package_name",
            "installed_version",
            "latest_version",
            "status",
            "vulnerability_count"
        ]
    ].rename(
        columns={
            "package_name": "Package",
            "installed_version": "Installed",
            "latest_version": "Latest",
            "status": "Status",
            "vulnerability_count": "Findings"
        }
    )

    st.dataframe(display_df,hide_index=True,width="stretch")
else:
    st.info("No dependencies match the selected filter.")

st.divider()
st.subheader("Vulnerability Explorer")

filter_col1, filter_col2, filter_col3 = st.columns(3)

with filter_col1:
    risk_tiers = [
        item["risk_tier"]
        for item in summary["risk_distribution"]
    ]

    selected_tier = st.selectbox(
        "Risk tier",
        ["All"] + sorted(set(risk_tiers)),
    )

    package_filter = st.text_input(
        "Package name",
        placeholder="e.g. urllib3",
    )

with filter_col2:
    min_score = st.slider(
        "Minimum risk score (0 = no filter)",
        min_value=0,
        max_value=100,
        value=0,
    )

    kev_filter = st.selectbox(
        "KEV status",
        ["All", "Listed", "Not listed"],
    )

with filter_col3:
    sort_options = {
        "Risk score": "risk_score",
        "CVSS score": "cvss_score",
        "EPSS score": "epss_score",
        "Package name": "package_name",
    }

    sort_label = st.selectbox("Sort by",list(sort_options),)

    sort_direction = st.selectbox(
        "Sort direction",
        ["Descending", "Ascending"],
    )

page_size = st.selectbox(
    "Maximum findings to display",
    [25, 50, 100],
    index=2,
)

kev_mapping = {
    "All": None,
    "Listed": True,
    "Not listed": False,
}

finding_filters = {
    "risk_tier": None if selected_tier == "All" else selected_tier,
    "min_risk_score": min_score if min_score > 0 else None,
    "is_kev": kev_mapping[kev_filter],
    "package_name": package_filter.strip() or None,
    "sort_by": sort_options[sort_label],
    "sort_order": (
        "desc" if sort_direction == "Descending" else "asc"
    ),
    "limit": page_size,
}

try:
    findings_response = api.get_findings(
        scan_id,
        offset=0,
        **finding_filters,
    )
except APIError as exc:
    st.error(f"Unable to retrieve findings: {exc}")
    st.stop()

findings = findings_response["items"]
total_findings = findings_response["total"]
st.caption(
    f"Showing {len(findings)} of "
    f"{total_findings} matching vulnerability findings"
)

if total_findings > len(findings):
    st.info("Refine the filters to narrow down the results.")

else:
    def format_kev(value):
        if value is None:
            return "Unknown"

        return "Yes" if value else "No"

    findings_df = pd.DataFrame([
        {
            "Package": finding["package_name"],
            "Installed": finding["installed_version"],
            "Advisory": finding["advisory_id"],
            "Risk tier": finding["risk_tier"],
            "Risk score": finding["risk_score"],
            "CVSS": finding["cvss_score"],
            "EPSS": finding["epss_score"],
            "KEV": format_kev(finding["is_kev"]),
            "Candidate fixes": ", ".join(
                finding["fixed_versions"] or []
            ) or "Not available",
        }
        for finding in findings
    ])

    st.dataframe(findings_df,hide_index=True,width="stretch",height=450,)

    st.caption(
        "Candidate fixed versions are advisory-specific "
        "and do not guarantee that all package vulnerabilities "
        "will be resolved."
    )

if findings:
    st.subheader("Vulnerability Details")

    finding_map = {finding["id"]: finding for finding in findings}

    selected_finding_id = st.selectbox(
        "Select a vulnerability",
        options=list(finding_map),
        format_func=lambda finding_id: (
            f"{finding_map[finding_id]['package_name']} — "
            f"{finding_map[finding_id]['advisory_id']}"
        ),
    )

    finding = finding_map[selected_finding_id]

    st.markdown(f"**{finding['advisory_id']}**")

    st.write(finding["summary"] or "No summary available.")

    detail_col1, detail_col2, detail_col3 = st.columns(3)

    with detail_col1:
        st.metric("Risk score", finding["risk_score"] or (
            0 if finding["risk_score"] == 0 else "N/A"
        ))

    with detail_col2:
        st.metric(
            "Severity",
            finding["severity"] or "Unknown",
        )

    with detail_col3:
        st.metric(
            "KEV listed",
            format_kev(finding["is_kev"]),
        )

    st.write(
        "**CVE identifiers:**",
        ", ".join(finding["cve_ids"] or []) or "None",
    )

    st.write(
        "**Aliases:**",
        ", ".join(finding["aliases"] or []) or "None",
    )

    st.write(
        "**Candidate fixed versions:**",
        ", ".join(finding["fixed_versions"] or [])
        or "Not available",
    )

    st.write(
        "**EPSS score date:**",
        finding["epss_score_date"] or "Unknown",
    )

    if finding["risk_data_complete"] is not True:
        st.warning(
            "Some risk intelligence is missing. "
            "Interpret the risk score accordingly."
        )

st.divider()
st.subheader("Historical Risk Trends")

try:
    trends = api.get_project_trends(project_id)
except APIError as exc:
    st.error(f"Unable to retrieve historical trends: {exc}")
    st.stop()

if not trends:
    st.info("No completed scans available.")

elif len(trends) == 1:
    st.info(
        "Complete another scan to start tracking "
        "changes in project risk."
    )

else:
    trends_df = pd.DataFrame(trends)

    trends_df["scanned_at"] = pd.to_datetime(
        trends_df["scanned_at"],utc=True,)

    trends_df["average_risk_score"] = pd.to_numeric(
        trends_df["average_risk_score"])

    trends_df = trends_df.sort_values("scanned_at")

    st.caption(
        f"Showing the latest {len(trends_df)} completed scans.")

    chart_df = trends_df.rename(columns={
        "scanned_at": "Scan date",
        "finding_count": "Total findings",
        "high_risk_count": "High-risk findings",
        "kev_count": "KEV findings",
        "outdated_count": "Outdated dependencies",
        "average_risk_score": "Average risk score",
    })

    st.markdown("#### Vulnerability exposure")

    st.line_chart(
        chart_df,
        x="Scan date",
        y=[
            "Total findings",
            "High-risk findings",
            "KEV findings",
        ],
    )

    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.markdown("#### Outdated dependencies")

        st.line_chart(chart_df,x="Scan date",y="Outdated dependencies",)

    with chart_col2:
        st.markdown("#### Average risk score")

        if chart_df["Average risk score"].notna().any():
            st.line_chart(chart_df,x="Scan date",y="Average risk score",)
        else:
            st.info("No historical risk scores available.")

    st.caption(
        "Changes may reflect dependency updates, manifest "
        "changes or newly available vulnerability intelligence."
    )