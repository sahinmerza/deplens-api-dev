import streamlit as st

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

col1, col2 = st.columns(2)

col1.metric("Dependencies scanned",selected_scan["dependency_count"])
col2.metric("Vulnerability findings",selected_scan["finding_count"])