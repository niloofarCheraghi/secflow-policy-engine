import streamlit as st
import yaml
import pandas as pd
from policy_service.auth import authenticate, has_permission
from policy_service.policy_validator import SecurityPolicy
from policy_service.database import SecFlowDatabase
from engine_service.graph_connector import Neo4jConnector
from engine_service.workflow_engine import PolicyWorkflowEngine
from agent_worker.ai_agent import SecurityAgentWorker
from shared.event_bus import EventBus

# تنظیمات صفحه برای حالت عریض و حرفه‌ای
st.set_page_config(
    page_title="SecFlow-IDE | Security Policy Engine",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# استایل سفارشی (CSS) برای ظاهر تمیزتر و مدرن‌تر
st.markdown("""
    <style>
    .metric-card {
        background-color: #f8f9fa;
        border-radius: 10px;
        padding: 15px;
        border-left: 5px solid #0d6efd;
    }
    .stTabs [data-baseweb="tab-list"] {
        gap: 24px;
    }
    .stTabs [data-baseweb="tab"] {
        height: 50px;
        font-weight: 600;
    }
    </style>
""", unsafe_allow_html=True)

# مدیریت وضعیت لاگین
if "user" not in st.session_state:
    st.session_state.user = None

# ---------------- صفحه ورود (Login) ----------------
if st.session_state.user is None:
    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        st.markdown("<br><br>", unsafe_allow_html=True)
        st.title("🛡️ SecFlow-IDE")
        st.caption("Enterprise Programmable Security Policy & Attack-Path Workflow Engine")
        st.divider()
        with st.form("login_form"):
            username = st.text_input("Username", placeholder="admin or auditor")
            password = st.text_input("Password", type="password", placeholder="admin123 or viewer123")
            submit = st.form_submit_button("Sign In", use_container_width=True, type="primary")
            if submit:
                user = authenticate(username.strip(), password.strip())
                if user:
                    st.session_state.user = user
                    st.rerun()
                else:
                    st.error("Invalid username or password.")
    st.stop()

# ---------------- داشبورد اصلی ----------------
user = st.session_state.user
db = SecFlowDatabase()

with st.sidebar:
    st.title("🛡️ SecFlow-IDE")
    st.markdown(f"**User:** `{user['username']}`  \n**Role:** `{user['role']}`")
    st.divider()
    
    # سوییچ برای نمایش داده‌های دمو در صورت خالی بودن دیتابیس Neo4j
    demo_mode = st.toggle(
        "Use Simulation Graph Data",
        value=True,
        help="اگر دیتابیس Neo4j شما فعلاً خالی است، این گزینه را روشن نگه دارید تا مسیرهای حمله نمونه را ببینید."
    )
    st.divider()
    if st.button("🚪 Logout", use_container_width=True):
        st.session_state.user = None
        st.rerun()

tab1, tab2, tab3 = st.tabs(["⚡ Policy IDE & Execution", "📜 Audit Logs & History", "ℹ️ Architecture Info"])

# ---------------- تب ۱: ادیتور و اجرای موتور ----------------
with tab1:
    with open("policy_service/sample_policy.yaml", "r", encoding="utf-8") as f:
        default_yaml = f.read()

    can_edit = has_permission(user["role"], "WRITE_POLICY")
    
    col_editor, col_info = st.columns([3, 1])
    with col_editor:
        st.subheader("Declarative Policy DSL (YAML)")
        yaml_text = st.text_area(
            "Edit security policy rules (Zero Hardcoded Logic):",
            value=default_yaml,
            height=290,
            disabled=not can_edit,
            label_visibility="collapsed"
        )
    with col_info:
        st.subheader("Quick Guide")
        st.info(
            "**1.** Edit `max_hops` or `critical_threshold`.  \n"
            "**2.** Click **Validate & Run**.  \n"
            "**3.** View State Machine, Findings & AI Triage."
        )
        if not can_edit:
            st.warning("🔒 **Read-Only Mode:** Only `ADMIN` can modify or run policies.")

    run_clicked = st.button("🚀 Validate & Run Workflow Engine", type="primary", disabled=not can_edit)

    if run_clicked:
        try:
            raw_data = yaml.safe_load(yaml_text)
            policy = SecurityPolicy(**raw_data)
            db.save_policy(policy.policy_id, policy.name, yaml_text)

            # انتشار رویداد
            bus = EventBus()
            bus.publish("POLICY_TRIGGERED", {"policy_id": policy.policy_id, "user": user["username"]})

            # دریافت مسیرها (از دمو یا از Neo4j واقعی)
            if demo_mode:
                paths = [
                    {"source": "alice@corp.local", "hops": 2, "path_nodes": ["alice", "IT_Support", policy.graph_criteria.target_role]},
                    {"source": "bob@corp.local", "hops": 3, "path_nodes": ["bob", "Helpdesk", "Server_Admins", policy.graph_criteria.target_role]},
                    {"source": "charlie@corp.local", "hops": 5, "path_nodes": ["charlie", "Users", "Support", "Ops", "Tier2", policy.graph_criteria.target_role]}
                ]
            else:
                connector = Neo4jConnector()
                paths = connector.find_attack_paths(
                    target_role=policy.graph_criteria.target_role,
                    max_hops=policy.graph_criteria.max_hops,
                    include_disabled=policy.graph_criteria.include_disabled_users
                )

            engine = PolicyWorkflowEngine(policy)
            report = engine.evaluate_paths(paths)
            db.log_execution(policy.policy_id, user["username"], report)

            st.divider()
            st.subheader(f"📊 Execution Dashboard — Policy `{policy.policy_id}`")

            # کارت‌های آماری (KPIs)
            critical_count = sum(1 for f in report["findings"] if f["severity"] == "CRITICAL")
            k1, k2, k3, k4 = st.columns(4)
            k1.metric("Final State", report["final_state"])
            k2.metric("Detected Paths", report["findings_count"])
            k3.metric("Critical Alerts", critical_count, delta_color="inverse")
            k4.metric("Critical Threshold", f"{policy.risk_scoring.critical_threshold} / 10")

            # نمودار واقعی ماشین حالت (State Machine)
            st.markdown("#### 🔄 Finite State Machine Execution Trace")
            dot_graph = "digraph G { rankdir=LR; node [shape=box, style=\"rounded,filled\", fillcolor=\"#e7f1ff\", color=\"#0d6efd\", fontname=\"Arial\"]; "
            for step in report["state_transitions"]:
                src, dst = [s.strip() for s in step.split("->")]
                dot_graph += f'"{src}" -> "{dst}"; '
            dot_graph += "}"
            st.graphviz_chart(dot_graph)

            # جدول حرفه‌ای یافته‌ها
            st.markdown("#### 🚨 Attack-Path Findings")
            if report["findings"]:
                df_findings = pd.DataFrame(report["findings"])
                st.dataframe(df_findings, use_container_width=True, hide_index=True)

                # بخش تحلیل ایجنت AI
                agent = SecurityAgentWorker(use_mock_llm=True)
                st.markdown("#### 🤖 Agentic AI Triage & Guardrail Output")
                for finding in report["findings"]:
                    if "TRIGGER_AI_AGENT" in finding.get("actions", []):
                        triage = agent.analyze_finding(finding)
                        with st.expander(f"🛡️ {finding['source_user']} — Risk Score: {finding['risk_score']} ({triage['status']})", expanded=True):
                            if triage["status"] == "SUCCESS":
                                tr = triage["triage_report"]
                                st.markdown(f"**Summary:** {tr['summary']}")
                                st.markdown("**Recommended Remediation Steps:**")
                                for step in tr["remediation_steps"]:
                                    st.markdown(f"- {step}")
                            else:
                                st.error(triage["error"])
            else:
                st.warning("No attack paths matched the policy criteria. (Try turning on **Use Simulation Graph Data** in the sidebar).")

        except Exception as e:
            st.error(f"❌ Policy Validation / Execution Error:\n{e}")

# ---------------- تب ۲: تاریخچه لاگ‌ها ----------------
with tab2:
    st.subheader("System Audit Logs (SQLite Persistence)")
    logs = db.get_audit_logs()
    if logs:
        st.dataframe(pd.DataFrame(logs), use_container_width=True, hide_index=True)
    else:
        st.info("No executions logged yet. Run a policy from the first tab.")

# ---------------- تب ۳: معماری سیستم ----------------
with tab3:
    st.subheader("Event-Driven Microservices Architecture")
    st.markdown("""
    - **Policy Service:** YAML DSL Parser, Pydantic Schema Validator, SQLite CRUD & RBAC (`ADMIN` / `VIEWER`).
    - **Workflow Engine Service:** Dynamic Finite State Machine (`IDLE` → `COMPLETED`) & Neo4j Cypher Connector.
    - **Agent Worker:** Pre-processing Sanitizer, AI Triage Engine & Pydantic Post-processing Guardrail.
    - **Event Bus:** Redis Pub/Sub broker with automatic local fallback.
    """)
    