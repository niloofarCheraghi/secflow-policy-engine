import json
from shared.event_bus import EventBus
from policy_service.policy_validator import load_and_validate_policy
from policy_service.database import SecFlowDatabase
from engine_service.graph_connector import Neo4jConnector
from engine_service.workflow_engine import PolicyWorkflowEngine
from agent_worker.ai_agent import SecurityAgentWorker

def main():
    bus = EventBus()
    db = SecFlowDatabase()
    agent = SecurityAgentWorker(use_mock_llm=True)

    # ۱. سرویس Agent Worker گوش می‌دهد به رویداد ANALYSIS_COMPLETED
    def on_analysis_completed(event):
        data = event["payload"]
        report = data["report"]
        print(f"\n📨 [Event Received: ANALYSIS_COMPLETED] Policy: {report['policy_id']}")

        for finding in report["findings"]:
            if "TRIGGER_AI_AGENT" in finding.get("actions", []):
                print(f"🤖 [Agent Worker] Analyzing critical finding for: {finding['source_user']}...")
                triage = agent.analyze_finding(finding)
                bus.publish("AGENT_TRIAGED", triage)

    # ۲. سرویس Audit Log گوش می‌دهد به نتیجه تحلیل ایجنت
    def on_agent_triaged(event):
        triage = event["payload"]
        print(f"🛡️ [Guardrail Status]: {triage['status']}")
        if triage["status"] == "SUCCESS":
            print("   Summary:", triage["triage_report"]["summary"])

    # ۳. سرویس Engine گوش می‌دهد به رویداد POLICY_TRIGGERED
    def on_policy_triggered(event):
        policy_path = event["payload"]["policy_path"]
        executed_by = event["payload"]["executed_by"]
        print(f"\n📨 [Event Received: POLICY_TRIGGERED] Loading: {policy_path}")

        policy = load_and_validate_policy(policy_path)
        connector = Neo4jConnector()
        paths = connector.find_attack_paths(
            target_role=policy.graph_criteria.target_role,
            max_hops=policy.graph_criteria.max_hops,
            include_disabled=policy.graph_criteria.include_disabled_users
        )

        engine = PolicyWorkflowEngine(policy)
        report = engine.evaluate_paths(paths)
        db.log_execution(policy.policy_id, executed_by, report)
        print(f"✅ [Engine] Finished with state: {report['final_state']} | Findings: {report['findings_count']}")

        bus.publish("ANALYSIS_COMPLETED", {"report": report})

    # اتصال سرویس‌ها به کانال‌های رویداد (Pub/Sub)
    bus.subscribe("POLICY_TRIGGERED", on_policy_triggered)
    bus.subscribe("ANALYSIS_COMPLETED", on_analysis_completed)
    bus.subscribe("AGENT_TRIAGED", on_agent_triaged)

    # شروع زنجیره با انتشار اولین رویداد از سمت Policy Service
    bus.publish("POLICY_TRIGGERED", {
        "policy_path": "policy_service/sample_policy.yaml",
        "executed_by": "admin"
    })

if __name__ == "__main__":
    main()