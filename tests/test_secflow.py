import pytest
from pydantic import ValidationError
from policy_service.policy_validator import SecurityPolicy, load_and_validate_policy
from policy_service.auth import authenticate, has_permission
from engine_service.workflow_engine import PolicyWorkflowEngine, WorkflowState
from agent_worker.ai_agent import SecurityAgentWorker

# ۱. تست اعتبارسنجی فایل قانون YAML (معتبر)
def test_load_valid_policy():
    policy = load_and_validate_policy("policy_service/sample_policy.yaml")
    assert policy.policy_id == "POL-AD-001"
    assert policy.graph_criteria.max_hops == 3

# ۲. تست مقادیر مرزی (Boundary Value Analysis): max_hops نباید منفی یا بالای 10 باشد
def test_policy_invalid_max_hops():
    invalid_data = {
        "policy_id": "POL-BAD",
        "name": "Invalid Policy",
        "description": "Testing boundary failure",
        "graph_criteria": {"target_role": "Domain Admins", "max_hops": 0},
        "risk_scoring": {"base_score": 5.0, "hop_penalty": 1.0, "critical_threshold": 7.0},
        "workflow": {"on_critical": ["LOG_HIGH_ALERT"], "on_warning": ["LOG_WARNING"]}
    }
    with pytest.raises(ValidationError):
        SecurityPolicy(**invalid_data)

# ۳. تست ماشین حالت (State Machine) و محاسبه پویا ریسک
def test_workflow_engine_state_and_scoring():
    policy = load_and_validate_policy("policy_service/sample_policy.yaml")
    engine = PolicyWorkflowEngine(policy)
    
    mock_paths = [
        {"source": "alice@corp.local", "hops": 2},
        {"source": "charlie@corp.local", "hops": 5} # باید حذف شود چون > 3 است
    ]
    report = engine.evaluate_paths(mock_paths)
    
    assert report["final_state"] == WorkflowState.COMPLETED.value
    assert report["findings_count"] == 1
    assert report["findings"][0]["source_user"] == "alice@corp.local"
    assert report["findings"][0]["severity"] == "CRITICAL"

# ۴. تست RBAC و احراز هویت
def test_rbac_permissions():
    admin = authenticate("admin", "admin123")
    viewer = authenticate("auditor", "viewer123")
    
    assert admin is not None and admin["role"] == "ADMIN"
    assert viewer is not None and viewer["role"] == "VIEWER"
    assert has_permission("ADMIN", "WRITE_POLICY") is True
    assert has_permission("VIEWER", "WRITE_POLICY") is False
    assert has_permission("VIEWER", "READ") is True

# ۵. تست Guardrail ایجنت AI
def test_ai_agent_guardrail_success():
    agent = SecurityAgentWorker(use_mock_llm=True)
    finding = {
        "source_user": "alice@corp.local",
        "target_role": "Domain Admins",
        "hops": 2,
        "risk_score": 8.0,
        "severity": "CRITICAL"
    }
    result = agent.analyze_finding(finding)
    assert result["status"] == "SUCCESS"
    assert len(result["triage_report"]["remediation_steps"]) 