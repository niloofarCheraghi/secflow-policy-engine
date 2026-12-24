from enum import Enum
from typing import List, Dict, Any
import sys
import os

# اضافه کردن مسیر ریشه پروژه برای ایمپورت کردن ماژول‌های سرویس دیگر
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from policy_service.policy_validator import SecurityPolicy, load_and_validate_policy

# ۱. تعریف وضعیت‌های ماشین حالت (Finite State Machine)
class WorkflowState(str, Enum):
    IDLE = "IDLE"
    VALIDATING_POLICY = "VALIDATING_POLICY"
    SCANNING_GRAPH = "SCANNING_GRAPH"
    EVALUATING_RISK = "EVALUATING_RISK"
    DECIDING_ACTIONS = "DECIDING_ACTIONS"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"

class PolicyWorkflowEngine:
    def __init__(self, policy: SecurityPolicy):
        self.policy = policy
        self.state = WorkflowState.IDLE
        self.execution_trace: List[str] = []
        self._transition(WorkflowState.VALIDATING_POLICY)

    def _transition(self, new_state: WorkflowState):
        """تغییر وضعیت ماشین حالت و ثبت تاریخچه برای گزارش‌دهی و دیاگرام Statechart"""
        self.execution_trace.append(f"{self.state.value} -> {new_state.value}")
        self.state = new_state

    def calculate_dynamic_risk(self, hops: int) -> float:
        """محاسبه پویا امتیاز ریسک بر اساس فرمول تعریف‌شده در فایل قانون کاربر"""
        base = self.policy.risk_scoring.base_score
        penalty = self.policy.risk_scoring.hop_penalty
        max_h = self.policy.graph_criteria.max_hops
        
        # هر چه مسیر کوتاه‌تر باشد (hops کمتر از max_hops)، جریمه بیشتری به امتیاز پایه اضافه می‌شود
        proximity_factor = max(0, (max_h - hops + 1))
        score = min(10.0, base + (proximity_factor * penalty))
        return round(score, 2)

    def evaluate_paths(self, detected_paths: List[Dict[str, Any]]) -> Dict[str, Any]:
        """اجرای کل گردش کار روی مسیرهای پیدا شده از گراف"""
        if not self.policy.enabled:
            self._transition(WorkflowState.COMPLETED)
            return {"status": "SKIPPED", "reason": "Policy is disabled"}

        self._transition(WorkflowState.SCANNING_GRAPH)
        results = []
        triggered_actions = set()

        self._transition(WorkflowState.EVALUATING_RISK)
        for path in detected_paths:
            hops = path.get("hops", 99)
            # فیلتر کردن مسیرها بر اساس شرط کاربر در YAML
            if hops <= self.policy.graph_criteria.max_hops:
                risk_score = self.calculate_dynamic_risk(hops)
                is_critical = risk_score >= self.policy.risk_scoring.critical_threshold
                
                severity = "CRITICAL" if is_critical else "WARNING"
                actions = (
                    self.policy.workflow.on_critical 
                    if is_critical 
                    else self.policy.workflow.on_warning
                )
                triggered_actions.update(actions)
                
                results.append({
                    "source_user": path.get("source"),
                    "target_role": self.policy.graph_criteria.target_role,
                    "hops": hops,
                    "risk_score": risk_score,
                    "severity": severity,
                    "actions": actions
                })

        self._transition(WorkflowState.DECIDING_ACTIONS)
        self._transition(WorkflowState.COMPLETED)

        return {
            "policy_id": self.policy.policy_id,
            "final_state": self.state.value,
            "state_transitions": self.execution_trace,
            "findings_count": len(results),
            "findings": results,
            "unique_actions_to_trigger": list(triggered_actions)
        }

# تست سریع موتور بدون نیاز به دیتابیس (با داده شبیه‌سازی‌شده گراف)
if __name__ == "__main__":
    policy = load_and_validate_policy("policy_service/sample_policy.yaml")
    engine = PolicyWorkflowEngine(policy)
    
    # شبیه‌سازی دو مسیر حمله که انگار از Neo4j برگشته‌اند
    mock_graph_paths = [
        {"source": "alice@corp.local", "hops": 2},
        {"source": "bob@corp.local", "hops": 3},
        {"source": "charlie@corp.local", "hops": 5} # این یکی چون بیشتر از max_hops=3 است باید نادیده گرفته شود
    ]
    
    report = engine.evaluate_paths(mock_graph_paths)
    import json
    print(json.dumps(report, indent=2))