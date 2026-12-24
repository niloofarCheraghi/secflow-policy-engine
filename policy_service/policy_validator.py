import yaml
from typing import List
from pydantic import BaseModel, Field, ValidationError

# تعریف ساختار استاندارد قانون (Schema)
class GraphCriteria(BaseModel):
    target_role: str = Field(..., min_length=1)
    max_hops: int = Field(..., ge=1, le=10)
    include_disabled_users: bool = False

class RiskScoring(BaseModel):
    base_score: float = Field(..., ge=0.0, le=10.0)
    hop_penalty: float = Field(..., ge=0.0, le=5.0)
    critical_threshold: float = Field(..., ge=1.0, le=10.0)

class WorkflowActions(BaseModel):
    on_critical: List[str]
    on_warning: List[str]

class SecurityPolicy(BaseModel):
    policy_id: str
    name: str
    description: str
    enabled: bool = True
    graph_criteria: GraphCriteria
    risk_scoring: RiskScoring
    workflow: WorkflowActions

def load_and_validate_policy(file_path: str) -> SecurityPolicy:
    """فایل YAML را می‌خواند و ساختار و مقادیر آن را اعتبارسنجی می‌کند."""
    with open(file_path, "r", encoding="utf-8") as f:
        raw_data = yaml.safe_load(f)
    
    # اعتبارسنجی خودکار با Pydantic
    policy = SecurityPolicy(**raw_data)
    return policy

# تست سریع اجرا
if __name__ == "__main__":
    try:
        valid_policy = load_and_validate_policy("policy_service/sample_policy.yaml")
        print(f"✅ Policy '{valid_policy.name}' loaded successfully!")
        print(f"Target: {valid_policy.graph_criteria.target_role}, Max Hops: {valid_policy.graph_criteria.max_hops}")
    except ValidationError as e:
        print("❌ Invalid Policy Syntax:\n", e)