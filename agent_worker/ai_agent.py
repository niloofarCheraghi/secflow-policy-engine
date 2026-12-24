import json
from typing import Dict, Any, List
from pydantic import BaseModel, Field, ValidationError

# ۱. تعریف ساختار استاندارد و امن برای خروجی ایجنت (Post-processing Guardrail Schema)
class AgentTriageReport(BaseModel):
    source_user: str
    target_role: str
    severity: str = Field(..., pattern="^(CRITICAL|WARNING|LOW)$")
    summary: str = Field(..., min_length=10)
    remediation_steps: List[str] = Field(..., min_items=1)

class SecurityAgentWorker:
    def __init__(self, use_mock_llm: bool = True):
        self.use_mock_llm = use_mock_llm

    def sanitize_context(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Pre-processing Pipeline:
        فقط داده‌های ضروری مسیر حمله را نگه می‌دارد و فیلدهای حساس یا اضافی را حذف می‌کند.
        """
        return {
            "source": finding.get("source_user", "unknown"),
            "target": finding.get("target_role", "Domain Admins"),
            "hops": finding.get("hops", 0),
            "risk_score": finding.get("risk_score", 0.0),
            "severity": finding.get("severity", "WARNING")
        }

    def _call_llm_engine(self, context: Dict[str, Any]) -> str:
        """
        فراخوانی مدل AI (در حالت پیش‌فرض شبیه‌سازی‌شده تا بدون API Key هم تست شود).
        در نسخه نهایی می‌توان این بخش را به OpenAI / Gemini API وصل کرد.
        """
        if self.use_mock_llm:
            mock_response = {
                "source_user": context["source"],
                "target_role": context["target"],
                "severity": context["severity"],
                "summary": f"User '{context['source']}' has a {context['hops']}-hop attack path to '{context['target']}' with risk score {context['risk_score']}.",
                "remediation_steps": [
                    f"Audit and revoke unnecessary group memberships for '{context['source']}'.",
                    "Enforce Principle of Least Privilege on intermediate groups.",
                    "Enable MFA and monitor privileged session logs."
                ]
            }
            return json.dumps(mock_response)
        
        raise NotImplementedError("External LLM API integration can be plugged in here.")

    def analyze_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """اجرای کامل پایپ‌لاین: Pre-processing -> AI -> Guardrail Validation"""
        # گام ۱: پاکسازی ورودی
        clean_context = self.sanitize_context(finding)
        
        # گام ۲: دریافت پاسخ خام از AI
        raw_output = self._call_llm_engine(clean_context)
        
        # گام ۳: اعتبارسنجی خروجی AI با Guardrail (جلوگیری از Hallucination و فرمت غلط)
        try:
            parsed_json = json.loads(raw_output)
            validated_report = AgentTriageReport(**parsed_json)
            return {
                "status": "SUCCESS",
                "triage_report": validated_report.model_dump()
            }
        except (json.JSONDecodeError, ValidationError) as e:
            return {
                "status": "GUARDRAIL_BLOCKED",
                "error": str(e)
            }

# تست سریع اجرا
if __name__ == "__main__":
    agent = SecurityAgentWorker(use_mock_llm=True)
    sample_finding = {
        "source_user": "alice@corp.local",
        "target_role": "Domain Admins",
        "hops": 2,
        "risk_score": 8.0,
        "severity": "CRITICAL"
    }
    result = agent.analyze_finding(sample_finding)
    print(json.dumps(result, indent=2))