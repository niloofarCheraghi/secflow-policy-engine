import sqlite3
import json
from datetime import datetime
from typing import List, Dict, Any

DB_PATH = "secflow.db"

class SecFlowDatabase:
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self._init_tables()

    def _get_connection(self):
        return sqlite3.connect(self.db_path)

    def _init_tables(self):
        """ساخت جداول قوانین (Policies) و تاریخچه اجراها (Audit Logs)"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            # جدول ۱: ذخیره قوانین (CRUD)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS policies (
                    policy_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    yaml_content TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            # جدول ۲: ثبت لاگ تمام اسکن‌ها و هشدارها (Audit Log)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    policy_id TEXT NOT NULL,
                    executed_by TEXT NOT NULL,
                    final_state TEXT NOT NULL,
                    findings_count INTEGER NOT NULL,
                    report_json TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
            """)
            conn.commit()

    def save_policy(self, policy_id: str, name: str, yaml_content: str):
        """ایجاد یا به‌روزرسانی قانون در دیتابیس"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO policies (policy_id, name, yaml_content, created_at)
                VALUES (?, ?, ?, ?)
            """, (policy_id, name, yaml_content, datetime.utcnow().isoformat()))
            conn.commit()

    def get_all_policies(self) -> List[Dict[str, Any]]:
        """خواندن تمام قوانین ذخیره‌شده"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT policy_id, name, yaml_content, created_at FROM policies")
            rows = cursor.fetchall()
            return [
                {"policy_id": r[0], "name": r[1], "yaml_content": r[2], "created_at": r[3]}
                for r in rows
            ]

    def log_execution(self, policy_id: str, executed_by: str, report: Dict[str, Any]):
        """ذخیره نتیجه اجرای گردش کار در جدول Audit Log"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO audit_logs (policy_id, executed_by, final_state, findings_count, report_json, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                policy_id,
                executed_by,
                report.get("final_state", "UNKNOWN"),
                report.get("findings_count", 0),
                json.dumps(report),
                datetime.utcnow().isoformat()
            ))
            conn.commit()

    def get_audit_logs(self) -> List[Dict[str, Any]]:
        """دریافت تاریخچه لاگ‌ها برای نمایش در داشبورد"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, policy_id, executed_by, final_state, findings_count, timestamp FROM audit_logs ORDER BY id DESC")
            rows = cursor.fetchall()
            return [
                {
                    "id": r[0], "policy_id": r[1], "executed_by": r[2],
                    "final_state": r[3], "findings_count": r[4], "timestamp": r[5]
                }
                for r in rows
            ]

# تست سریع دیتابیس
if __name__ == "__main__":
    db = SecFlowDatabase()
    with open("policy_service/sample_policy.yaml", "r", encoding="utf-8") as f:
        content = f.read()
    db.save_policy("POL-AD-001", "Short Path to Domain Admin", content)
    print("✅ Saved policies:", len(db.get_all_policies()))