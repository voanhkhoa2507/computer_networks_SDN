"""
audit_logger.py
===============
Ghi nhật ký kiểm toán (Audit Trail) bất biến và bền vững cho hệ thống.
Lưu vết toàn bộ các hành động: Phê duyệt, Từ chối, Dry-run, Triển khai, Rollback và Sự cố.
"""

import os
import json
import threading
from typing import List, Dict, Any, Optional
from datetime import datetime

from .schemas import AuditLogEntry

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "data", "decision", "audit_log.json"))


class AuditLogger:
    def __init__(self, log_path: str = LOG_FILE):
        self.log_path = log_path
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        if not os.path.exists(self.log_path):
            with open(self.log_path, "w", encoding="utf-8") as f:
                json.dump([], f, ensure_ascii=False, indent=2)

    def log(
        self,
        event_type: str,
        description: str,
        user: str = "admin",
        candidate_id: Optional[str] = None,
        job_id: Optional[str] = None,
        incident_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        status: str = "SUCCESS"
    ) -> AuditLogEntry:
        """Ghi nhận một bản ghi kiểm toán mới an toàn đa luồng."""
        with self._lock:
            entries = self._read_all()
            log_id = f"AUD-{len(entries) + 1:05d}"
            entry = AuditLogEntry(
                log_id=log_id,
                timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                event_type=event_type,
                user=user,
                candidate_id=candidate_id,
                job_id=job_id,
                incident_id=incident_id,
                description=description,
                details=details or {},
                status=status
            )
            entries.append(entry.to_dict())
            with open(self.log_path, "w", encoding="utf-8") as f:
                json.dump(entries, f, ensure_ascii=False, indent=2)
            return entry

    def get_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            entries = self._read_all()
            return entries[-limit:][::-1]

    def _read_all(self) -> List[Dict[str, Any]]:
        try:
            if os.path.exists(self.log_path):
                with open(self.log_path, "r", encoding="utf-8") as f:
                    return json.load(f)
        except Exception:
            pass
        return []
