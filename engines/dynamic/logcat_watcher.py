# engines/dynamic/logcat_watcher.py
import re
import subprocess
import threading
from typing import List, Optional
from core.models import AnalysisType, Finding, Severity, CheckStatus
from core.security import redact_sensitive_text, validate_device_serial, validate_package_name


class LogcatWatcher:
    def __init__(self, adb_path: str = "adb", device_id: Optional[str] = None):
        self.adb = adb_path
        self.device_id = validate_device_serial(device_id)
        self.process: Optional[subprocess.Popen] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self.captured_findings: List[Finding] = []
        self._target_pids: List[str] = []

        # High-confidence leakage patterns in log outputs
        self.sensitive_patterns = {
            "Bearer / Access Token": re.compile(r"(?i)(bearer\s+[A-Za-z0-9_\-\.]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,})"),
            "Cleartext Password": re.compile(r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']?([^"\'\s&,]{4,})["\']?'),
            "Credit Card Number (Luhn-candidate)": re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b"),
            "API / Secret Key": re.compile(r'(?i)(api[_-]?key|client[_-]?secret|auth[_-]?token)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{16,})'),
            "OTP / Security PIN": re.compile(r'(?i)(otp|pin|mpin|passcode)\s*[:=]\s*["\']?(\d{4,8})["\']?'),
            "Authentication Endpoint / Payload": re.compile(r"(?i)https?://[^\s\"']+/(?:authenticate|login|signin|gettoken|oauth/token)"),
            "Unhandled Exception Stack Trace": re.compile(r"(FATAL EXCEPTION|java\.lang\.[a-zA-Z0-9_]+Exception)"),
        }

    def _resolve_pids(self, package_name: str) -> List[str]:
        pkg = validate_package_name(package_name)
        cmd = [self.adb]
        if self.device_id:
            cmd.extend(["-s", self.device_id])
        cmd.extend(["shell", "pidof", pkg])
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
            return [tok for tok in res.stdout.strip().split() if tok.isdigit()]
        except Exception:
            return []

    def _build_adb_cmd(self, pid: Optional[str] = None) -> List[str]:
        cmd = [self.adb]
        if self.device_id:
            cmd.extend(["-s", self.device_id])
        cmd.extend(["exec-out", "logcat", "-v", "threadtime"])
        if pid:
            cmd.append(f"--pid={pid}")
        return cmd

    def _line_matches_target(self, line: str, package_name: Optional[str], pids: List[str]) -> bool:
        if not package_name and not pids:
            return True
        if package_name and package_name in line:
            return True
        if pids:
            # threadtime format begins with: MM-DD HH:MM:SS.mmm  PID  TID LEVEL TAG: msg
            parts = line.split()
            if len(parts) >= 3 and parts[2] in pids:
                return True
        return False

    def start(self, package_name: Optional[str] = None):
        """Starts background logcat monitoring using PID filtering plus package-name fallback."""
        self._stop_event.clear()
        self.captured_findings.clear()
        validated_pkg = validate_package_name(package_name) if package_name else None
        self._target_pids = self._resolve_pids(validated_pkg) if validated_pkg else []

        # Clear existing device buffer before monitoring session
        clear_cmd = [self.adb]
        if self.device_id:
            clear_cmd.extend(["-s", self.device_id])
        clear_cmd.extend(["logcat", "-c"])
        subprocess.run(clear_cmd, capture_output=True, check=False)

        primary_pid = self._target_pids[0] if len(self._target_pids) == 1 else None

        def _monitor():
            try:
                self.process = subprocess.Popen(
                    self._build_adb_cmd(pid=primary_pid),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    errors="ignore",
                )

                for line in iter(self.process.stdout.readline, ""):
                    if self._stop_event.is_set():
                        break

                    if not self._line_matches_target(line, validated_pkg, self._target_pids):
                        continue

                    self._evaluate_line(line.strip())

            except Exception:
                pass
            finally:
                if self.process:
                    self.process.terminate()

        self._thread = threading.Thread(target=_monitor, daemon=True)
        self._thread.start()

    def stop(self) -> List[Finding]:
        """Stops the worker and returns all detected leak findings."""
        self._stop_event.set()
        if self.process:
            self.process.terminate()
            self.process = None
        if self._thread:
            self._thread.join(timeout=2.0)
            self._thread = None
        return self.captured_findings

    def _evaluate_line(self, line: str):
        for leak_type, pattern in self.sensitive_patterns.items():
            match = pattern.search(line)
            if match:
                matched_text = match.group(0)
                masked_sample = matched_text[:6] + "..." + matched_text[-4:] if len(matched_text) > 12 else "[REDACTED]"

                tab_idx = 13 if "Exception" in leak_type else 2
                check_id = "AND-LOGM-01" if "Exception" in leak_type else "AND-STOR-04"
                cat = "Logging, Crash Reporting and Alerting" if tab_idx == 13 else "MASVS-STORAGE"

                if not any(f.evidence and masked_sample in f.evidence for f in self.captured_findings):
                    self.captured_findings.append(Finding(
                        check_id=check_id,
                        title=f"Sensitive Data Exposure in Logcat: {leak_type}",
                        category=cat,
                        tab_index=tab_idx,
                        severity=Severity.HIGH if any(k in leak_type for k in ("Password", "Token", "PIN")) else Severity.MEDIUM,
                        status=CheckStatus.FAIL,
                        analysis_type=AnalysisType.DYNAMIC,
                        description=f"Runtime logging output leaks sensitive data ({leak_type}).",
                        evidence=redact_sensitive_text(f"Log Line Sample: {line[:120]}...\nMatched Fragment: {masked_sample}"),
                        remediation="Remove verbose and debug log statements in release builds, or sanitize parameters via custom Timber/Log tree printers.",
                    ))
