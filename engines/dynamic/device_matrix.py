"""Device and Android version compatibility matrix probe (Section 19)."""
from typing import Any, Dict, List, Optional
from core.security import safe_run_command, validate_device_serial


class DeviceCompatibilityMatrix:
    """Inspect connected Android device/emulator capabilities without mutating state."""

    def __init__(self, device_id: Optional[str] = None, adb_path: str = "adb"):
        self.device_id = validate_device_serial(device_id)
        self.adb_path = adb_path

    def _adb(self, args: List[str], timeout: int = 10) -> str:
        cmd = [self.adb_path]
        if self.device_id:
            cmd.extend(["-s", self.device_id])
        cmd.extend(args)
        res = safe_run_command(cmd, timeout=timeout)
        return res.stdout.strip() if res.returncode == 0 else ""

    def probe(self) -> Dict[str, Any]:
        api_raw = self._adb(["shell", "getprop", "ro.build.version.sdk"])
        release = self._adb(["shell", "getprop", "ro.build.version.release"])
        abi = self._adb(["shell", "getprop", "ro.product.cpu.abi"])
        model = self._adb(["shell", "getprop", "ro.product.model"])
        qemu = self._adb(["shell", "getprop", "ro.kernel.qemu"])
        characteristics = self._adb(["shell", "getprop", "ro.build.characteristics"])
        su_out = self._adb(["shell", "which", "su"])

        api_level: Optional[int] = int(api_raw) if api_raw.isdigit() else None
        is_emulator = bool(
            (self.device_id and self.device_id.startswith("emulator-"))
            or qemu == "1"
            or "emulator" in characteristics.lower()
        )
        is_rooted = bool(su_out and "not found" not in su_out.lower())

        checks_matrix = {
            "shell_tracerpid": {"supported": True, "reason": "Uses /proc/<pid>/status via ADB shell"},
            "shell_debuggable": {"supported": True, "reason": "Uses dumpsys package via ADB shell"},
            "sandbox_run_as": {
                "supported": True,
                "reason": "Requires target APK debuggable=true on non-rooted devices; otherwise restricted by Android sandbox",
            },
            "scoped_external_storage": {
                "supported": api_level is None or api_level < 30 or is_rooted,
                "reason": "Android 11+ (API 30+) enforces scoped storage restrictions for /sdcard/Android/data",
            },
            "emulator_call_simulation": {
                "supported": is_emulator,
                "reason": "Restricted strictly to Android emulator serials",
            },
            "root_behavior_validation": {
                "supported": is_rooted,
                "reason": "Requires an authorized rooted test device to observe root-detection behavior",
            },
        }

        return {
            "device_id": self.device_id or "default",
            "model": model or "Unavailable",
            "android_release": release or "Unavailable",
            "api_level": api_level,
            "abi": abi or "Unavailable",
            "environment_type": "Emulator" if is_emulator else "Physical Device",
            "rooted_indicator": is_rooted,
            "compatibility_matrix": checks_matrix,
        }
