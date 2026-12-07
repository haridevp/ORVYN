from abc import ABC, abstractmethod
import os
from pathlib import Path
import shutil
import sys
from typing import Callable, Optional

# Ensure local venv and user go/local binary directories are on PATH
_here = Path(__file__).resolve()
# parents[3] is the repo root for a host checkout (src/backend/scanners/base.py);
# inside the container the backend is mounted at /app, so clamp to the lowest
# available ancestor instead of raising IndexError.
_repo_root = _here.parents[min(3, len(_here.parents) - 1)]
_extra_bins = [
    str(_here.parents[1] / ".venv" / "bin"),
    str(_repo_root / ".venv" / "bin"),
    str(_repo_root / ".venv-backend" / "bin"),
    str(_repo_root / "src" / "backend" / ".venv" / "bin"),
    str(Path(sys.prefix) / "bin"),
    str(Path.home() / "go" / "bin"),
    str(Path.home() / ".local" / "bin"),
    "/usr/local/bin",
    "/zap",
    "/opt/nikto/program",
    "/opt/venv/bin",
]
_current_path = os.environ.get("PATH", "")
for _bin_path in _extra_bins:
    if _bin_path not in _current_path.split(os.pathsep):
        _current_path = f"{_bin_path}{os.pathsep}{_current_path}"
os.environ["PATH"] = _current_path

from schemas import ScannerFinding, ScannerName


class ScannerWrapper(ABC):
    """Common interface every scanner integration must implement.

    Module 2 Member 2/3 can drop in a real implementation of `run()` per
    scanner (Nuclei/ZAP/Nikto/OpenVAS/...) without touching the job manager,
    correlation engine, or API layer - they all speak `ScannerFinding`.
    """

    name: ScannerName
    binary: str = ""

    @staticmethod
    def _container_image_exists(container_cli: str, docker_image: str) -> bool:
        try:
            import subprocess
            subcmd = ["image", "exists", docker_image] if "podman" in container_cli else ["image", "inspect", docker_image]
            res = subprocess.run([container_cli, *subcmd], capture_output=True, timeout=3)
            return res.returncode == 0
        except Exception:
            return False

    def _resolve_container_image(self, container_cli: str) -> Optional[str]:
        docker_image = os.environ.get("HEXSTRIKE_DOCKER_IMAGE", "pentest-backend:latest")
        if self._container_image_exists(container_cli, docker_image):
            return docker_image
        if self.binary == "zap-baseline.py" and self._container_image_exists(container_cli, "zaproxy/zap-stable:latest"):
            return "zaproxy/zap-stable:latest"
        return None

    def is_available(self) -> bool:
        from environment import detect_environment, ExecutionMode, get_container_cli
        env = detect_environment()
        is_kali_or_parrot = env.execution_mode in (ExecutionMode.NATIVE_KALI, ExecutionMode.NATIVE_PARROT)
        if is_kali_or_parrot or env.is_docker:
            return bool(self.binary and shutil.which(self.binary))
        container_cli = get_container_cli()
        has_image = bool(container_cli and self._resolve_container_image(container_cli))
        has_native = bool(self.binary and shutil.which(self.binary))
        return has_image or has_native

    def uses_container(self) -> bool:
        """Return True when scanner invocation runs inside an external container."""
        from environment import detect_environment, ExecutionMode, get_container_cli
        env = detect_environment()
        is_kali_or_parrot = env.execution_mode in (ExecutionMode.NATIVE_KALI, ExecutionMode.NATIVE_PARROT)
        if is_kali_or_parrot or env.is_docker:
            return False
        container_cli = get_container_cli()
        if not container_cli:
            return False
        if self._resolve_container_image(container_cli):
            return True
        return not bool(self.binary and shutil.which(self.binary))

    def build_execution_command(
        self,
        args: list[str],
        mount_dir: Optional[str] = None,
    ) -> list[str]:
        """Build command respecting strict Docker execution on non-Kali/Parrot OS."""
        from environment import detect_environment, ExecutionMode, get_container_cli
        env = detect_environment()
        is_kali_or_parrot = env.execution_mode in (ExecutionMode.NATIVE_KALI, ExecutionMode.NATIVE_PARROT)
        if is_kali_or_parrot or env.is_docker:
            return [shutil.which(self.binary) or self.binary] + args

        # Use containerized execution whenever container image exists locally (or binary missing on host)
        container_cli = get_container_cli()
        docker_image = os.environ.get("HEXSTRIKE_DOCKER_IMAGE", "pentest-backend:latest")
        resolved_image = self._resolve_container_image(container_cli) if container_cli else None
        native_bin = shutil.which(self.binary) if self.binary else None

        if container_cli and (resolved_image or not native_bin):
            image_to_use = resolved_image or docker_image
            cmd = [
                container_cli,
                "run",
                "--rm",
                "--security-opt",
                "no-new-privileges",
                "--network",
                "host",
            ]
            is_podman = "podman" in os.path.basename(container_cli).lower()
            if is_podman:
                cmd.append("--userns=keep-id")
            if mount_dir:
                mount_arg = mount_dir if ":" in mount_dir else f"{mount_dir}:{mount_dir}:rw"
                if is_podman and not (mount_arg.endswith(":Z") or mount_arg.endswith(",Z") or mount_arg.endswith(":z") or mount_arg.endswith(",z")):
                    mount_arg = f"{mount_arg},Z"
                cmd.extend(["-v", mount_arg])
            cmd.extend([image_to_use, self.binary])
            return cmd + args

        # Native resolved binary path on host when container image is not yet built
        return [native_bin or self.binary] + args

    @abstractmethod
    async def run(
        self,
        target: str,
        profile: str,
        in_scope: Optional[list[str]] = None,
        out_of_scope: Optional[list[str]] = None,
        log_cb: Optional[Callable[[str], None]] = None,
        finding_cb: Optional[Callable[[ScannerFinding], None]] = None,
    ) -> list[ScannerFinding]:
        """Execute the scan and return findings already in the unified schema."""
        raise NotImplementedError
