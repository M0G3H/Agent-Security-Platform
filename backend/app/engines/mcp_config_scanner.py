
import json
import re
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .base import SecurityEngine
from .schemas import EngineFinding, EngineResult


class LocalMCPConfigScanner(SecurityEngine):
    """Statically inspect local MCP JSON configuration files."""

    name = "mcp_scan"

    MAX_FILE_SIZE = 1024 * 1024

    SECRET_NAME_PATTERN = re.compile(
        r"(API[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD|"
        r"PRIVATE[_-]?KEY|ACCESS[_-]?KEY)",
        re.IGNORECASE,
    )

    PLACEHOLDER_PATTERN = re.compile(
        r"^\s*(\$\{[^}]+\}|<[^>]+>|your[_-].*|"
        r"example.*|changeme|placeholder|xxx+)\s*$",
        re.IGNORECASE,
    )

    SHELLS = {
        "sh", "bash", "zsh", "fish",
        "cmd", "cmd.exe", "powershell",
        "powershell.exe", "pwsh",
    }

    def _finding(
        self,
        *,
        title: str,
        description: str,
        severity: str,
        target: str,
        server_name: str,
        rule_id: str,
        evidence: dict[str, Any] | None = None,
    ) -> EngineFinding:
        return EngineFinding(
            title=title,
            description=description,
            severity=severity,
            target=target,
            source=self.name,
            evidence=evidence or {},
            metadata={
                "rule_id": rule_id,
                "server_name": server_name,
                "scanner": self.name,
            },
        )

    def _get_servers(self, config: dict) -> list[tuple[str, dict]]:
        servers = []

        for section in ("mcpServers", "servers"):
            entries = config.get(section)

            if not isinstance(entries, dict):
                continue

            for name, server_config in entries.items():
                if isinstance(server_config, dict):
                    servers.append((str(name), server_config))

        return servers

    def _is_placeholder(self, value: str) -> bool:
        return bool(self.PLACEHOLDER_PATTERN.match(value))

    def _scan_server(
        self,
        server_name: str,
        server: dict,
        config_path: str,
    ) -> list[EngineFinding]:
        findings = []

        # Rule 1: Plaintext credentials in environment variables.
        environment = server.get("env", {})

        if isinstance(environment, dict):
            for variable, value in environment.items():
                if (
                    self.SECRET_NAME_PATTERN.search(str(variable))
                    and isinstance(value, str)
                    and value.strip()
                    and not self._is_placeholder(value)
                ):
                    findings.append(
                        self._finding(
                            title="Potential plaintext credential in MCP configuration",
                            description=(
                                "A non-placeholder value is assigned to an "
                                "environment variable whose name suggests "
                                "that it contains a credential. The scanner "
                                "does not expose or store the credential value."
                            ),
                            severity="Medium",
                            target=config_path,
                            server_name=server_name,
                            rule_id="MCP-CONFIG-001",
                            evidence={
                                "environment_variable": str(variable),
                                "value_exposed": False,
                            },
                        )
                    )

        # Rule 2: Shell interpreter execution.
        command = server.get("command", "")

        if isinstance(command, str):
            executable = Path(command).name.lower()
            arguments = server.get("args", [])

            if not isinstance(arguments, list):
                arguments = []

            shell_execution_flags = {
                "-c",
                "/c",
                "-command",
                "-encodedcommand",
                "-enc",
            }

            uses_shell_execution = (
                executable in self.SHELLS
                and any(
                    isinstance(argument, str)
                    and argument.lower() in shell_execution_flags
                    for argument in arguments
                )
            )

            if uses_shell_execution:
                findings.append(
                    self._finding(
                        title="MCP server configured for shell command execution",
                        description=(
                            "The MCP server launches a shell interpreter "
                            "with a command-execution argument. Review the "
                            "configured command and arguments for unsafe "
                            "or untrusted input."
                        ),
                        severity="Medium",
                        target=config_path,
                        server_name=server_name,
                        rule_id="MCP-CONFIG-002",
                        evidence={
                            "command": executable,
                            "shell_execution": True,
                        },
                    )
                )

        # Rule 3: Remote MCP endpoint.
        endpoint = server.get("url")

        if isinstance(endpoint, str) and endpoint.strip():
            try:
                parsed = urlparse(endpoint)
                hostname = (parsed.hostname or "").lower()

                local_hosts = {
                    "localhost",
                    "127.0.0.1",
                    "::1",
                }

                if parsed.scheme in {"http", "https"} and (
                    hostname and hostname not in local_hosts
                ):
                    findings.append(
                        self._finding(
                            title="MCP configuration references a remote endpoint",
                            description=(
                                "This MCP server configuration references "
                                "a non-loopback HTTP endpoint. The scanner "
                                "does not connect to it. Review whether "
                                "remote connectivity is intended."
                            ),
                            severity="Medium",
                            target=config_path,
                            server_name=server_name,
                            rule_id="MCP-CONFIG-003",
                            evidence={
                                "scheme": parsed.scheme,
                                "hostname": hostname,
                                "connection_attempted": False,
                            },
                        )
                    )
            except ValueError:
                pass

        return findings

    def run(
        self,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> EngineResult:
        project_root = Path(__file__).resolve().parents[3]
        config_root = project_root / "mcp-configs"

        if config_root.is_symlink() or not config_root.is_dir():
            raise ValueError("MCP configuration directory is unavailable or unsafe")

        candidate = Path(target).expanduser()

        if not candidate.is_absolute():
            candidate = project_root / candidate

        if ".." in candidate.parts:
            raise ValueError("Path traversal is not permitted")

        try:
            relative_path = candidate.relative_to(config_root)
        except ValueError as exc:
            raise ValueError(
                "Configuration must be inside the mcp-configs directory"
            ) from exc

        current_path = config_root

        for part in relative_path.parts:
            current_path = current_path / part

            if current_path.is_symlink():
                raise ValueError("Symbolic links are not permitted")

        try:
            config_path = candidate.resolve(strict=True)
            config_path.relative_to(config_root.resolve(strict=True))
        except (OSError, ValueError) as exc:
            raise ValueError(
                "Configuration path is invalid or outside the allowed directory"
            ) from exc

        if not config_path.is_file():
            raise ValueError("Target must be a local JSON configuration file")

        if config_path.suffix.lower() != ".json":
            raise ValueError("Only JSON configuration files are supported")

        file_stat = config_path.stat()

        if file_stat.st_size > self.MAX_FILE_SIZE:
            raise ValueError("Configuration file exceeds the 1 MB size limit")

        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(
                f"Invalid JSON configuration: {exc}"
            ) from exc

        if not isinstance(config, dict):
            raise ValueError("Configuration root must be a JSON object")

        servers = self._get_servers(config)
        findings = []

        for server_name, server_config in servers:
            findings.extend(
                self._scan_server(
                    server_name,
                    server_config,
                    str(config_path),
                )
            )

        # Rule 4: World-readable configuration file.
        if file_stat.st_mode & stat.S_IROTH:
            findings.append(
                self._finding(
                    title="MCP configuration file is world-readable",
                    description=(
                        "The configuration file has permissions that allow "
                        "other local users to read it. Review its contents "
                        "and restrict permissions if necessary."
                    ),
                    severity="Low",
                    target=str(config_path),
                    server_name="configuration",
                    rule_id="MCP-CONFIG-004",
                    evidence={
                        "world_readable": True,
                    },
                )
            )

        return EngineResult(
            engine=self.name,
            status="completed",
            findings=findings,
            errors=[],
            metadata={
                "target": str(config_path),
                "server_count": len(servers),
                "findings_count": len(findings),
                "analysis_mode": "local_static",
                "network_access": False,
                "commands_executed": False,
            },
        )
