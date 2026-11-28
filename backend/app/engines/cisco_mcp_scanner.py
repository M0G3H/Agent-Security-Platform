import json
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from .base import SecurityEngine
from .schemas import EngineFinding, EngineResult


class CiscoMCPScanner(SecurityEngine):
    name = "cisco_mcp_scan"

    SEVERITY_MAP = {
        "CRITICAL": "Critical",
        "HIGH": "High",
        "MEDIUM": "Medium",
        "LOW": "Low",
        "INFO": "Info",
    }

    ALLOWED_ANALYZERS = {"yara", "schema"}

    def run(
        self,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> EngineResult:
        options = options or {}

        scanner_url = os.getenv(
            "CISCO_MCP_SCANNER_URL",
            "http://127.0.0.1:8082",
        ).rstrip("/")

        try:
            timeout = float(
                options.get(
                    "timeout_seconds",
                    os.getenv("CISCO_MCP_SCANNER_TIMEOUT_SECONDS", "60"),
                )
            )
            if timeout <= 0:
                raise ValueError("Timeout must be greater than zero.")

            parsed_target = urlsplit(target)
            if parsed_target.scheme not in {"http", "https"} or not parsed_target.netloc:
                raise ValueError("Target must be a valid HTTP or HTTPS MCP server URL.")

            analyzers = options.get("analyzers", ["yara", "schema"])
            if (
                not isinstance(analyzers, list)
                or not analyzers
                or not all(
                    isinstance(item, str)
                    and item.lower() in self.ALLOWED_ANALYZERS
                    for item in analyzers
                )
            ):
                raise ValueError("Only YARA and Schema analyzers are allowed.")

            analyzers = list(dict.fromkeys(item.lower() for item in analyzers))

            payload = {
                "server_url": target,
                "analyzers": analyzers,
                "enable_meta": False,
                "output_format": "raw",
            }

            request = Request(
                url=f"{scanner_url}/scan-all-tools",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )

            with urlopen(request, timeout=timeout) as response:
                if response.status != 200:
                    raise RuntimeError(
                        f"Cisco scanner returned HTTP {response.status}."
                    )
                data = json.loads(response.read().decode("utf-8"))

            if not isinstance(data, dict):
                raise ValueError("Cisco scanner returned an invalid response.")

            scan_results = data.get("scan_results")
            if not isinstance(scan_results, list):
                raise ValueError("Cisco response does not contain a valid scan_results list.")

            findings: list[EngineFinding] = []
            errors: list[str] = []

            for tool_result in scan_results:
                if not isinstance(tool_result, dict):
                    errors.append("Cisco returned an invalid tool result.")
                    continue

                tool_name = str(tool_result.get("tool_name", "unknown"))
                tool_status = str(tool_result.get("status", "unknown"))

                for analyzer_error in tool_result.get("analyzer_errors") or []:
                    errors.append(f"{tool_name}: {analyzer_error}")

                analyzer_results = tool_result.get("findings", {})
                if not isinstance(analyzer_results, dict):
                    errors.append(f"{tool_name}: invalid analyzer results.")
                    continue

                for analyzer_name, analyzer_result in analyzer_results.items():
                    if analyzer_name.replace("_analyzer", "") not in analyzers:
                        continue

                    if not isinstance(analyzer_result, dict):
                        errors.append(
                            f"{tool_name}/{analyzer_name}: invalid analyzer result."
                        )
                        continue

                    try:
                        total_findings = int(
                            analyzer_result.get("total_findings", 0)
                        )
                    except (TypeError, ValueError):
                        errors.append(
                            f"{tool_name}/{analyzer_name}: invalid finding count."
                        )
                        continue

                    severity_name = str(
                        analyzer_result.get("severity", "UNKNOWN")
                    ).upper()

                    # SAFE and UNKNOWN are not security findings.
                    if total_findings <= 0 or severity_name not in self.SEVERITY_MAP:
                        continue

                    severity = self.SEVERITY_MAP[severity_name]
                    threats = analyzer_result.get("threats", {})
                    techniques = (
                        threats.get("items", [])
                        if isinstance(threats, dict)
                        else []
                    )

                    created_taxonomy_finding = False

                    for technique in techniques:
                        if not isinstance(technique, dict):
                            continue

                        sub_techniques = technique.get("items", [])

                        for sub_technique in sub_techniques:
                            if not isinstance(sub_technique, dict):
                                continue

                            sub_severity = str(
                                sub_technique.get("max_severity", severity_name)
                            ).upper()
                            mapped_severity = self.SEVERITY_MAP.get(
                                sub_severity, severity
                            )

                            technique_name = str(
                                technique.get("technique_name", "Security threat")
                            )
                            sub_name = str(
                                sub_technique.get(
                                    "sub_technique_name",
                                    "Unclassified threat",
                                )
                            )

                            findings.append(
                                EngineFinding(
                                    title=f"{tool_name}: {sub_name}",
                                    description=str(
                                        sub_technique.get("description", "")
                                    ),
                                    severity=mapped_severity,
                                    target=target,
                                    source=self.name,
                                    evidence={
                                        "analyzer": analyzer_name,
                                        "total_findings": total_findings,
                                    },
                                    metadata={
                                        "tool_name": tool_name,
                                        "analyzer": analyzer_name,
                                        "technique_id": technique.get(
                                            "technique_id"
                                        ),
                                        "technique_name": technique_name,
                                        "sub_technique_id": sub_technique.get(
                                            "sub_technique_id"
                                        ),
                                        "sub_technique_name": sub_name,
                                        "cisco_tool_status": tool_status,
                                    },
                                )
                            )
                            created_taxonomy_finding = True

                    if not created_taxonomy_finding:
                        findings.append(
                            EngineFinding(
                                title=(
                                    f"{tool_name}: {analyzer_name} "
                                    f"reported {severity_name} severity"
                                ),
                                description=(
                                    f"Cisco MCP Scanner reported "
                                    f"{total_findings} finding(s) for "
                                    f"{tool_name}."
                                ),
                                severity=severity,
                                target=target,
                                source=self.name,
                                evidence={
                                    "analyzer": analyzer_name,
                                    "total_findings": total_findings,
                                    "threats": threats,
                                },
                                metadata={
                                    "tool_name": tool_name,
                                    "analyzer": analyzer_name,
                                    "cisco_tool_status": tool_status,
                                },
                            )
                        )

            if not scan_results:
                return EngineResult(
                    engine=self.name,
                    status="failed",
                    errors=["Cisco scanner returned no tool results."],
                    metadata={"target": target},
                )

            return EngineResult(
                engine=self.name,
                status="completed",
                findings=findings,
                errors=errors,
                metadata={
                    "target": target,
                    "scanner_url": scanner_url,
                    "tools_scanned": len(scan_results),
                    "analyzers": analyzers,
                    "is_safe": all(
                        item.get("is_safe") is True
                        for item in scan_results
                    ),
                },
            )

        except HTTPError as exc:
            error = f"Cisco scanner HTTP error: {exc.code} {exc.reason}"
        except URLError as exc:
            error = f"Cannot connect to Cisco scanner: {exc.reason}"
        except (TimeoutError, OSError) as exc:
            error = f"Cisco scanner connection failed: {exc}"
        except (ValueError, json.JSONDecodeError) as exc:
            error = f"Invalid Cisco scanner response or configuration: {exc}"
        except Exception as exc:
            error = f"Cisco MCP scan failed: {exc}"

        return EngineResult(
            engine=self.name,
            status="failed",
            errors=[error],
            metadata={"target": target},
        )
