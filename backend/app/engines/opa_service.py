
import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


OPA_URL = os.getenv("OPA_URL", "http://127.0.0.1:8081").rstrip("/")
OPA_POLICY_PATH = os.getenv(
    "OPA_POLICY_PATH",
    "/v1/data/ai_security_platform/decision",
)
OPA_TIMEOUT_SECONDS = float(
    os.getenv("OPA_TIMEOUT_SECONDS", "5")
)


class OPAUnavailableError(Exception):
    """OPA could not be reached or did not respond in time."""


class OPAInvalidResponseError(Exception):
    """OPA returned an invalid or unexpected decision."""


def evaluate_with_opa(policy_input: dict) -> dict:
    url = f"{OPA_URL}{OPA_POLICY_PATH}"

    payload = json.dumps({"input": policy_input}).encode("utf-8")

    request = Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(
            request,
            timeout=OPA_TIMEOUT_SECONDS,
        ) as response:
            response_data = json.loads(response.read())

    except (URLError, TimeoutError, OSError) as exc:
        raise OPAUnavailableError(
            "OPA is unavailable or timed out."
        ) from exc

    except HTTPError as exc:
        raise OPAUnavailableError(
            f"OPA returned HTTP {exc.code}."
        ) from exc

    except json.JSONDecodeError as exc:
        raise OPAInvalidResponseError(
            "OPA returned invalid JSON."
        ) from exc

    result = response_data.get("result")

    if not isinstance(result, dict):
        raise OPAInvalidResponseError(
            "OPA response does not contain a valid result object."
        )

    decision = result.get("decision")
    reason = result.get("reason")

    if decision not in {"allow", "deny", "warn"}:
        raise OPAInvalidResponseError(
            "OPA returned an unsupported decision."
        )

    if not isinstance(reason, str) or not reason.strip():
        raise OPAInvalidResponseError(
            "OPA response is missing a valid reason."
        )

    return {
        "decision": decision,
        "reason": reason,
    }

def check_opa_health() -> bool:
    url = f"{OPA_URL}/health"

    request = Request(
        url,
        headers={"Accept": "application/json"},
        method="GET",
    )

    try:
        with urlopen(
            request,
            timeout=OPA_TIMEOUT_SECONDS,
        ) as response:
            return response.status == 200

    except (HTTPError, URLError, TimeoutError, OSError):
        return False
