
from ..repositories import create_policy_evaluation
from .opa_service import evaluate_with_opa


def evaluate_policy(request_data: dict) -> dict:
    """Evaluate a policy through OPA and persist its decision."""

    policy_input = {
        "policy_name": request_data["policy_name"],
        "action": request_data["action"],
        "target": request_data["target"],
        "actor": request_data["actor"],
        "context": request_data["context"],
    }

    opa_result = evaluate_with_opa(policy_input)

    return create_policy_evaluation(
        policy_name=request_data["policy_name"],
        decision=opa_result["decision"],
        target=request_data["target"],
        reason=opa_result["reason"],
        actor=request_data["actor"],
    )
