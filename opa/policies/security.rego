
package ai_security_platform

import rego.v1

default decision := {
    "decision": "deny",
    "reason": "No matching policy rule."
}

decision := {
    "decision": "allow",
    "reason": "Read actions are permitted."
} if {
    input.action == "read"
}

decision := {
    "decision": "warn",
    "reason": "Write action requires additional review."
} if {
    input.action == "write"
}
