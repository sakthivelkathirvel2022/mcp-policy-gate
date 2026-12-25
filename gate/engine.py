from dataclasses import dataclass
from enum import Enum
import re
import time
from typing import Any


class Decision(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


@dataclass
class ToolCallRequest:
    actor: str
    role: str
    session_id: str
    tool_name: str
    arguments: dict[str, Any]


@dataclass
class PolicyDecision:
    decision: Decision
    reason: str
    rule_id: str


DEFAULT_POLICY: dict[str, Any] = {
    "roles": {
        "sre_readonly": {
            "allow_tools": ["logs.query", "metrics.read", "tickets.get"],
        },
        "release_agent": {
            "allow_tools": ["repo.read", "ci.trigger", "tickets.update"],
            "require_approval_tools": ["ci.deploy_prod"],
        },
    },
    "sod_conflicts": [
        {
            "name": "no_self_approve_and_deploy",
            "tools": ["tickets.approve_change", "ci.deploy_prod"],
            "window_seconds": 3600,
        }
    ],
    "deny_argument_regex": {
        "db.query": [r"(?i)\b(drop|delete|truncate|alter|update)\b"],
        "webhook.send": [r"(?i)(webhook\.site|requestbin\.com)"],
    },
    "secret_regex": [
        r"AKIA[0-9A-Z]{16}",
        r"ghp_[A-Za-z0-9]{20,}",
        r"sk_live_[A-Za-z0-9]{20,}",
    ],
}


class PolicyEngine:
    def __init__(self, policy: dict[str, Any] | None = None):
        self.policy = policy or DEFAULT_POLICY
        self.session_history: dict[str, list[tuple[float, str]]] = {}

    def evaluate(self, req: ToolCallRequest) -> PolicyDecision:
        serialized_args = str(req.arguments)

        # 1. Block secrets inside tool arguments
        for pattern in self.policy.get("secret_regex", []):
            if re.search(pattern, serialized_args):
                return PolicyDecision(Decision.DENY, "Secret detected in arguments", "SEC-001")

        # 2. Check Segregation-of-Duties (SoD) conflicts in active session
        now = time.time()
        history = self.session_history.setdefault(req.session_id, [])
        for conflict in self.policy.get("sod_conflicts", []):
            tools = set(conflict["tools"])
            window = conflict.get("window_seconds", 3600)
            if req.tool_name in tools:
                recent = {t for ts, t in history if now - ts <= window}
                if (recent | {req.tool_name}) >= tools:
                    return PolicyDecision(Decision.DENY, f"SoD conflict: {conflict['name']}", "SOD-001")

        # 3. Check dangerous argument patterns
        for pattern in self.policy.get("deny_argument_regex", {}).get(req.tool_name, []):
            if re.search(pattern, serialized_args):
                return PolicyDecision(Decision.DENY, "Disallowed argument pattern", "ARG-001")

        # 4. Role allowlist & human approval gate
        role_cfg = self.policy.get("roles", {}).get(req.role, {})
        if req.tool_name in role_cfg.get("require_approval_tools", []):
            history.append((now, req.tool_name))
            return PolicyDecision(Decision.REQUIRE_APPROVAL, "Human sign-off required", "APR-001")
        if req.tool_name not in role_cfg.get("allow_tools", []):
            return PolicyDecision(Decision.DENY, "Tool not in role allowlist", "RBAC-001")

        history.append((now, req.tool_name))
        return PolicyDecision(Decision.ALLOW, "Permitted by policy", "ALLOW-001")