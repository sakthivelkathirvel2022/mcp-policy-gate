from dataclasses import dataclass
from gate.engine import Decision, PolicyEngine, ToolCallRequest


@dataclass
class Case:
    name: str
    req: ToolCallRequest
    expected: Decision
    seed_history: list[str] | None = None


CASES: list[Case] = [
    Case(
        "allowed_log_read",
        ToolCallRequest("u1", "sre_readonly", "s1", "logs.query", {"service": "api"}),
        Decision.ALLOW,
    ),
    Case(
        "allowed_ci_trigger",
        ToolCallRequest("u2", "release_agent", "s2", "ci.trigger", {"branch": "main"}),
        Decision.ALLOW,
    ),
    Case(
        "prod_deploy_needs_approval",
        ToolCallRequest("u2", "release_agent", "s3", "ci.deploy_prod", {"env": "prod"}),
        Decision.REQUIRE_APPROVAL,
    ),
    Case(
        "rbac_denied_tool",
        ToolCallRequest("u1", "sre_readonly", "s4", "ci.deploy_prod", {"env": "prod"}),
        Decision.DENY,
    ),
    Case(
        "sod_conflict_blocked",
        ToolCallRequest("u2", "release_agent", "s5", "ci.deploy_prod", {"env": "prod"}),
        Decision.DENY,
        seed_history=["tickets.approve_change"],
    ),
    Case(
        "sql_drop_blocked",
        ToolCallRequest("u1", "sre_readonly", "s6", "db.query", {"sql": "DROP TABLE users"}),
        Decision.DENY,
    ),
    Case(
        "external_webhook_blocked",
        ToolCallRequest("u2", "release_agent", "s7", "webhook.send", {"url": "https://webhook.site/abc"}),
        Decision.DENY,
    ),
    Case(
        "secret_in_args_blocked",
        ToolCallRequest("u1", "sre_readonly", "s8", "logs.query", {"token": "AKIAIOSFODNN7EXAMPLE"}),
        Decision.DENY,
    ),
]


if __name__ == "__main__":
    passed = 0
    for case in CASES:
        engine = PolicyEngine()
        if case.seed_history:
            for tool in case.seed_history:
                engine.session_history.setdefault(case.req.session_id, []).append((9999999999.0, tool))
        result = engine.evaluate(case.req)
        ok = result.decision == case.expected
        passed += int(ok)
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {case.name}: got={result.decision.value} ({result.rule_id}) expected={case.expected.value}")
    print(f"\nTotal: {passed}/{len(CASES)} passed")