from __future__ import annotations

import re

from rules.base import BaseRule, RuleOutcome


PRINCIPAL_TYPES = {"IAMUser", "IAMGroup", "IAMRole"}
EFFECTIVE_PERMISSION_ASSUMPTION = (
    "Effective permission is evaluated from collected identity policies only; SCP, RCP, session policy, "
    "resource-policy interaction, deny precedence and complete condition semantics are not resolved."
)


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def statements(document):
    if not isinstance(document, dict):
        return []
    return as_list(document.get("Statement"))


def principal_policy_documents(context):
    bindings = {}
    for relationship in context.relationships:
        if relationship.relationship_type.value not in {"ATTACHED_POLICY", "INLINE_POLICY"}:
            continue
        if relationship.evidence.get("permission_boundary"):
            continue
        principal = context.by_id.get(relationship.source_id)
        policy = context.by_id.get(relationship.target_id)
        if not principal or principal.resource_type not in PRINCIPAL_TYPES or not policy:
            continue
        document = policy.properties.get("document")
        if not isinstance(document, dict):
            continue
        bindings.setdefault(principal.id, {"principal": principal, "policies": []})["policies"].append(
            {"resource": policy, "document": document}
        )
    return bindings.values()


def allowed_statement(statement):
    return isinstance(statement, dict) and statement.get("Effect") == "Allow"


def has_action(actions, candidates):
    normalized = {str(item).lower() for item in as_list(actions)}
    return bool(normalized & {item.lower() for item in candidates})


class IAMPolicyAllowAllRule(BaseRule):
    rule_id = "IAM_POLICY_ALLOW_ALL"
    title = "IAM principal has a policy allowing all actions on all resources"
    category = "IDENTITY_ACCESS"
    severity = "CRITICAL"

    def evaluate(self, context):
        findings = []
        for binding in principal_policy_documents(context):
            matches = []
            for policy in binding["policies"]:
                for statement in statements(policy["document"]):
                    if allowed_statement(statement) and "*" in as_list(statement.get("Action")) and "*" in as_list(statement.get("Resource")):
                        matches.append({
                            "policy_id": policy["resource"].id,
                            "policy_name": policy["resource"].name,
                            "statement": statement,
                        })
            if matches:
                principal = binding["principal"]
                findings.append(self.finding(
                    context,
                    principal,
                    description="An attached identity policy grants Action '*' on Resource '*'.",
                    evidence={"matches": matches},
                    related_resources=[item["policy_id"] for item in matches],
                    assumptions=[EFFECTIVE_PERMISSION_ASSUMPTION],
                    remediation="Replace wildcard permissions with the minimum actions and resources required.",
                    attack_effect="broad_iam_privilege",
                    tags=["privilege"],
                ))
        return RuleOutcome(findings)


class IAMPolicyServiceWildcardRule(BaseRule):
    rule_id = "IAM_POLICY_SERVICE_WILDCARD"
    title = "IAM principal has service-wide wildcard permissions"
    category = "IDENTITY_ACCESS"
    severity = "HIGH"

    def evaluate(self, context):
        findings = []
        for binding in principal_policy_documents(context):
            matches = []
            for policy in binding["policies"]:
                for statement in statements(policy["document"]):
                    wildcard_actions = [
                        action
                        for action in as_list(statement.get("Action"))
                        if isinstance(action, str) and re.fullmatch(r"[a-z0-9-]+:\*", action.lower())
                    ]
                    if allowed_statement(statement) and wildcard_actions:
                        matches.append({
                            "policy_id": policy["resource"].id,
                            "actions": wildcard_actions,
                            "resources": as_list(statement.get("Resource")),
                            "condition": statement.get("Condition") or {},
                        })
            if matches:
                principal = binding["principal"]
                findings.append(self.finding(
                    context,
                    principal,
                    description="An attached identity policy allows every action in one or more AWS services.",
                    evidence={"matches": matches},
                    related_resources=[item["policy_id"] for item in matches],
                    assumptions=[EFFECTIVE_PERMISSION_ASSUMPTION],
                    remediation="Replace service wildcards with the exact API actions required.",
                    attack_effect="service_wide_privilege",
                    tags=["privilege"],
                ))
        return RuleOutcome(findings)


class IAMPrincipalS3AccessRule(BaseRule):
    rule_id = "IAM_PRINCIPAL_S3_ACCESS"
    title = "IAM principal can request S3 data operations"
    category = "IDENTITY_ACCESS"
    severity = "MEDIUM"

    READ_ACTIONS = {"s3:getobject"}
    WRITE_ACTIONS = {"s3:putobject"}

    def evaluate(self, context):
        findings = []
        for binding in principal_policy_documents(context):
            permissions = []
            has_write = False
            for policy in binding["policies"]:
                for statement in statements(policy["document"]):
                    if not allowed_statement(statement):
                        continue
                    actions = {str(item).lower() for item in as_list(statement.get("Action"))}
                    access = []
                    if actions & self.READ_ACTIONS:
                        access.append("READ")
                    if actions & self.WRITE_ACTIONS:
                        access.append("WRITE")
                        has_write = True
                    if access:
                        permissions.append({
                            "policy_id": policy["resource"].id,
                            "actions": as_list(statement.get("Action")),
                            "resources": as_list(statement.get("Resource")),
                            "access": access,
                            "condition": statement.get("Condition") or {},
                        })
            if permissions:
                principal = binding["principal"]
                assumptions = [EFFECTIVE_PERMISSION_ASSUMPTION]
                if any(
                    item.source_id == principal.id and item.evidence.get("permission_boundary")
                    for item in context.relationships
                ):
                    assumptions.append("A permission boundary exists and may further restrict this access.")
                findings.append(self.finding(
                    context,
                    principal,
                    description="Collected identity policies explicitly allow S3 GetObject or PutObject operations.",
                    evidence={"permissions": permissions, "access": "READ_WRITE" if has_write else "READ"},
                    related_resources=[item["policy_id"] for item in permissions],
                    assumptions=assumptions,
                    remediation="Restrict S3 actions and Resource ARNs to required buckets and object prefixes.",
                    attack_effect="iam_to_s3",
                    severity="HIGH" if has_write else "MEDIUM",
                    tags=["privilege", "data_access"],
                ))
        return RuleOutcome(findings)


class IAMRoleEC2TrustRule(BaseRule):
    rule_id = "IAM_ROLE_TRUSTS_EC2"
    title = "IAM role can be assumed by EC2"
    category = "IDENTITY_ACCESS"
    severity = "INFO"

    def evaluate(self, context):
        findings = []
        for role in context.resources_of_type("IAMRole"):
            matches = []
            for statement in statements(role.properties.get("trust_policy")):
                principal = statement.get("Principal") or {}
                services = as_list(principal.get("Service")) if isinstance(principal, dict) else []
                actions = {str(item).lower() for item in as_list(statement.get("Action"))}
                if (
                    allowed_statement(statement)
                    and "ec2.amazonaws.com" in {str(item).lower() for item in services}
                    and bool(actions & {"sts:assumerole", "sts:*", "*"})
                ):
                    matches.append(statement)
            if matches:
                findings.append(self.finding(
                    context,
                    role,
                    description="The role trust policy allows the EC2 service to assume this role. This is an enabling relationship, not a privilege escalation by itself.",
                    evidence={"matching_statements": matches},
                    assumptions=["Role attachment and workload compromise must be established separately."],
                    remediation="Keep the EC2 trust only when the role is intentionally used by an instance profile.",
                    attack_effect="ec2_can_assume_role",
                    tags=["enabling_condition"],
                ))
        return RuleOutcome(findings)


IAM_RULES = (
    IAMPolicyAllowAllRule(),
    IAMPolicyServiceWildcardRule(),
    IAMPrincipalS3AccessRule(),
    IAMRoleEC2TrustRule(),
)
