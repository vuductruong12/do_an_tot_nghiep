from __future__ import annotations

from rules.base import BaseRule, RuleOutcome
from rules.iam import as_list, statements


BPA_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)
PUBLIC_GROUP_SUFFIXES = (
    "/global/AllUsers",
    "/global/AuthenticatedUsers",
)


def public_principal(principal):
    if principal == "*":
        return True
    if not isinstance(principal, dict):
        return False
    return "*" in as_list(principal.get("AWS"))


def resource_matches_bucket(resource_value, bucket):
    bucket_arn = bucket.resource_arn or f"arn:aws:s3:::{bucket.resource_id}"
    for value in as_list(resource_value):
        if value == "*" or value == bucket_arn or str(value).startswith(bucket_arn + "/"):
            return True
    return False


def action_access(actions):
    access = set()
    for action in (str(item).lower() for item in as_list(actions)):
        if action in {"*", "s3:*", "s3:getobject", "s3:listbucket"} or action.startswith(("s3:get", "s3:list")):
            access.add("READ")
        if action in {"*", "s3:*", "s3:putobject", "s3:deleteobject"} or action.startswith(("s3:put", "s3:delete")):
            access.add("WRITE")
    return access


def policy_public_access(bucket):
    matches = []
    for statement in statements(bucket.properties.get("policy")):
        if statement.get("Effect") != "Allow" or not public_principal(statement.get("Principal")):
            continue
        if not resource_matches_bucket(statement.get("Resource"), bucket):
            continue
        access = action_access(statement.get("Action"))
        matches.append({"access": sorted(access), "statement": statement})
    return matches


def acl_public_access(bucket):
    matches = []
    acl = bucket.properties.get("acl") or {}
    for grant in acl.get("Grants", []):
        grantee = grant.get("Grantee") or {}
        uri = grantee.get("URI") or ""
        if not any(uri.endswith(suffix) for suffix in PUBLIC_GROUP_SUFFIXES):
            continue
        permission = grant.get("Permission")
        access = set()
        if permission in {"READ", "READ_ACP", "FULL_CONTROL"}:
            access.add("READ")
        if permission in {"WRITE", "WRITE_ACP", "FULL_CONTROL"}:
            access.add("WRITE")
        matches.append({"access": sorted(access), "grant": grant})
    return matches


def effective_bpa(context, bucket):
    account_resources = [
        item
        for item in context.resources_of_type("S3AccountPublicAccessBlock")
        if item.account_id == bucket.account_id
    ]
    account_config = (
        account_resources[0].properties.get("configuration") if account_resources else None
    ) or {}
    bucket_config = bucket.properties.get("public_access_block") or {}
    return {
        flag: bool(account_config.get(flag)) or bool(bucket_config.get(flag))
        for flag in BPA_FLAGS
    }


def acl_enabled(bucket):
    controls = bucket.properties.get("ownership_controls") or {}
    rules = controls.get("Rules", []) if isinstance(controls, dict) else []
    return not any(
        isinstance(rule, dict) and rule.get("ObjectOwnership") == "BucketOwnerEnforced"
        for rule in rules
    )


def access_evidence(context, bucket, access_type):
    bpa = effective_bpa(context, bucket)
    policy = [item for item in policy_public_access(bucket) if access_type in item["access"]]
    acl = [item for item in acl_public_access(bucket) if access_type in item["access"]]
    effective_policy = policy if not bpa["RestrictPublicBuckets"] else []
    bucket_acl_enabled = acl_enabled(bucket)
    effective_acl = acl if not bpa["IgnorePublicAcls"] and bucket_acl_enabled else []
    return {
        "effective": bool(effective_policy or effective_acl),
        "effective_sources": [
            *("BUCKET_POLICY" for _ in effective_policy),
            *("ACL" for _ in effective_acl),
        ],
        "policy_matches": policy,
        "acl_matches": acl,
        "acl_enabled_by_object_ownership": bucket_acl_enabled,
        "effective_public_access_block": bpa,
    }


class _S3PublicAccessRule(BaseRule):
    access_type = "READ"

    def evaluate(self, context):
        if not context.operation_available("s3", "get_public_access_block", service="S3Control"):
            return RuleOutcome.skipped("Account-level S3 Public Access Block coverage is unavailable")
        findings = []
        for bucket in context.resources_of_type("S3Bucket"):
            evidence = access_evidence(context, bucket, self.access_type)
            if evidence["effective"]:
                findings.append(self.finding(
                    context,
                    bucket,
                    description=f"Public {self.access_type.lower()} access is effective through the bucket policy or ACL after Public Access Block evaluation.",
                    evidence=evidence,
                    remediation="Remove public policy/ACL grants and enable all effective Public Access Block controls.",
                    attack_effect=f"public_s3_{self.access_type.lower()}",
                    tags=["entry", "data_exposure"],
                ))
        return RuleOutcome(findings)


class S3PublicReadRule(_S3PublicAccessRule):
    rule_id = "S3_PUBLIC_READ"
    title = "S3 bucket allows effective public read access"
    category = "DATA_EXPOSURE"
    severity = "CRITICAL"
    access_type = "READ"


class S3PublicWriteRule(_S3PublicAccessRule):
    rule_id = "S3_PUBLIC_WRITE"
    title = "S3 bucket allows effective public write access"
    category = "DATA_EXPOSURE"
    severity = "CRITICAL"
    access_type = "WRITE"


class S3BucketPolicyPublicRule(BaseRule):
    rule_id = "S3_BUCKET_POLICY_PUBLIC"
    title = "S3 bucket policy contains a public principal"
    category = "DATA_EXPOSURE"
    severity = "MEDIUM"

    def evaluate(self, context):
        findings = []
        account_coverage = context.operation_available("s3", "get_public_access_block", service="S3Control")
        for bucket in context.resources_of_type("S3Bucket"):
            matches = policy_public_access(bucket)
            if not matches:
                continue
            effective_types = set()
            if account_coverage:
                for access_type in ("READ", "WRITE"):
                    if access_evidence(context, bucket, access_type)["effective"]:
                        effective_types.add(access_type)
            if effective_types:
                continue
            findings.append(self.finding(
                context,
                bucket,
                description="The bucket policy contains a public principal, but effective public read/write was not established from available data.",
                evidence={
                    "policy_matches": matches,
                    "effective_public_access_block": effective_bpa(context, bucket) if account_coverage else None,
                    "account_bpa_coverage": account_coverage,
                },
                assumptions=["This finding does not claim effective anonymous access."],
                remediation="Remove public principals unless explicitly required and protected by reviewed conditions.",
                attack_effect="public_policy_configuration",
                tags=["data_exposure_configuration"],
            ))
        return RuleOutcome(findings)


class S3BlockPublicAccessIncompleteRule(BaseRule):
    rule_id = "S3_BLOCK_PUBLIC_ACCESS_INCOMPLETE"
    title = "S3 effective Public Access Block is incomplete"
    category = "DATA_EXPOSURE"
    severity = "HIGH"

    def evaluate(self, context):
        if not context.operation_available("s3", "get_public_access_block", service="S3Control"):
            return RuleOutcome.skipped("Account-level S3 Public Access Block coverage is unavailable")
        findings = []
        for bucket in context.resources_of_type("S3Bucket"):
            configuration = effective_bpa(context, bucket)
            missing = [flag for flag, enabled in configuration.items() if not enabled]
            if missing:
                findings.append(self.finding(
                    context,
                    bucket,
                    description="One or more effective S3 Public Access Block controls are disabled at both account and bucket level.",
                    evidence={"effective_configuration": configuration, "disabled_controls": missing},
                    remediation="Enable all four S3 Public Access Block controls at account or bucket level.",
                    attack_effect="weakened_public_access_guardrail",
                    tags=["data_exposure"],
                ))
        return RuleOutcome(findings)


class S3SensitiveBucketRule(BaseRule):
    rule_id = "S3_SENSITIVE_BUCKET"
    title = "S3 bucket is marked as a sensitive target"
    category = "DATA_EXPOSURE"
    severity = "INFO"

    def evaluate(self, context):
        findings = []
        for bucket in context.resources_of_type("S3Bucket"):
            sensitive = str(bucket.tags.get("Sensitive", "")).lower() == "true"
            asset_value = bucket.tags.get("AssetValue")
            if sensitive or asset_value:
                findings.append(self.finding(
                    context,
                    bucket,
                    description="Bucket tags identify this resource as sensitive or assign an asset value for path prioritization.",
                    evidence={"Sensitive": bucket.tags.get("Sensitive"), "AssetValue": asset_value},
                    remediation=None,
                    attack_effect="sensitive_data_target",
                    tags=["target"],
                ))
        return RuleOutcome(findings)


S3_RULES = (
    S3PublicReadRule(),
    S3PublicWriteRule(),
    S3BucketPolicyPublicRule(),
    S3BlockPublicAccessIncompleteRule(),
    S3SensitiveBucketRule(),
)
