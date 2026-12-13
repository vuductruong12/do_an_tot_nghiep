from core.finding import build_finding
from core.aws_client import create_read_client

iam = None
plugin_region = None
plugin_account = None

def init(session, context):
    global iam, plugin_region, plugin_account
    iam = create_read_client(session, "iam")
    plugin_region = context.region
    plugin_account = context.account_id

def run():
    findings = []

    # ===========================
    # RULE 1: User Without MFA
    # ===========================
    users = iam.list_users()["Users"]

    for user in users:
        uname = user["UserName"]

        mfa = iam.list_mfa_devices(UserName=uname)
        if len(mfa["MFADevices"]) == 0:
            findings.append(build_finding(
                rule_id="IAM_USER_WITHOUT_MFA",
                title="IAM user without MFA",
                service="IAM",
                resource_type="IAMUser",
                resource_id=uname,
                resource_arn=user.get("Arn"),
                resource_name=uname,
                account_id=plugin_account,
                region=plugin_region,
                severity="CRITICAL",
                category="IDENTITY_ACCESS",
                tags=["privilege_escalation_path"],
                related_resources=[],
                attack_effect="weakened_account_protection",
                description=f"IAM User WITHOUT MFA: {uname}",
                evidence={"user_name": uname, "mfa_enabled": False},
                remediation="Enable MFA for IAM users with console or API access.",
                compliance=["CIS-AWS"]
            ))

    # ===========================
    # RULE 2: IAM Over-Permission (*:*)
    # ===========================

    policies = iam.list_policies(Scope='Local')["Policies"]

    for p in policies:
        arn = p["Arn"]
        default_version = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]

        doc = iam.get_policy_version(
            PolicyArn=arn,
            VersionId=default_version
        )["PolicyVersion"]["Document"]

        statements = doc.get("Statement", [])

        # accept both single object or list
        if isinstance(statements, dict):
            statements = [statements]

        for stmt in statements:
            effect = stmt.get("Effect")
            action = stmt.get("Action")
            resource = stmt.get("Resource")

            if effect == "Allow":
                # check "*"
                if action == "*" and resource == "*":
                    findings.append(build_finding(
                        rule_id="IAM_POLICY_ALLOW_ALL",
                        title="IAM policy allows all actions on all resources",
                        service="IAM",
                        resource_type="IAMPolicy",
                        resource_id=arn,
                        resource_arn=arn,
                        resource_name=p["PolicyName"],
                        account_id=plugin_account,
                        region=plugin_region,
                        severity="CRITICAL",
                        category="IDENTITY_ACCESS",
                        tags=["privilege_escalation_path"],
                        related_resources=[],
                        attack_effect="full_account_privilege",
                        description=f"IAM Over-Permission (*:*) in Policy: {p['PolicyName']}",
                        evidence={
                            "policy_name": p["PolicyName"],
                            "policy_arn": arn,
                            "effect": effect,
                            "action": action,
                            "resource": resource,
                        },
                        remediation="Replace wildcard Action/Resource with least-privilege permissions.",
                        compliance=["CIS-AWS"]
                    ))

    return findings
