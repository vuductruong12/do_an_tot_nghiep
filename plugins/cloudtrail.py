from core.finding import build_finding
from core.aws_client import create_read_client

cloudtrail = None
plugin_region = None
plugin_account = None

def init(session, context):
    global cloudtrail, plugin_region, plugin_account
    cloudtrail = create_read_client(session, "cloudtrail")
    plugin_region = context.region
    plugin_account = context.account_id

def run():
    findings = []

    trails = cloudtrail.list_trails().get("Trails", [])

    if len(trails) == 0:
        findings.append(build_finding(
            rule_id="CLOUDTRAIL_DISABLED",
            title="CloudTrail is disabled",
            service="CloudTrail",
            resource_type="CloudTrail",
            resource_id=None,
            resource_name=None,
            account_id=plugin_account,
            region=plugin_region,
            severity="CRITICAL",
            category="LOGGING_MONITORING",
            tags=["defense_evasion"],
            related_resources=[],
            attack_effect="reduced_audit_visibility",
            description="CloudTrail is DISABLED",
            evidence={"trail_count": 0},
            remediation="Enable CloudTrail and log all management events.",
            compliance=["CIS-AWS"]
        ))
        return findings

    for trail in trails:
        status = cloudtrail.get_trail_status(Name=trail['Name'])
        if not status.get("IsLogging", False):
            findings.append(build_finding(
                rule_id="CLOUDTRAIL_NOT_LOGGING",
                title="CloudTrail trail is not logging",
                service="CloudTrail",
                resource_type="CloudTrail",
                resource_id=trail["TrailARN"] if "TrailARN" in trail else trail["Name"],
                resource_arn=trail.get("TrailARN"),
                resource_name=trail["Name"],
                account_id=plugin_account,
                region=plugin_region,
                severity="HIGH",
                category="LOGGING_MONITORING",
                tags=["defense_evasion"],
                related_resources=[],
                attack_effect="reduced_audit_visibility",
                description=f"CloudTrail NOT LOGGING: {trail['Name']}",
                evidence={"trail_name": trail["Name"], "is_logging": False},
                remediation="Enable logging for all active CloudTrail trails.",
                compliance=["CIS-AWS"]
            ))

    return findings
