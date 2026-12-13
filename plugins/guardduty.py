from core.finding import build_finding
from core.aws_client import create_read_client

guardduty = None
plugin_region = None
plugin_account = None

def init(session, context):
    global guardduty, plugin_region, plugin_account
    guardduty = create_read_client(session, "guardduty")
    plugin_region = context.region
    plugin_account = context.account_id

def run():
    findings = []
    try:
        detectors = guardduty.list_detectors()["DetectorIds"]

        if len(detectors) == 0:
            findings.append(build_finding(
                rule_id="GUARDDUTY_DISABLED",
                title="GuardDuty is disabled",
                service="GuardDuty",
                resource_type="GuardDutyDetector",
                resource_id=None,
                resource_name=None,
                account_id=plugin_account,
                region=plugin_region,
                severity="HIGH",
                category="THREAT_DETECTION",
                tags=["defense_evasion"],
                related_resources=[],
                attack_effect="reduced_threat_detection",
                description="GuardDuty DISABLED",
                evidence={"detector_count": 0},
                remediation="Enable GuardDuty in this region.",
                compliance=["CIS-AWS"]
            ))

    except Exception as e:
        findings.append(build_finding(
            rule_id="GUARDDUTY_UNAVAILABLE",
            title="GuardDuty is unavailable in this account or region",
            service="GuardDuty",
            resource_type="GuardDutyDetector",
            resource_id=None,
            resource_name=None,
            account_id=plugin_account,
            region=plugin_region,
            severity="INFO",
            category="TOOLING",
            tags=[],
            related_resources=[],
            attack_effect=None,
            description=f"GuardDuty not available in this account: {str(e)}",
            evidence={"error": str(e)},
            remediation="Verify region support and IAM permissions for GuardDuty.",
            compliance=[]
        ))

    return findings
