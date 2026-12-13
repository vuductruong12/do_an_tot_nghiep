from core.finding import build_finding
from core.aws_client import create_read_client

s3 = None
plugin_region = None
plugin_account = None

def init(session, context):
    global s3, plugin_region, plugin_account
    s3 = create_read_client(session, "s3")
    plugin_region = context.region
    plugin_account = context.account_id

def run():
    findings = []
    buckets = s3.list_buckets().get("Buckets", [])

    for b in buckets:
        name = b["Name"]

        # Public bucket
        try:
            status = s3.get_bucket_policy_status(Bucket=name)
            if status.get("PolicyStatus", {}).get("IsPublic"):
                findings.append(build_finding(
                    rule_id="S3_BUCKET_PUBLIC",
                    title="S3 bucket is publicly accessible",
                    service="S3",
                    resource_type="S3Bucket",
                    resource_id=name,
                    resource_arn=f"arn:aws:s3:::{name}",
                    resource_name=name,
                    account_id=plugin_account,
                    region=plugin_region,
                    severity="CRITICAL",
                    category="DATA_EXPOSURE",
                    tags=["entry"],
                    related_resources=[],
                    attack_effect="public_data_access",
                    description=f"S3 Bucket PUBLIC: {name}",
                    evidence={"bucket_name": name, "is_public": True},
                    remediation="Block public access and tighten bucket policy.",
                    compliance=["CIS-AWS"]
                ))
        except Exception:
            pass

        # Versioning
        ver = s3.get_bucket_versioning(Bucket=name)
        if ver.get("Status") != "Enabled":
            findings.append(build_finding(
                rule_id="S3_VERSIONING_DISABLED",
                title="S3 bucket versioning is disabled",
                service="S3",
                resource_type="S3Bucket",
                resource_id=name,
                resource_arn=f"arn:aws:s3:::{name}",
                resource_name=name,
                account_id=plugin_account,
                region=plugin_region,
                severity="MEDIUM",
                category="RESILIENCE",
                tags=[],
                related_resources=[],
                attack_effect="reduced_recovery_capability",
                description=f"S3 Versioning DISABLED: {name}",
                evidence={"bucket_name": name, "versioning_status": ver.get("Status")},
                remediation="Enable S3 bucket versioning for rollback and recovery.",
                compliance=["CIS-AWS"]
            ))

    return findings
