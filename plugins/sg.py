from core.finding import build_finding
from core.aws_client import create_read_client

ec2 = None
plugin_region = None
plugin_account = None

def init(session, context):
    global ec2, plugin_region, plugin_account
    ec2 = create_read_client(session, "ec2")
    plugin_region = context.region
    plugin_account = context.account_id

def run():
    findings = []
    groups = ec2.describe_security_groups()["SecurityGroups"]

    for sg in groups:
        sg_name = sg.get("GroupName", sg.get("GroupId"))

        for perm in sg.get("IpPermissions", []):
            ip_ranges = perm.get("IpRanges", [])
            from_port = perm.get("FromPort")
            to_port = perm.get("ToPort")

            # CASE 1: SSH port 22 open
            for ip in ip_ranges:
                cidr = ip.get("CidrIp")

                if cidr == "0.0.0.0/0":
                    
                    # RULE 1 - SSH port 22 open
                    if from_port == 22:
                        findings.append(build_finding(
                            rule_id="SG_OPEN_SSH_WORLD",
                            title="Security Group allows SSH from the Internet",
                            service="EC2",
                            resource_type="SecurityGroup",
                            resource_id=sg.get("GroupId"),
                            resource_name=sg_name,
                            account_id=plugin_account,
                            region=plugin_region,
                            severity="CRITICAL",
                            category="NETWORK_EXPOSURE",
                            tags=["entry"],
                            related_resources=[],
                            attack_effect="internet_to_ec2",
                            description=f"SSH (22) OPEN TO WORLD in SG: {sg_name}",
                            evidence={"cidr": cidr, "port": 22, "protocol": perm.get("IpProtocol")},
                            remediation="Restrict SSH (22) to trusted IP ranges only.",
                            compliance=["CIS-AWS"]
                        ))

                    # RULE 2 - ANY inbound port open
                    port_label = from_port if from_port is not None else "ALL"
                    findings.append(build_finding(
                        rule_id="SG_OPEN_PORT_WORLD",
                        title="Security Group allows inbound traffic from the Internet",
                        service="EC2",
                        resource_type="SecurityGroup",
                        resource_id=sg.get("GroupId"),
                        resource_name=sg_name,
                        account_id=plugin_account,
                        region=plugin_region,
                        severity="HIGH",
                        category="NETWORK_EXPOSURE",
                        tags=["entry"],
                        related_resources=[],
                        attack_effect="internet_to_ec2",
                        description=f"Security Group inbound OPEN to world on port {port_label}: {sg_name}",
                        evidence={
                            "cidr": cidr,
                            "port": from_port,
                            "to_port": to_port,
                            "protocol": perm.get("IpProtocol"),
                        },
                        remediation="Restrict inbound rules from 0.0.0.0/0 to trusted networks.",
                        compliance=["CIS-AWS"]
                    ))

    return findings
