from __future__ import annotations

from rules.base import BaseRule, RuleContext, RuleOutcome


def world_sources(permission):
    sources = []
    if "0.0.0.0/0" in permission.get("ipv4_ranges", []):
        sources.append("0.0.0.0/0")
    if "::/0" in permission.get("ipv6_ranges", []):
        sources.append("::/0")
    return sources


def is_all_ports(permission):
    protocol = str(permission.get("protocol"))
    start = permission.get("from_port")
    end = permission.get("to_port")
    return protocol == "-1" or (start == 0 and end == 65535)


def covers_tcp_port(permission, port):
    protocol = str(permission.get("protocol"))
    if protocol not in {"tcp", "6", "-1"}:
        return False
    if protocol == "-1":
        return True
    start = permission.get("from_port")
    end = permission.get("to_port")
    return isinstance(start, int) and isinstance(end, int) and start <= port <= end


def exposed_permissions(security_group):
    return [
        permission
        for permission in security_group.properties.get("ingress", [])
        if world_sources(permission)
    ]


class SecurityGroupOpenAllWorldRule(BaseRule):
    rule_id = "SG_OPEN_ALL_WORLD"
    title = "Security Group allows all inbound traffic from the Internet"
    category = "NETWORK_EXPOSURE"
    severity = "CRITICAL"
    references = ["https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html"]

    def evaluate(self, context):
        findings = []
        for group in context.resources_of_type("SecurityGroup"):
            matches = [item for item in exposed_permissions(group) if is_all_ports(item)]
            if matches:
                findings.append(self.finding(
                    context,
                    group,
                    description="Security Group has an all-port or all-protocol ingress rule from the IPv4 or IPv6 Internet.",
                    evidence={"matching_permissions": matches},
                    remediation="Restrict protocols, ports and source ranges to the minimum required.",
                    attack_effect="internet_ingress",
                    tags=["entry"],
                ))
        return RuleOutcome(findings)


class _AdminPortRule(BaseRule):
    port = 0

    def evaluate(self, context):
        findings = []
        for group in context.resources_of_type("SecurityGroup"):
            matches = [
                item for item in exposed_permissions(group)
                if not is_all_ports(item) and covers_tcp_port(item, self.port)
            ]
            if matches:
                findings.append(self.finding(
                    context,
                    group,
                    description=f"TCP port {self.port} is reachable from the IPv4 or IPv6 Internet.",
                    evidence={"port": self.port, "matching_permissions": matches},
                    remediation=f"Restrict TCP port {self.port} to approved administration networks.",
                    attack_effect="internet_ingress",
                    tags=["entry", "administrative_port"],
                ))
        return RuleOutcome(findings)


class SecurityGroupOpenSSHWorldRule(_AdminPortRule):
    rule_id = "SG_OPEN_SSH_WORLD"
    title = "Security Group allows SSH from the Internet"
    category = "NETWORK_EXPOSURE"
    severity = "CRITICAL"
    port = 22
    references = ["https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html"]


class SecurityGroupOpenRDPWorldRule(_AdminPortRule):
    rule_id = "SG_OPEN_RDP_WORLD"
    title = "Security Group allows RDP from the Internet"
    category = "NETWORK_EXPOSURE"
    severity = "CRITICAL"
    port = 3389
    references = ["https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html"]


class EC2PublicNetworkPathRule(BaseRule):
    rule_id = "EC2_PUBLIC_NETWORK_PATH"
    title = "EC2 instance has a public network path"
    category = "NETWORK_EXPOSURE"
    severity = "HIGH"

    def evaluate(self, context):
        findings = []
        for instance in context.resources_of_type("EC2Instance"):
            path = self._find_path(context, instance)
            if path:
                severity = "HIGH" if path["administrative_port"] else "MEDIUM"
                findings.append(self.finding(
                    context,
                    instance,
                    description="The instance has a public address, Internet-routed subnet, attached Internet Gateway and world-open ingress.",
                    evidence=path,
                    related_resources=path["resource_ids"],
                    remediation="Remove the public route/address or restrict the attached Security Group ingress.",
                    attack_effect="internet_to_ec2",
                    severity=severity,
                    tags=["entry"],
                ))
        return RuleOutcome(findings)

    def _find_path(self, context, instance):
        eni_resources = [
            context.by_id[item.target_id]
            for item in context.outgoing(instance.id, "HAS_NETWORK_INTERFACE")
            if item.target_id in context.by_id
        ]
        public_ip = instance.properties.get("public_ip") or next(
            (item.properties.get("public_ip") for item in eni_resources if item.properties.get("public_ip")),
            None,
        )
        if not public_ip:
            return None

        groups = []
        for eni in eni_resources:
            groups.extend(
                context.by_id[item.target_id]
                for item in context.outgoing(eni.id, "SECURED_BY")
                if item.target_id in context.by_id
            )
        permissions = [item for group in groups for item in exposed_permissions(group)]
        if not permissions:
            return None

        subnets = [
            context.by_id[item.target_id]
            for item in context.outgoing(instance.id, "IN_SUBNET")
            if item.target_id in context.by_id
        ]
        for subnet in subnets:
            for relation in context.outgoing(subnet.id, "USES_ROUTE_TABLE"):
                table = context.by_id.get(relation.target_id)
                if not table:
                    continue
                for route in table.properties.get("routes", []):
                    destination = route.get("DestinationCidrBlock") or route.get("DestinationIpv6CidrBlock")
                    gateway_id = route.get("GatewayId")
                    if destination not in {"0.0.0.0/0", "::/0"} or route.get("State", "active") != "active":
                        continue
                    gateways = [
                        item for item in context.resources_of_type("InternetGateway")
                        if item.resource_id == gateway_id
                    ]
                    if not gateways:
                        continue
                    attached_vpcs = {
                        context.by_id[item.target_id].resource_id
                        for gateway in gateways
                        for item in context.outgoing(gateway.id, "ATTACHED_TO")
                        if item.target_id in context.by_id
                    }
                    if instance.properties.get("vpc_id") not in attached_vpcs:
                        continue
                    return {
                        "public_ip": public_ip,
                        "route_destination": destination,
                        "internet_gateway_id": gateway_id,
                        "matching_permissions": permissions,
                        "administrative_port": any(
                            is_all_ports(item) or covers_tcp_port(item, 22) or covers_tcp_port(item, 3389)
                            for item in permissions
                        ),
                        "resource_ids": [
                            *(item.id for item in eni_resources),
                            *(item.id for item in groups),
                            subnet.id,
                            table.id,
                            *(item.id for item in gateways),
                        ],
                    }
        return None


class EC2IMDSv1AllowedRule(BaseRule):
    rule_id = "EC2_IMDSV1_ALLOWED"
    title = "EC2 instance allows IMDSv1"
    category = "IDENTITY_ACCESS"
    severity = "MEDIUM"
    confidence = "HIGH"

    def evaluate(self, context):
        findings = []
        for instance in context.resources_of_type("EC2Instance"):
            metadata = instance.properties.get("metadata_options") or {}
            if metadata.get("HttpEndpoint", "enabled") == "enabled" and metadata.get("HttpTokens") != "required":
                findings.append(self.finding(
                    context,
                    instance,
                    description="The metadata endpoint accepts requests without an IMDSv2 token. This configuration alone does not prove credential exposure.",
                    evidence={"metadata_options": metadata, "credential_exposure_confirmed": False},
                    assumptions=["An attacker still needs a workload-side request primitive or code execution to reach IMDS."],
                    remediation="Require IMDSv2 by setting HttpTokens to required.",
                    attack_effect="potential_metadata_credential_access",
                    tags=["potential_privilege_path"],
                ))
        return RuleOutcome(findings)


NETWORK_RULES = (
    SecurityGroupOpenAllWorldRule(),
    SecurityGroupOpenSSHWorldRule(),
    SecurityGroupOpenRDPWorldRule(),
    EC2PublicNetworkPathRule(),
    EC2IMDSv1AllowedRule(),
)
