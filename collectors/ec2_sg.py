from __future__ import annotations

from core.inventory import CollectorResult
from core.runtime import ScanIssue
from core.schemas import Relationship, Resource, utc_now
from collectors.base import CollectorBase, json_safe


class EC2SecurityGroupCollector(CollectorBase):
    name = "ec2_sg"

    OPERATIONS = (
        ("describe_instances", "Reservations"),
        ("describe_network_interfaces", "NetworkInterfaces"),
        ("describe_security_groups", "SecurityGroups"),
        ("describe_subnets", "Subnets"),
        ("describe_route_tables", "RouteTables"),
        ("describe_internet_gateways", "InternetGateways"),
    )

    def collect(self) -> CollectorResult:
        result = CollectorResult(collector=self.name)
        if not self.context.account_id:
            result.attempted_operations = 1
            result.issues.append(ScanIssue(
                level="ERROR",
                stage="collection_initialization",
                plugin=self.name,
                error_code="MissingAccountId",
                message="ScanContext.account_id is required for stable resource identity",
            ))
            return result
        ec2 = self.client("ec2")
        raw: dict[str, list] = {}
        for operation, result_key in self.OPERATIONS:
            result.attempted_operations += 1
            items, issue = self.paginated(ec2, operation, result_key, service="EC2")
            raw[operation] = items
            if issue:
                result.issues.append(issue)
            else:
                result.successful_operations += 1

        instances = [
            instance
            for reservation in raw["describe_instances"]
            for instance in reservation.get("Instances", [])
        ]
        observed_at = utc_now()
        resources, relationships = self._build_inventory(raw, instances, observed_at)
        result.resources.extend(resources)
        result.relationships.extend(relationships)
        return result

    def _build_inventory(self, raw, instances, observed_at):
        resources: list[Resource] = []
        relationships: list[Relationship] = []
        index: dict[tuple[str, str], Resource] = {}
        account_id = self.context.account_id
        region = self.context.region

        def add(resource_type, resource_id, *, arn=None, name=None, properties=None, tags=None):
            if not resource_id:
                return None
            resource = Resource(
                resource_type=resource_type,
                resource_id=resource_id,
                resource_arn=arn,
                account_id=account_id,
                region=region,
                name=name,
                properties=json_safe(properties or {}),
                tags=tags or {},
                observed_at=observed_at,
            )
            index[(resource_type, resource_id)] = resource
            resources.append(resource)
            return resource

        for instance in instances:
            tags = {item["Key"]: item.get("Value", "") for item in instance.get("Tags", []) if item.get("Key")}
            profile = instance.get("IamInstanceProfile") or {}
            add(
                "EC2Instance",
                instance.get("InstanceId"),
                name=tags.get("Name"),
                properties={
                    "state": (instance.get("State") or {}).get("Name"),
                    "private_ip": instance.get("PrivateIpAddress"),
                    "public_ip": instance.get("PublicIpAddress"),
                    "vpc_id": instance.get("VpcId"),
                    "subnet_id": instance.get("SubnetId"),
                    "security_group_ids": [item.get("GroupId") for item in instance.get("SecurityGroups", [])],
                    "network_interface_ids": [item.get("NetworkInterfaceId") for item in instance.get("NetworkInterfaces", [])],
                    "instance_profile_arn": profile.get("Arn"),
                    "metadata_options": instance.get("MetadataOptions") or {},
                },
                tags=tags,
            )
            if profile.get("Arn"):
                add("IAMInstanceProfile", profile["Arn"].rsplit("/", 1)[-1], arn=profile["Arn"])

        for eni in raw["describe_network_interfaces"]:
            add(
                "NetworkInterface",
                eni.get("NetworkInterfaceId"),
                properties={
                    "vpc_id": eni.get("VpcId"),
                    "subnet_id": eni.get("SubnetId"),
                    "private_ip": eni.get("PrivateIpAddress"),
                    "public_ip": ((eni.get("Association") or {}).get("PublicIp")),
                    "security_group_ids": [item.get("GroupId") for item in eni.get("Groups", [])],
                    "attachment": eni.get("Attachment") or {},
                },
            )

        for group in raw["describe_security_groups"]:
            add(
                "SecurityGroup",
                group.get("GroupId"),
                name=group.get("GroupName"),
                properties={
                    "vpc_id": group.get("VpcId"),
                    "description": group.get("Description"),
                    "ingress": [self._normalize_permission(item) for item in group.get("IpPermissions", [])],
                    "egress": [self._normalize_permission(item) for item in group.get("IpPermissionsEgress", [])],
                },
                tags={item["Key"]: item.get("Value", "") for item in group.get("Tags", []) if item.get("Key")},
            )

        for subnet in raw["describe_subnets"]:
            add(
                "Subnet",
                subnet.get("SubnetId"),
                properties={
                    "vpc_id": subnet.get("VpcId"),
                    "cidr_block": subnet.get("CidrBlock"),
                    "ipv6_cidr_blocks": [item.get("Ipv6CidrBlock") for item in subnet.get("Ipv6CidrBlockAssociationSet", [])],
                    "map_public_ip_on_launch": subnet.get("MapPublicIpOnLaunch"),
                },
                tags={item["Key"]: item.get("Value", "") for item in subnet.get("Tags", []) if item.get("Key")},
            )

        for route_table in raw["describe_route_tables"]:
            add(
                "RouteTable",
                route_table.get("RouteTableId"),
                properties={
                    "vpc_id": route_table.get("VpcId"),
                    "associations": route_table.get("Associations", []),
                    "routes": route_table.get("Routes", []),
                },
                tags={item["Key"]: item.get("Value", "") for item in route_table.get("Tags", []) if item.get("Key")},
            )

        for gateway in raw["describe_internet_gateways"]:
            add(
                "InternetGateway",
                gateway.get("InternetGatewayId"),
                properties={"attachments": gateway.get("Attachments", [])},
                tags={item["Key"]: item.get("Value", "") for item in gateway.get("Tags", []) if item.get("Key")},
            )

        vpc_ids = {
            value
            for items in raw.values()
            for item in items
            for value in [item.get("VpcId")]
            if value
        }
        vpc_ids.update(instance.get("VpcId") for instance in instances if instance.get("VpcId"))
        for gateway in raw["describe_internet_gateways"]:
            vpc_ids.update(item.get("VpcId") for item in gateway.get("Attachments", []) if item.get("VpcId"))
        for vpc_id in sorted(vpc_ids):
            if ("VPC", vpc_id) not in index:
                add("VPC", vpc_id)

        def relate(source_type, source_id, relation, target_type, target_id, evidence=None):
            source = index.get((source_type, source_id))
            target = index.get((target_type, target_id))
            if not source or not target:
                return
            relationships.append(Relationship(
                source_id=source.id,
                target_id=target.id,
                relationship_type=relation,
                account_id=account_id,
                region=region,
                evidence=json_safe(evidence or {}),
                observed_at=observed_at,
            ))

        for instance in instances:
            instance_id = instance.get("InstanceId")
            for eni in instance.get("NetworkInterfaces", []):
                relate("EC2Instance", instance_id, "HAS_NETWORK_INTERFACE", "NetworkInterface", eni.get("NetworkInterfaceId"))
            relate("EC2Instance", instance_id, "IN_SUBNET", "Subnet", instance.get("SubnetId"))
            profile = instance.get("IamInstanceProfile") or {}
            if profile.get("Arn"):
                relate("EC2Instance", instance_id, "USES_INSTANCE_PROFILE", "IAMInstanceProfile", profile["Arn"].rsplit("/", 1)[-1])

        for eni in raw["describe_network_interfaces"]:
            eni_id = eni.get("NetworkInterfaceId")
            for group in eni.get("Groups", []):
                relate("NetworkInterface", eni_id, "SECURED_BY", "SecurityGroup", group.get("GroupId"))

        explicit_subnets = set()
        main_by_vpc = {}
        for route_table in raw["describe_route_tables"]:
            table_id = route_table.get("RouteTableId")
            relate("RouteTable", table_id, "ATTACHED_TO", "VPC", route_table.get("VpcId"))
            for association in route_table.get("Associations", []):
                if association.get("SubnetId"):
                    explicit_subnets.add(association["SubnetId"])
                    relate("Subnet", association["SubnetId"], "USES_ROUTE_TABLE", "RouteTable", table_id)
                if association.get("Main"):
                    main_by_vpc[route_table.get("VpcId")] = table_id
        for subnet in raw["describe_subnets"]:
            subnet_id = subnet.get("SubnetId")
            if subnet_id not in explicit_subnets:
                relate("Subnet", subnet_id, "USES_ROUTE_TABLE", "RouteTable", main_by_vpc.get(subnet.get("VpcId")), {"association": "main"})

        for gateway in raw["describe_internet_gateways"]:
            for attachment in gateway.get("Attachments", []):
                relate("InternetGateway", gateway.get("InternetGatewayId"), "ATTACHED_TO", "VPC", attachment.get("VpcId"))

        return resources, relationships

    @staticmethod
    def _normalize_permission(permission):
        return {
            "protocol": permission.get("IpProtocol"),
            "from_port": permission.get("FromPort"),
            "to_port": permission.get("ToPort"),
            "ipv4_ranges": [item.get("CidrIp") for item in permission.get("IpRanges", [])],
            "ipv6_ranges": [item.get("CidrIpv6") for item in permission.get("Ipv6Ranges", [])],
            "prefix_list_ids": [item.get("PrefixListId") for item in permission.get("PrefixListIds", [])],
            "referenced_groups": [
                {"group_id": item.get("GroupId"), "user_id": item.get("UserId")}
                for item in permission.get("UserIdGroupPairs", [])
            ],
        }
