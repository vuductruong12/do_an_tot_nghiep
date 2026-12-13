from __future__ import annotations

from core.inventory import CollectorResult
from core.runtime import ScanIssue
from core.schemas import Relationship, Resource, utc_now
from collectors.base import CollectorBase


class IAMCollector(CollectorBase):
    name = "iam"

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

        iam = self.client("iam")
        users = self._page(result, iam, "list_users", "Users")
        groups = self._page(result, iam, "list_groups", "Groups")
        roles = self._page(result, iam, "list_roles", "Roles")
        profiles = self._page(result, iam, "list_instance_profiles", "InstanceProfiles")
        # Only attached managed policies can contribute permissions to the
        # principals collected below. Fetching every AWS-managed policy makes
        # a small account produce more than a thousand irrelevant resources
        # and requires one GetPolicyVersion call per policy.
        policies = self._page(
            result,
            iam,
            "list_policies",
            "Policies",
            Scope="All",
            OnlyAttached=True,
        )
        observed_at = utc_now()
        resources, relationships = self._build_base(users, groups, roles, profiles, policies, observed_at)
        index = {(item.resource_type, item.resource_id): item for item in resources}

        for policy in policies:
            arn = policy.get("Arn")
            version_id = policy.get("DefaultVersionId")
            if not arn or not version_id:
                continue
            response = self._call(
                result,
                iam,
                "get_policy_version",
                service="IAM",
                PolicyArn=arn,
                VersionId=version_id,
            )
            if response is not None:
                index[("IAMPolicy", arn)].properties["document"] = (
                    response.get("PolicyVersion") or {}
                ).get("Document")

        for user in users:
            self._collect_principal_policies(
                result, iam, "user", user.get("UserName"), resources, relationships, index, observed_at
            )
            for group in self._page(
                result, iam, "list_groups_for_user", "Groups", UserName=user.get("UserName")
            ):
                self._relate(
                    relationships,
                    index,
                    "IAMUser",
                    user.get("UserName"),
                    "MEMBER_OF",
                    "IAMGroup",
                    group.get("GroupName"),
                    observed_at,
                )
            self._permission_boundary(user, "IAMUser", user.get("UserName"), resources, relationships, index, observed_at)

        for group in groups:
            self._collect_principal_policies(
                result, iam, "group", group.get("GroupName"), resources, relationships, index, observed_at
            )

        for role in roles:
            role_name = role.get("RoleName")
            self._collect_principal_policies(
                result, iam, "role", role_name, resources, relationships, index, observed_at
            )
            self._permission_boundary(role, "IAMRole", role_name, resources, relationships, index, observed_at)
            self._trust_relationships(role, resources, relationships, index, observed_at)

        result.resources.extend(resources)
        result.relationships.extend(relationships)
        return result

    def _page(self, result, client, operation, result_key, **kwargs):
        result.attempted_operations += 1
        items, issue = self.paginated(client, operation, result_key, service="IAM", **kwargs)
        if issue:
            result.issues.append(issue)
        else:
            result.successful_operations += 1
        return items

    def _call(self, result, client, operation, *, service, **kwargs):
        result.attempted_operations += 1
        response, issue = self.call(client, operation, service=service, **kwargs)
        if issue:
            result.issues.append(issue)
        else:
            result.successful_operations += 1
        return response

    def _build_base(self, users, groups, roles, profiles, policies, observed_at):
        resources = []
        relationships = []
        account_id = self.context.account_id
        region = self.context.region

        for user in users:
            resources.append(Resource(
                resource_type="IAMUser",
                resource_id=user.get("UserName"),
                resource_arn=user.get("Arn"),
                account_id=account_id,
                region=region,
                name=user.get("UserName"),
                properties={"path": user.get("Path"), "create_date": str(user.get("CreateDate")) if user.get("CreateDate") else None},
                observed_at=observed_at,
            ))
        for group in groups:
            resources.append(Resource(
                resource_type="IAMGroup",
                resource_id=group.get("GroupName"),
                resource_arn=group.get("Arn"),
                account_id=account_id,
                region=region,
                name=group.get("GroupName"),
                properties={"path": group.get("Path")},
                observed_at=observed_at,
            ))
        for role in roles:
            resources.append(Resource(
                resource_type="IAMRole",
                resource_id=role.get("RoleName"),
                resource_arn=role.get("Arn"),
                account_id=account_id,
                region=region,
                name=role.get("RoleName"),
                properties={
                    "path": role.get("Path"),
                    "trust_policy": role.get("AssumeRolePolicyDocument") or {},
                    "max_session_duration": role.get("MaxSessionDuration"),
                },
                observed_at=observed_at,
            ))
        for profile in profiles:
            resources.append(Resource(
                resource_type="IAMInstanceProfile",
                resource_id=profile.get("InstanceProfileName"),
                resource_arn=profile.get("Arn"),
                account_id=account_id,
                region=region,
                name=profile.get("InstanceProfileName"),
                properties={"path": profile.get("Path")},
                observed_at=observed_at,
            ))
        for policy in policies:
            arn = policy.get("Arn")
            resources.append(Resource(
                resource_type="IAMPolicy",
                resource_id=arn,
                resource_arn=arn,
                account_id=account_id,
                region=region,
                name=policy.get("PolicyName"),
                properties={
                    "path": policy.get("Path"),
                    "default_version_id": policy.get("DefaultVersionId"),
                    "attachment_count": policy.get("AttachmentCount"),
                    "is_attachable": policy.get("IsAttachable"),
                    "document": None,
                },
                observed_at=observed_at,
            ))

        index = {(item.resource_type, item.resource_id): item for item in resources}
        for profile in profiles:
            for role in profile.get("Roles", []):
                self._relate(
                    relationships,
                    index,
                    "IAMInstanceProfile",
                    profile.get("InstanceProfileName"),
                    "HAS_ROLE",
                    "IAMRole",
                    role.get("RoleName"),
                    observed_at,
                )
        return resources, relationships

    def _collect_principal_policies(
        self, result, iam, principal_kind, principal_name, resources, relationships, index, observed_at
    ):
        if not principal_name:
            return
        title = principal_kind.title()
        resource_type = {"user": "IAMUser", "group": "IAMGroup", "role": "IAMRole"}[principal_kind]
        name_arg = {"user": "UserName", "group": "GroupName", "role": "RoleName"}[principal_kind]
        attached = self._page(
            result,
            iam,
            f"list_attached_{principal_kind}_policies",
            "AttachedPolicies",
            **{name_arg: principal_name},
        )
        for policy in attached:
            arn = policy.get("PolicyArn")
            self._ensure_policy(resources, index, arn, policy.get("PolicyName"), observed_at)
            self._relate(
                relationships, index, resource_type, principal_name, "ATTACHED_POLICY", "IAMPolicy", arn, observed_at
            )

        inline_names = self._page(
            result,
            iam,
            f"list_{principal_kind}_policies",
            "PolicyNames",
            **{name_arg: principal_name},
        )
        for policy_name in inline_names:
            response = self._call(
                result,
                iam,
                f"get_{principal_kind}_policy",
                service="IAM",
                **{name_arg: principal_name, "PolicyName": policy_name},
            )
            if response is None:
                continue
            policy_id = f"inline:{principal_kind}:{principal_name}:{policy_name}"
            policy = Resource(
                resource_type="IAMInlinePolicy",
                resource_id=policy_id,
                resource_arn=None,
                account_id=self.context.account_id,
                region=self.context.region,
                name=policy_name,
                properties={
                    "principal_kind": title,
                    "principal_name": principal_name,
                    "document": response.get("PolicyDocument") or {},
                },
                observed_at=observed_at,
            )
            resources.append(policy)
            index[(policy.resource_type, policy.resource_id)] = policy
            self._relate(
                relationships,
                index,
                resource_type,
                principal_name,
                "INLINE_POLICY",
                "IAMInlinePolicy",
                policy_id,
                observed_at,
            )

    def _ensure_policy(self, resources, index, arn, name, observed_at):
        if not arn or ("IAMPolicy", arn) in index:
            return
        policy = Resource(
            resource_type="IAMPolicy",
            resource_id=arn,
            resource_arn=arn,
            account_id=self.context.account_id,
            region=self.context.region,
            name=name,
            properties={"document": None, "discovered_from_attachment": True},
            observed_at=observed_at,
        )
        resources.append(policy)
        index[(policy.resource_type, policy.resource_id)] = policy

    def _permission_boundary(self, principal, resource_type, resource_id, resources, relationships, index, observed_at):
        boundary = principal.get("PermissionsBoundary") or {}
        arn = boundary.get("PermissionsBoundaryArn")
        if not arn:
            return
        self._ensure_policy(resources, index, arn, arn.rsplit("/", 1)[-1], observed_at)
        self._relate(
            relationships,
            index,
            resource_type,
            resource_id,
            "ATTACHED_POLICY",
            "IAMPolicy",
            arn,
            observed_at,
            {"permission_boundary": True, "boundary_type": boundary.get("PermissionsBoundaryType")},
        )

    def _trust_relationships(self, role, resources, relationships, index, observed_at):
        document = role.get("AssumeRolePolicyDocument") or {}
        statements = document.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for statement in statements:
            if statement.get("Effect") != "Allow":
                continue
            principals = statement.get("Principal") or {}
            if isinstance(principals, str):
                principals = {"AWS": principals}
            for principal_type, values in principals.items():
                if not isinstance(values, list):
                    values = [values]
                for value in values:
                    principal_id = f"{principal_type}:{value}"
                    if ("ExternalPrincipal", principal_id) not in index:
                        resource = Resource(
                            resource_type="ExternalPrincipal",
                            resource_id=principal_id,
                            resource_arn=value if principal_type == "AWS" and str(value).startswith("arn:") else None,
                            account_id=self.context.account_id,
                            region=self.context.region,
                            name=str(value),
                            properties={"principal_type": principal_type},
                            observed_at=observed_at,
                        )
                        resources.append(resource)
                        index[(resource.resource_type, resource.resource_id)] = resource
                    self._relate(
                        relationships,
                        index,
                        "IAMRole",
                        role.get("RoleName"),
                        "TRUSTS",
                        "ExternalPrincipal",
                        principal_id,
                        observed_at,
                        {"action": statement.get("Action"), "condition": statement.get("Condition") or {}},
                    )

    def _relate(
        self,
        relationships,
        index,
        source_type,
        source_id,
        relation,
        target_type,
        target_id,
        observed_at,
        evidence=None,
    ):
        source = index.get((source_type, source_id))
        target = index.get((target_type, target_id))
        if not source or not target:
            return
        relationships.append(Relationship(
            source_id=source.id,
            target_id=target.id,
            relationship_type=relation,
            account_id=self.context.account_id,
            region=self.context.region,
            evidence=evidence or {},
            observed_at=observed_at,
        ))
