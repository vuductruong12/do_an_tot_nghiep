from __future__ import annotations

import json

from core.inventory import CollectorResult
from core.runtime import ScanIssue
from core.schemas import Resource, utc_now
from collectors.base import CollectorBase, json_safe


class S3Collector(CollectorBase):
    name = "s3"

    OPTIONAL_MISSING_CODES = {
        "NoSuchBucketPolicy",
        "NoSuchPolicy",
        "NoSuchConfiguration",
        "NoSuchOwnershipControls",
        "NoSuchPublicAccessBlockConfiguration",
        "ServerSideEncryptionConfigurationNotFoundError",
        "NoSuchTagSet",
    }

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

        s3 = self.client("s3")
        s3control = self.client("s3control")
        buckets = self._page(result, s3, "list_buckets", "Buckets")
        observed_at = utc_now()

        account_block = self._call(
            result,
            s3control,
            "get_public_access_block",
            service="S3Control",
            optional=True,
            AccountId=self.context.account_id,
        )
        result.resources.append(Resource(
            resource_type="S3AccountPublicAccessBlock",
            resource_id=self.context.account_id,
            resource_arn=None,
            account_id=self.context.account_id,
            region=self.context.region,
            name="S3 Account Public Access Block",
            properties={
                "configuration": json_safe((account_block or {}).get("PublicAccessBlockConfiguration")),
            },
            observed_at=observed_at,
        ))

        for bucket in buckets:
            name = bucket.get("Name")
            if not name:
                continue
            location = self._call(
                result, s3, "get_bucket_location", service="S3", Bucket=name
            )
            if location is None:
                continue
            bucket_region = self._normalize_bucket_region(location.get("LocationConstraint"))
            policy_response = self._call(
                result, s3, "get_bucket_policy", service="S3", optional=True, Bucket=name
            )
            acl = self._call(result, s3, "get_bucket_acl", service="S3", Bucket=name)
            ownership = self._call(
                result, s3, "get_bucket_ownership_controls", service="S3", optional=True, Bucket=name
            )
            public_block = self._call(
                result, s3, "get_public_access_block", service="S3", optional=True, Bucket=name
            )
            versioning = self._call(result, s3, "get_bucket_versioning", service="S3", Bucket=name)
            encryption = self._call(
                result, s3, "get_bucket_encryption", service="S3", optional=True, Bucket=name
            )
            tagging = self._call(
                result, s3, "get_bucket_tagging", service="S3", optional=True, Bucket=name
            )

            policy = None
            if policy_response and policy_response.get("Policy"):
                try:
                    policy = json.loads(policy_response["Policy"])
                except (TypeError, json.JSONDecodeError) as exc:
                    result.issues.append(ScanIssue(
                        level="ERROR",
                        stage="normalization",
                        plugin=self.name,
                        service="S3",
                        operation="get_bucket_policy",
                        error_code="InvalidPolicyDocument",
                        message=f"Bucket {name} returned an invalid JSON policy: {exc}",
                    ))

            result.resources.append(Resource(
                resource_type="S3Bucket",
                resource_id=name,
                resource_arn=f"arn:aws:s3:::{name}",
                account_id=self.context.account_id,
                region=bucket_region,
                name=name,
                properties={
                    "creation_date": str(bucket.get("CreationDate")) if bucket.get("CreationDate") else None,
                    "policy": policy,
                    "acl": json_safe(acl),
                    "ownership_controls": json_safe((ownership or {}).get("OwnershipControls")),
                    "public_access_block": json_safe((public_block or {}).get("PublicAccessBlockConfiguration")),
                    "versioning": json_safe(versioning or {}),
                    "encryption": json_safe((encryption or {}).get("ServerSideEncryptionConfiguration")),
                },
                tags={item["Key"]: item.get("Value", "") for item in (tagging or {}).get("TagSet", []) if item.get("Key")},
                observed_at=observed_at,
            ))
        return result

    def _page(self, result, client, operation, result_key, **kwargs):
        result.attempted_operations += 1
        items, issue = self.paginated(client, operation, result_key, service="S3", **kwargs)
        if issue:
            result.issues.append(issue)
        else:
            result.successful_operations += 1
        return items

    def _call(self, result, client, operation, *, service, optional=False, **kwargs):
        result.attempted_operations += 1
        response, issue = self.call(client, operation, service=service, **kwargs)
        if issue and optional and issue.error_code in self.OPTIONAL_MISSING_CODES:
            result.successful_operations += 1
            return None
        if issue:
            result.issues.append(issue)
            return None
        result.successful_operations += 1
        return response

    @staticmethod
    def _normalize_bucket_region(value):
        if value in (None, ""):
            return "us-east-1"
        if value == "EU":
            return "eu-west-1"
        return value
