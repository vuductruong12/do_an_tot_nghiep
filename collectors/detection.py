from __future__ import annotations

from core.inventory import CollectorResult
from core.runtime import ScanIssue
from core.schemas import Resource, utc_now
from collectors.base import CollectorBase, json_safe


class DetectionCollector(CollectorBase):
    name = "detection"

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

        cloudtrail = self.client("cloudtrail")
        guardduty = self.client("guardduty")
        observed_at = utc_now()

        trail_summaries = self._page(
            result, cloudtrail, "list_trails", "Trails", service="CloudTrail"
        )
        # ListTrails only returns summary fields and does not include the
        # compliance attributes used below (multi-Region, global events and
        # log validation). DescribeTrails supplies those attributes in one
        # read-only call. Keep the summaries as a fallback so an access-denied
        # response does not erase known trail identities.
        trail_details = self._call(
            result,
            cloudtrail,
            "describe_trails",
            service="CloudTrail",
            includeShadowTrails=True,
        )
        detailed_trails = (trail_details or {}).get("trailList") or []
        detail_by_key = {
            item.get("TrailARN") or item.get("Name"): item
            for item in detailed_trails
            if item.get("TrailARN") or item.get("Name")
        }
        trails = []
        seen = set()
        for summary in trail_summaries:
            key = summary.get("TrailARN") or summary.get("Name")
            merged = {**summary, **detail_by_key.get(key, {})}
            trails.append(merged)
            if key:
                seen.add(key)
        for detail in detailed_trails:
            key = detail.get("TrailARN") or detail.get("Name")
            if key not in seen:
                trails.append(detail)
                seen.add(key)
        result.resources.append(Resource(
            resource_type="CloudTrailConfiguration",
            resource_id=f"cloudtrail:{self.context.region}",
            resource_arn=None,
            account_id=self.context.account_id,
            region=self.context.region,
            name="CloudTrail configuration",
            properties={
                "trail_count": len(trails),
                "list_available": not any(issue.operation == "list_trails" for issue in result.issues),
                "details_available": not any(
                    issue.operation == "describe_trails" for issue in result.issues
                ),
            },
            observed_at=observed_at,
        ))
        for trail in trails:
            name = trail.get("TrailARN") or trail.get("Name")
            status = self._call(
                result, cloudtrail, "get_trail_status", service="CloudTrail", Name=name
            )
            selectors = self._call(
                result, cloudtrail, "get_event_selectors", service="CloudTrail", TrailName=name
            )
            result.resources.append(Resource(
                resource_type="CloudTrailTrail",
                resource_id=trail.get("Name") or name,
                resource_arn=trail.get("TrailARN"),
                account_id=self.context.account_id,
                region=trail.get("HomeRegion") or self.context.region,
                name=trail.get("Name"),
                properties={
                    "home_region": trail.get("HomeRegion"),
                    "is_multi_region_trail": trail.get("IsMultiRegionTrail"),
                    "include_global_service_events": trail.get("IncludeGlobalServiceEvents"),
                    "log_file_validation_enabled": trail.get("LogFileValidationEnabled"),
                    "s3_bucket_name": trail.get("S3BucketName"),
                    "sns_topic_arn": trail.get("SnsTopicARN"),
                    "cloudwatch_logs_log_group_arn": trail.get("CloudWatchLogsLogGroupArn"),
                    "status": json_safe(status),
                    "event_selectors": json_safe((selectors or {}).get("EventSelectors")),
                    "advanced_event_selectors": json_safe((selectors or {}).get("AdvancedEventSelectors")),
                },
                observed_at=observed_at,
            ))

        detector_ids = self._page(
            result, guardduty, "list_detectors", "DetectorIds", service="GuardDuty"
        )
        result.resources.append(Resource(
            resource_type="GuardDutyConfiguration",
            resource_id=f"guardduty:{self.context.region}",
            resource_arn=None,
            account_id=self.context.account_id,
            region=self.context.region,
            name="GuardDuty configuration",
            properties={
                "detector_count": len(detector_ids),
                "list_available": not any(issue.operation == "list_detectors" for issue in result.issues),
            },
            observed_at=observed_at,
        ))
        for detector_id in detector_ids:
            detector = self._call(
                result,
                guardduty,
                "get_detector",
                service="GuardDuty",
                DetectorId=detector_id,
            )
            result.resources.append(Resource(
                resource_type="GuardDutyDetector",
                resource_id=detector_id,
                resource_arn=None,
                account_id=self.context.account_id,
                region=self.context.region,
                name=detector_id,
                properties={
                    "status": (detector or {}).get("Status"),
                    "finding_publishing_frequency": (detector or {}).get("FindingPublishingFrequency"),
                    "data_sources": json_safe((detector or {}).get("DataSources")),
                    "features": json_safe((detector or {}).get("Features")),
                    "service_role": (detector or {}).get("ServiceRole"),
                    "details_available": detector is not None,
                },
                observed_at=observed_at,
            ))
        return result

    def _page(self, result, client, operation, result_key, *, service, **kwargs):
        result.attempted_operations += 1
        items, issue = self.paginated(client, operation, result_key, service=service, **kwargs)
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
            return None
        result.successful_operations += 1
        return response
