from __future__ import annotations

from rules.base import BaseRule, RuleOutcome


def active_trails(context):
    return [
        trail
        for trail in context.resources_of_type("CloudTrailTrail")
        if (trail.properties.get("status") or {}).get("IsLogging") is True
    ]


def management_events_complete(trail):
    selectors = trail.properties.get("event_selectors") or []
    for selector in selectors:
        if selector.get("IncludeManagementEvents") is True and selector.get("ReadWriteType", "All") == "All":
            return True
    advanced = trail.properties.get("advanced_event_selectors") or []
    for selector in advanced:
        fields = {
            item.get("Field"): item
            for item in selector.get("FieldSelectors", [])
        }
        category = fields.get("eventCategory") or {}
        if "Management" not in category.get("Equals", []):
            continue
        read_only = fields.get("readOnly")
        if read_only is None or set(read_only.get("Equals", [])) >= {"true", "false"}:
            return True
    return False


class CloudTrailNoActiveTrailRule(BaseRule):
    rule_id = "CLOUDTRAIL_NO_ACTIVE_TRAIL"
    title = "No active CloudTrail trail is available"
    category = "LOGGING_MONITORING"
    severity = "CRITICAL"

    def evaluate(self, context):
        if not context.operation_available("detection", "list_trails"):
            return RuleOutcome.skipped("CloudTrail list coverage is unavailable")
        if context.resources_of_type("CloudTrailTrail") and not context.operation_available("detection", "get_trail_status"):
            return RuleOutcome.skipped("CloudTrail logging status coverage is unavailable")
        if active_trails(context):
            return RuleOutcome()
        configuration = context.resources_of_type("CloudTrailConfiguration")[0]
        return RuleOutcome([self.finding(
            context,
            configuration,
            description="No collected CloudTrail trail has IsLogging=true in the evaluated scope.",
            evidence={"trail_count": configuration.properties.get("trail_count"), "active_trail_count": 0},
            remediation="Create or start a CloudTrail trail that records required account activity.",
            attack_effect="reduced_audit_visibility",
            tags=["detection_gap"],
        )])


class CloudTrailNoCompliantMultiRegionTrailRule(BaseRule):
    rule_id = "CLOUDTRAIL_NO_COMPLIANT_MULTI_REGION_TRAIL"
    title = "No compliant active multi-Region CloudTrail trail exists"
    category = "LOGGING_MONITORING"
    severity = "HIGH"

    def evaluate(self, context):
        if not context.operation_available("detection", "list_trails"):
            return RuleOutcome.skipped("CloudTrail list coverage is unavailable")
        if not context.operation_available("detection", "describe_trails"):
            return RuleOutcome.skipped("CloudTrail detail coverage is unavailable")
        trails = active_trails(context)
        if not trails:
            return RuleOutcome.skipped("No active trail; covered by CLOUDTRAIL_NO_ACTIVE_TRAIL")
        compliant = [
            trail for trail in trails
            if trail.properties.get("is_multi_region_trail") is True
            and trail.properties.get("include_global_service_events") is True
        ]
        if compliant:
            return RuleOutcome()
        configuration = context.resources_of_type("CloudTrailConfiguration")[0]
        return RuleOutcome([self.finding(
            context,
            configuration,
            description="Active trails exist, but none is both multi-Region and configured to include global service events.",
            evidence={
                "active_trails": [
                    {
                        "resource_id": trail.id,
                        "is_multi_region_trail": trail.properties.get("is_multi_region_trail"),
                        "include_global_service_events": trail.properties.get("include_global_service_events"),
                    }
                    for trail in trails
                ]
            },
            related_resources=[trail.id for trail in trails],
            remediation="Use an active multi-Region trail that includes global service events.",
            attack_effect="incomplete_audit_coverage",
            tags=["detection_gap"],
        )])


class CloudTrailManagementEventsIncompleteRule(BaseRule):
    rule_id = "CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE"
    title = "CloudTrail management event coverage is incomplete"
    category = "LOGGING_MONITORING"
    severity = "HIGH"

    def evaluate(self, context):
        if not context.operation_available("detection", "get_event_selectors"):
            return RuleOutcome.skipped("CloudTrail event selector coverage is unavailable")
        trails = active_trails(context)
        if not trails:
            return RuleOutcome.skipped("No active trail; covered by CLOUDTRAIL_NO_ACTIVE_TRAIL")
        if any(management_events_complete(trail) for trail in trails):
            return RuleOutcome()
        configuration = context.resources_of_type("CloudTrailConfiguration")[0]
        return RuleOutcome([self.finding(
            context,
            configuration,
            description="No active trail was verified to record both read and write management events.",
            evidence={
                "active_trails": [
                    {
                        "resource_id": trail.id,
                        "event_selectors": trail.properties.get("event_selectors"),
                        "advanced_event_selectors": trail.properties.get("advanced_event_selectors"),
                    }
                    for trail in trails
                ]
            },
            related_resources=[trail.id for trail in trails],
            remediation="Configure an active trail to record read and write management events.",
            attack_effect="incomplete_management_event_visibility",
            tags=["detection_gap"],
        )])


class GuardDutyNoDetectorRule(BaseRule):
    rule_id = "GUARDDUTY_NO_DETECTOR"
    title = "GuardDuty has no detector in the evaluated Region"
    category = "THREAT_DETECTION"
    severity = "HIGH"

    def evaluate(self, context):
        if not context.operation_available("detection", "list_detectors"):
            return RuleOutcome.skipped("GuardDuty detector list coverage is unavailable")
        if context.resources_of_type("GuardDutyDetector"):
            return RuleOutcome()
        configuration = context.resources_of_type("GuardDutyConfiguration")[0]
        return RuleOutcome([self.finding(
            context,
            configuration,
            description="No GuardDuty detector was returned for the evaluated Region.",
            evidence={"detector_count": 0, "region": configuration.region},
            remediation="Enable GuardDuty in this Region after reviewing service cost and organization policy.",
            attack_effect="reduced_threat_detection",
            tags=["detection_gap"],
        )])


class GuardDutyDetectorDisabledRule(BaseRule):
    rule_id = "GUARDDUTY_DETECTOR_DISABLED"
    title = "GuardDuty detector is disabled"
    category = "THREAT_DETECTION"
    severity = "HIGH"

    def evaluate(self, context):
        if not context.operation_available("detection", "get_detector"):
            return RuleOutcome.skipped("GuardDuty detector detail coverage is unavailable")
        findings = []
        for detector in context.resources_of_type("GuardDutyDetector"):
            if detector.properties.get("status") == "DISABLED":
                findings.append(self.finding(
                    context,
                    detector,
                    description="The GuardDuty detector exists but its status is DISABLED.",
                    evidence={
                        "status": detector.properties.get("status"),
                        "features": detector.properties.get("features"),
                    },
                    remediation="Enable the detector after reviewing service cost and organization policy.",
                    attack_effect="reduced_threat_detection",
                    tags=["detection_gap"],
                ))
        return RuleOutcome(findings)


DETECTION_RULES = (
    CloudTrailNoActiveTrailRule(),
    CloudTrailNoCompliantMultiRegionTrailRule(),
    CloudTrailManagementEventsIncompleteRule(),
    GuardDutyNoDetectorRule(),
    GuardDutyDetectorDisabledRule(),
)
