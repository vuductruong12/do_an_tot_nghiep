from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Iterable

from core.graph_schema import GraphDocument, GraphEdge, GraphNode
from core.path_schema import AttackPathResult
from core.risk_schema import (
    OperationalImpact,
    RemediationActionType,
    RemediationProposal,
    RiskAssessment,
)
from core.schemas import Finding, SchemaValidationError


PROPOSAL_VERSION = "1.0.0"

_IMPACT_ORDER = {
    OperationalImpact.LOW: 0,
    OperationalImpact.MEDIUM: 1,
    OperationalImpact.HIGH: 2,
    OperationalImpact.UNKNOWN: 3,
}
_VERIFICATION_EASE = {
    RemediationActionType.REQUIRE_IMDSV2: 0,
    RemediationActionType.ENABLE_DETECTION_CONTROL: 0,
    RemediationActionType.RESTRICT_NETWORK_INGRESS: 1,
    RemediationActionType.REMOVE_PUBLIC_RESOURCE_ACCESS: 1,
    RemediationActionType.REMOVE_IAM_CAPABILITY: 2,
    RemediationActionType.DETACH_WORKLOAD_IDENTITY: 3,
    RemediationActionType.ENABLE_S3_PUBLIC_ACCESS_BLOCK: 3,
    RemediationActionType.MANUAL_REVIEW: 4,
}
_SEVERITY_FALLBACK = {
    "CRITICAL": 100,
    "HIGH": 80,
    "MEDIUM": 60,
    "LOW": 40,
    "INFO": 20,
    "UNKNOWN": 40,
}


@dataclass(frozen=True)
class RemediationRankingEntry:
    proposal_id: str
    priority: int
    affected_path_count: int
    estimated_paths_broken: int
    aggregate_risk_score: int
    operational_impact: OperationalImpact
    direct_entry_control: bool
    verification_ease: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "priority": self.priority,
            "affected_path_count": self.affected_path_count,
            "estimated_paths_broken": self.estimated_paths_broken,
            "aggregate_risk_score": self.aggregate_risk_score,
            "operational_impact": self.operational_impact.value,
            "direct_entry_control": self.direct_entry_control,
            "verification_ease": self.verification_ease,
        }


@dataclass(frozen=True)
class RemediationResult:
    graph_id: str
    proposal_version: str
    proposals: tuple[RemediationProposal, ...]
    ranking: tuple[RemediationRankingEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "graph_id": self.graph_id,
            "proposal_version": self.proposal_version,
            "proposal_count": len(self.proposals),
            "proposals": [item.to_dict() for item in self.proposals],
            "ranking": [item.to_dict() for item in self.ranking],
        }

    def summary(self) -> dict[str, Any]:
        actions = Counter(item.action_type.value for item in self.proposals)
        impacts = Counter(item.operational_impact.value for item in self.proposals)
        affected_paths = {
            path_id for item in self.proposals for path_id in item.path_ids
        }
        return {
            "schema_version": "1.0",
            "graph_id": self.graph_id,
            "proposal_version": self.proposal_version,
            "proposal_count": len(self.proposals),
            "path_breaking_proposal_count": sum(
                1 for item in self.proposals if item.breaks_path
            ),
            "detection_improvement_proposal_count": sum(
                1 for item in self.proposals if item.improves_detection
            ),
            "affected_path_count": len(affected_paths),
            "by_action_type": dict(sorted(actions.items())),
            "by_operational_impact": dict(sorted(impacts.items())),
        }


@dataclass
class _Candidate:
    action_type: RemediationActionType
    title: str
    description: str
    breaks_path: bool
    improves_detection: bool
    operational_impact: OperationalImpact
    target_edge_ids: set[str] = field(default_factory=set)
    target_finding_ids: set[str] = field(default_factory=set)
    path_ids: set[str] = field(default_factory=set)
    risk_by_path: dict[str, int] = field(default_factory=dict)
    direct_entry_control: bool = False
    assumptions: set[str] = field(default_factory=set)

    @property
    def aggregate_risk_score(self) -> int:
        return sum(self.risk_by_path.values())


class RemediationEngine:
    """Create deterministic remediation proposals without changing graph or AWS."""

    def __init__(self, *, proposal_version: str = PROPOSAL_VERSION):
        if not isinstance(proposal_version, str) or not proposal_version.strip():
            raise SchemaValidationError(
                "RemediationEngine",
                ["proposal_version must be a non-empty string"],
            )
        self.proposal_version = proposal_version

    def propose(
        self,
        graph: GraphDocument,
        paths: Iterable[AttackPathResult],
        findings: Iterable[Finding | dict[str, Any]] = (),
        risks: Iterable[RiskAssessment | dict[str, Any]] = (),
    ) -> RemediationResult:
        if not isinstance(graph, GraphDocument):
            raise SchemaValidationError(
                "RemediationEngine", ["graph must be a GraphDocument"]
            )
        path_values = list(paths)
        if not all(isinstance(item, AttackPathResult) for item in path_values):
            raise SchemaValidationError(
                "RemediationEngine",
                ["paths must contain AttackPathResult objects"],
            )
        self._require_unique_ids(path_values, "paths")

        typed_findings = [
            item if isinstance(item, Finding) else Finding.from_dict(item)
            for item in findings
        ]
        self._require_unique_ids(typed_findings, "findings")
        finding_index = {item.id: item for item in typed_findings}

        typed_risks = [
            item if isinstance(item, RiskAssessment) else RiskAssessment.from_dict(item)
            for item in risks
        ]
        self._require_unique_ids(typed_risks, "risks")
        risk_index: dict[str, RiskAssessment] = {}
        for item in typed_risks:
            if item.path_id in risk_index:
                raise SchemaValidationError(
                    "RemediationEngine",
                    ["risks must not contain multiple assessments for one path"],
                )
            risk_index[item.path_id] = item

        path_ids = {item.id for item in path_values}
        unknown_risks = sorted(set(risk_index) - path_ids)
        if unknown_risks:
            raise SchemaValidationError(
                "RemediationEngine",
                ["risk assessments reference paths outside input: " + ", ".join(unknown_risks)],
            )

        nodes = {item.id: item for item in graph.nodes}
        edges = {item.id: item for item in graph.edges}
        candidates: dict[tuple[Any, ...], _Candidate] = {}
        for path in path_values:
            self._validate_path(graph, path, nodes, edges)
            risk_score = self._risk_score(path, risk_index)
            for position, edge_id in enumerate(path.path_edge_ids):
                edge = edges[edge_id]
                spec = self._edge_spec(edge, nodes)
                key = ("edge", spec["action_type"].value, edge.id)
                candidate = candidates.setdefault(
                    key,
                    _Candidate(
                        action_type=spec["action_type"],
                        title=spec["title"],
                        description=spec["description"],
                        breaks_path=spec["breaks_path"],
                        improves_detection=False,
                        operational_impact=spec["operational_impact"],
                        target_edge_ids={edge.id},
                        assumptions=set(spec["assumptions"]),
                    ),
                )
                candidate.path_ids.add(path.id)
                candidate.risk_by_path[path.id] = risk_score
                if position == 0:
                    candidate.direct_entry_control = True

            for finding_id in path.detection_context:
                finding = finding_index.get(finding_id)
                if finding is None:
                    key = ("missing-detection", finding_id)
                    candidate = candidates.setdefault(
                        key,
                        _Candidate(
                            action_type=RemediationActionType.MANUAL_REVIEW,
                            title="Review unavailable detection context",
                            description=(
                                "Load and validate the referenced detection finding before "
                                "selecting a monitoring remediation."
                            ),
                            breaks_path=False,
                            improves_detection=False,
                            operational_impact=OperationalImpact.UNKNOWN,
                            target_finding_ids={finding_id},
                            assumptions={
                                "Detection finding details were unavailable during remediation analysis."
                            },
                        ),
                    )
                else:
                    key = self._detection_key(finding)
                    candidate = candidates.setdefault(
                        key,
                        self._detection_candidate(finding),
                    )
                    candidate.target_finding_ids.add(finding.id)
                candidate.path_ids.add(path.id)
                candidate.risk_by_path[path.id] = risk_score

        ranked_candidates = sorted(candidates.values(), key=self._ranking_key)
        proposals = []
        ranking = []
        for priority, candidate in enumerate(ranked_candidates, start=1):
            path_count = len(candidate.path_ids)
            proposal = RemediationProposal(
                proposal_version=self.proposal_version,
                action_type=candidate.action_type,
                title=candidate.title,
                description=(
                    f"{candidate.description} Affects {path_count} observed attack path"
                    f"{'s' if path_count != 1 else ''}."
                ),
                path_ids=sorted(candidate.path_ids),
                target_edge_ids=sorted(candidate.target_edge_ids),
                target_finding_ids=sorted(candidate.target_finding_ids),
                breaks_path=candidate.breaks_path,
                improves_detection=candidate.improves_detection,
                operational_impact=candidate.operational_impact,
                priority=priority,
                verification_steps=self._verification_steps(candidate),
                assumptions=sorted(candidate.assumptions),
            )
            proposals.append(proposal)
            ranking.append(RemediationRankingEntry(
                proposal_id=proposal.id,
                priority=priority,
                affected_path_count=path_count,
                estimated_paths_broken=(path_count if candidate.breaks_path else 0),
                aggregate_risk_score=candidate.aggregate_risk_score,
                operational_impact=candidate.operational_impact,
                direct_entry_control=candidate.direct_entry_control,
                verification_ease=_VERIFICATION_EASE[candidate.action_type],
            ))
        return RemediationResult(
            graph_id=graph.graph_id,
            proposal_version=self.proposal_version,
            proposals=tuple(proposals),
            ranking=tuple(ranking),
        )

    @staticmethod
    def _require_unique_ids(values: list[Any], label: str) -> None:
        ids = [item.id for item in values]
        if len(ids) != len(set(ids)):
            raise SchemaValidationError(
                "RemediationEngine", [f"{label} must not contain duplicate IDs"]
            )

    @staticmethod
    def _validate_path(
        graph: GraphDocument,
        path: AttackPathResult,
        nodes: dict[str, GraphNode],
        edges: dict[str, GraphEdge],
    ) -> None:
        missing_nodes = [item for item in path.path_node_ids if item not in nodes]
        missing_edges = [item for item in path.path_edge_ids if item not in edges]
        evidence_graph_id = (
            path.evidence.get("graph_id") if isinstance(path.evidence, dict) else None
        )
        errors = []
        if missing_nodes:
            errors.append("path references nodes outside graph: " + ", ".join(missing_nodes))
        if missing_edges:
            errors.append("path references edges outside graph: " + ", ".join(missing_edges))
        if evidence_graph_id and evidence_graph_id != graph.graph_id:
            errors.append("path evidence graph_id does not match graph")
        if not set(path.account_ids).issubset(set(graph.account_ids)):
            errors.append("path account_ids must be present in graph")
        if errors:
            raise SchemaValidationError("RemediationEngine", errors)

    @staticmethod
    def _risk_score(
        path: AttackPathResult,
        risk_index: dict[str, RiskAssessment],
    ) -> int:
        assessment = risk_index.get(path.id)
        if assessment is not None:
            return assessment.score
        return _SEVERITY_FALLBACK[path.severity.value]

    @staticmethod
    def _edge_spec(edge: GraphEdge, nodes: dict[str, GraphNode]) -> dict[str, Any]:
        source = nodes[edge.source_id]
        target = nodes[edge.target_id]
        if edge.edge_type == "REACHABLE_FROM_INTERNET":
            return {
                "action_type": RemediationActionType.RESTRICT_NETWORK_INGRESS,
                "title": "Restrict effective public network ingress",
                "description": (
                    "Restrict the public source ranges, ports or route that create the "
                    "effective Internet-to-workload edge."
                ),
                "breaks_path": True,
                "operational_impact": OperationalImpact.MEDIUM,
                "assumptions": [
                    "Confirm approved public source ranges and required service ports before change."
                ],
            }
        if (
            edge.edge_type in {"CAN_READ", "CAN_WRITE", "CAN_ACCESS"}
            and source.node_type == "Internet"
            and target.node_type == "S3Bucket"
        ):
            return {
                "action_type": RemediationActionType.REMOVE_PUBLIC_RESOURCE_ACCESS,
                "title": "Remove effective public S3 access",
                "description": (
                    "Remove or restrict the public bucket policy or ACL statement that "
                    "creates effective anonymous access; use Block Public Access as defense in depth."
                ),
                "breaks_path": True,
                "operational_impact": OperationalImpact.MEDIUM,
                "assumptions": [
                    "Confirm whether the bucket is intentionally public and preserve approved delivery paths."
                ],
            }
        if edge.edge_type in {"CAN_READ", "CAN_WRITE", "CAN_ACCESS", "CAN_ASSUME_CROSS_ACCOUNT"}:
            return {
                "action_type": RemediationActionType.REMOVE_IAM_CAPABILITY,
                "title": (
                    "Restrict cross-account AssumeRole capability"
                    if edge.edge_type == "CAN_ASSUME_CROSS_ACCOUNT"
                    else "Restrict IAM access to the target resource"
                ),
                "description": (
                    "Remove or narrow the identity permission and, for cross-account access, "
                    "the matching trust relationship that creates this capability edge."
                ),
                "breaks_path": True,
                "operational_impact": OperationalImpact.MEDIUM,
                "assumptions": [
                    "Validate application and automation dependencies before changing IAM permissions."
                ],
            }
        if edge.edge_type in {"USES_INSTANCE_PROFILE", "HAS_ROLE"}:
            return {
                "action_type": RemediationActionType.DETACH_WORKLOAD_IDENTITY,
                "title": "Detach unnecessary workload identity relationship",
                "description": (
                    "Detach the unnecessary instance profile or role relationship after "
                    "validating workload dependencies."
                ),
                "breaks_path": True,
                "operational_impact": OperationalImpact.HIGH,
                "assumptions": [
                    "Validate workload dependencies before detaching the identity relationship."
                ],
            }
        if edge.edge_type == "POTENTIAL_CREDENTIAL_ACCESS":
            return {
                "action_type": RemediationActionType.REQUIRE_IMDSV2,
                "title": "Require IMDSv2 on the EC2 instance",
                "description": (
                    "Require session-oriented IMDSv2 tokens and disable the modeled IMDSv1 "
                    "credential-access condition."
                ),
                "breaks_path": True,
                "operational_impact": OperationalImpact.LOW,
                "assumptions": [
                    "Confirm workloads and agents support IMDSv2 before enforcement."
                ],
            }
        return {
            "action_type": RemediationActionType.MANUAL_REVIEW,
            "title": f"Review control for {edge.edge_type}",
            "description": (
                "Review this edge and select a validated control before claiming that the path is cut."
            ),
            "breaks_path": False,
            "operational_impact": OperationalImpact.UNKNOWN,
            "assumptions": ["No automatic remediation mapping exists for this edge type."],
        }

    @staticmethod
    def _detection_key(finding: Finding) -> tuple[Any, ...]:
        service = finding.service.upper()
        region = finding.region if service != "CLOUDTRAIL" else "account-wide"
        return ("detection", service, finding.account_id, region)

    @staticmethod
    def _detection_candidate(finding: Finding) -> _Candidate:
        service = finding.service.upper()
        label = "CloudTrail" if service == "CLOUDTRAIL" else (
            "GuardDuty" if service == "GUARDDUTY" else finding.service
        )
        return _Candidate(
            action_type=RemediationActionType.ENABLE_DETECTION_CONTROL,
            title=f"Restore {label} detection coverage",
            description=(
                f"Enable or correct {label} configuration for the affected scope. "
                "This improves visibility but does not remove any traversal edge."
            ),
            breaks_path=False,
            improves_detection=True,
            operational_impact=OperationalImpact.LOW,
            assumptions={
                "Confirm logging retention, alert routing, service cost and operational ownership."
            },
        )

    @staticmethod
    def _verification_steps(candidate: _Candidate) -> list[str]:
        if candidate.improves_detection:
            finding_ids = ", ".join(sorted(candidate.target_finding_ids))
            return [
                "Re-run the scanner and confirm the targeted detection findings are absent: "
                + finding_ids,
                "Confirm the monitoring service is active and delivering events or alerts in the affected scope.",
                "Confirm Attack Path traversal is unchanged unless a separate path-breaking control was applied.",
            ]
        if candidate.breaks_path:
            edge_ids = ", ".join(sorted(candidate.target_edge_ids))
            path_ids = ", ".join(sorted(candidate.path_ids))
            return [
                "Re-run collection and confirm the targeted graph edge is absent: " + edge_ids,
                "Re-run the Path Engine and confirm the affected paths are absent: " + path_ids,
                "Run the approved application or access checks to detect unintended operational impact.",
            ]
        targets = ", ".join(
            sorted(candidate.target_edge_ids | candidate.target_finding_ids)
        )
        return [
            "Review the target with the resource owner: " + targets,
            "Record the selected control and re-run analysis before claiming risk reduction.",
        ]

    @staticmethod
    def _ranking_key(candidate: _Candidate) -> tuple[Any, ...]:
        paths_broken = len(candidate.path_ids) if candidate.breaks_path else 0
        return (
            -paths_broken,
            _IMPACT_ORDER[candidate.operational_impact],
            0 if candidate.direct_entry_control else 1,
            _VERIFICATION_EASE[candidate.action_type],
            -candidate.aggregate_risk_score,
            candidate.action_type.value,
            tuple(sorted(candidate.target_edge_ids)),
            tuple(sorted(candidate.target_finding_ids)),
        )


__all__ = [
    "PROPOSAL_VERSION",
    "RemediationEngine",
    "RemediationRankingEntry",
    "RemediationResult",
]
