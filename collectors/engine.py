from __future__ import annotations

from collectors.detection import DetectionCollector
from collectors.ec2_sg import EC2SecurityGroupCollector
from collectors.iam import IAMCollector
from collectors.s3 import S3Collector
from core.inventory import CollectorResult, InventorySnapshot
from core.runtime import ScanIssue


DEFAULT_COLLECTORS = (
    EC2SecurityGroupCollector,
    IAMCollector,
    S3Collector,
    DetectionCollector,
)


class InventoryCollectorEngine:
    def __init__(self, session, context, collector_types=DEFAULT_COLLECTORS):
        self.session = session
        self.context = context
        self.collector_types = tuple(collector_types)

    def collect_all(self) -> InventorySnapshot:
        results = []
        for collector_type in self.collector_types:
            collector = collector_type(self.session, self.context)
            try:
                results.append(collector.collect())
            except Exception as exc:
                results.append(CollectorResult(
                    collector=collector.name,
                    issues=[ScanIssue(
                        level="ERROR",
                        stage="collector_run",
                        plugin=collector.name,
                        error_code=exc.__class__.__name__,
                        message=str(exc) or exc.__class__.__name__,
                    )],
                    attempted_operations=1,
                    successful_operations=0,
                ))
        snapshot = InventorySnapshot(context=self.context, collector_results=results)
        snapshot.validate_references()
        return snapshot
