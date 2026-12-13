from __future__ import annotations

import importlib.util
import json
import re
import time
from pathlib import Path
from types import ModuleType

from core.finding import normalize_finding
from core.runtime import (
    PluginOutput,
    PluginRunResult,
    ScanContext,
    ScanIssue,
    ScanRunResult,
    ScanStatus,
    issue_from_exception,
    normalize_issues,
    utc_now,
)


PLUGIN_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

class ScannerEngine:
    def __init__(
        self,
        plugin_folder,
        session,
        context: ScanContext,
        startup_issues: list[ScanIssue] | None = None,
        registry_file=None,
    ):
        self.plugin_folder = Path(plugin_folder).resolve()
        self.registry_file = Path(registry_file).resolve() if registry_file else self.plugin_folder / "registry.json"
        self.session = session
        self.context = context
        self.startup_issues = list(startup_issues or [])
        self.plugins: dict[str, ModuleType] = {}
        self.discovered_plugin_names: list[str] = []
        self.load_failures: dict[str, PluginRunResult] = {}

    def load_plugins(self):
        self.plugins.clear()
        self.discovered_plugin_names.clear()
        self.load_failures.clear()

        try:
            entries = self._read_registry()
        except Exception as exc:
            issue = issue_from_exception(exc, stage="plugin_registry")
            self.startup_issues.append(issue)
            print(f"[!] Plugin registry failed: {issue.message}")
            return

        for entry in entries:
            plugin_name = entry["name"]
            if not entry.get("enabled", True):
                continue
            self.discovered_plugin_names.append(plugin_name)
            started_at = utc_now()
            started_clock = time.perf_counter()
            try:
                module = self._load_module(plugin_name)
                module.init(self.session, self.context)
                self.plugins[plugin_name] = module
                print(f"[+] Loaded plugin: {plugin_name}")
            except Exception as exc:
                issue = issue_from_exception(exc, stage="plugin_load", plugin=plugin_name)
                self.load_failures[plugin_name] = PluginRunResult(
                    plugin=plugin_name,
                    status=ScanStatus.FAILED,
                    issues=[issue],
                    started_at=started_at,
                    completed_at=utc_now(),
                    duration_ms=round((time.perf_counter() - started_clock) * 1000),
                )
                print(f"[!] Plugin '{plugin_name}' failed to load: {issue.message}")

    def get_plugin_names(self):
        """Return only plugins that loaded successfully."""
        return list(self.plugins)

    def get_plugin_by_name(self, plugin_name):
        return self.plugins.get(plugin_name)

    def run_plugin(self, plugin_name):
        """Run one plugin while recording all non-selected plugins as NOT_RUN."""
        started_at = utc_now()
        results: list[PluginRunResult] = []
        for name in self.discovered_plugin_names:
            if name == plugin_name:
                if name in self.load_failures:
                    results.append(self.load_failures[name])
                elif name in self.plugins:
                    results.append(self._execute_plugin(name, self.plugins[name]))
                else:
                    results.append(self._missing_plugin_result(name))
            else:
                results.append(PluginRunResult(plugin=name, status=ScanStatus.NOT_RUN))

        if plugin_name not in self.discovered_plugin_names:
            results.append(self._missing_plugin_result(plugin_name))

        return ScanRunResult(
            context=self.context,
            requested_plugins=[plugin_name],
            plugin_results=results,
            startup_issues=list(self.startup_issues),
            started_at=started_at,
            completed_at=utc_now(),
        )

    def run_all(self):
        started_at = utc_now()
        results: list[PluginRunResult] = []
        for plugin_name in self.discovered_plugin_names:
            if plugin_name in self.load_failures:
                results.append(self.load_failures[plugin_name])
            elif plugin_name in self.plugins:
                results.append(self._execute_plugin(plugin_name, self.plugins[plugin_name]))
            else:
                results.append(self._missing_plugin_result(plugin_name))

        return ScanRunResult(
            context=self.context,
            requested_plugins=list(self.discovered_plugin_names),
            plugin_results=results,
            startup_issues=list(self.startup_issues),
            started_at=started_at,
            completed_at=utc_now(),
        )

    def _read_registry(self) -> list[dict]:
        with self.registry_file.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        entries = payload.get("plugins") if isinstance(payload, dict) else None
        if not isinstance(entries, list):
            raise ValueError("Plugin registry must contain a 'plugins' list")

        normalized = []
        seen = set()
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                raise ValueError("Each plugin registry entry must have a string name")
            name = entry["name"]
            if not PLUGIN_NAME_PATTERN.fullmatch(name):
                raise ValueError(f"Invalid plugin name: {name}")
            if name in seen:
                raise ValueError(f"Duplicate plugin name: {name}")
            seen.add(name)
            normalized.append(entry)
        return normalized

    def _load_module(self, plugin_name: str) -> ModuleType:
        plugin_path = (self.plugin_folder / f"{plugin_name}.py").resolve()
        if plugin_path.parent != self.plugin_folder or not plugin_path.is_file():
            raise FileNotFoundError(f"Plugin file not found: {plugin_name}.py")

        spec = importlib.util.spec_from_file_location(f"_aws_scanner_plugin_{plugin_name}", plugin_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot create module spec for plugin: {plugin_name}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if not callable(getattr(module, "init", None)):
            raise TypeError(f"Plugin '{plugin_name}' must expose init(session, context)")
        if not callable(getattr(module, "run", None)):
            raise TypeError(f"Plugin '{plugin_name}' must expose run()")
        return module

    def _execute_plugin(self, plugin_name: str, plugin: ModuleType) -> PluginRunResult:
        print(f"Running plugin: {plugin_name}")
        started_at = utc_now()
        started_clock = time.perf_counter()
        try:
            raw_output = plugin.run()
            if isinstance(raw_output, PluginOutput):
                raw_findings = raw_output.findings
                issues = normalize_issues(raw_output.issues)
            elif isinstance(raw_output, list):
                raw_findings = raw_output
                issues = []
            else:
                raise TypeError("Plugin run() must return list or PluginOutput")

            migration_messages: list[str] = []
            findings = [
                normalize_finding(
                    item,
                    default_service=plugin_name.upper(),
                    default_account_id=self.context.account_id,
                    default_region=self.context.region,
                    warning_sink=migration_messages,
                )
                for item in raw_findings
            ]
            issues.extend(
                ScanIssue(
                    level="WARNING",
                    stage="finding_migration",
                    plugin=plugin_name,
                    error_code="LegacyFindingMigrated",
                    message=message,
                )
                for message in migration_messages
            )
            status = ScanStatus.PARTIAL if issues else ScanStatus.SUCCESS
            return PluginRunResult(
                plugin=plugin_name,
                status=status,
                findings=findings,
                issues=issues,
                started_at=started_at,
                completed_at=utc_now(),
                duration_ms=round((time.perf_counter() - started_clock) * 1000),
            )
        except Exception as exc:
            issue = issue_from_exception(exc, stage="plugin_run", plugin=plugin_name)
            print(f"[!] Plugin '{plugin_name}' failed: {issue.message}")
            return PluginRunResult(
                plugin=plugin_name,
                status=ScanStatus.FAILED,
                issues=[issue],
                started_at=started_at,
                completed_at=utc_now(),
                duration_ms=round((time.perf_counter() - started_clock) * 1000),
            )

    def _missing_plugin_result(self, plugin_name: str) -> PluginRunResult:
        issue = ScanIssue(
            level="ERROR",
            stage="plugin_selection",
            plugin=plugin_name,
            error_code="PluginNotAvailable",
            message=f"Plugin '{plugin_name}' is not available",
        )
        return PluginRunResult(plugin=plugin_name, status=ScanStatus.FAILED, issues=[issue])
