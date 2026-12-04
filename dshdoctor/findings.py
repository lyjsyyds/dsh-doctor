"""发现项的数据结构与报告容器。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from . import util


class Severity:
    CRITICAL = "critical"
    PROBLEM = "problem"
    NOTICE = "notice"
    INFO = "info"


ORDER = {Severity.CRITICAL: 0, Severity.PROBLEM: 1, Severity.NOTICE: 2, Severity.INFO: 3}
LABEL = {Severity.CRITICAL: "严重", Severity.PROBLEM: "异常", Severity.NOTICE: "提示", Severity.INFO: "信息"}
COLOR = {Severity.CRITICAL: "#c0392b", Severity.PROBLEM: "#c77b18", Severity.NOTICE: "#2a6f9e", Severity.INFO: "#4a4a4a"}
TAG = {Severity.CRITICAL: "未解决", Severity.PROBLEM: "未解决", Severity.NOTICE: "提示", Severity.INFO: "信息"}


class Risk:
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    ORDER = {LOW: 0, MEDIUM: 1, HIGH: 2}


RISK_LABEL = {Risk.LOW: "低风险", Risk.MEDIUM: "中风险", Risk.HIGH: "高风险"}


@dataclass
class FixSpec:
    """一个可执行的修复动作。"""

    action: str
    label: str
    risk: str = Risk.LOW
    params: dict = field(default_factory=dict)
    needs: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"action": self.action, "label": self.label, "risk": self.risk, "params": self.params}


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    evidence: str = ""
    category: str = ""
    fix: FixSpec | None = None
    manual: str = ""
    refs: list[str] = field(default_factory=list)
    fixed: bool = False

    @property
    def sort_key(self) -> tuple[int, str]:
        return (ORDER.get(self.severity, 9), self.id)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "severity": self.severity,
            "severityLabel": LABEL.get(self.severity, self.severity),
            "category": self.category,
            "title": self.title,
            "detail": self.detail,
            "evidence": self.evidence,
            "fix": self.fix.to_dict() if self.fix else None,
            "manual": self.manual,
            "refs": self.refs,
            "fixed": self.fixed,
        }


@dataclass
class Report:
    profile_name: str = ""
    started_at: str = field(default_factory=util.now_iso)
    finished_at: str = ""
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    env: dict = field(default_factory=dict)

    def add(
        self,
        fid: str,
        severity: str,
        title: str,
        detail: str,
        *,
        category: str = "",
        evidence: str = "",
        fix: FixSpec | None = None,
        manual: str = "",
        refs: Iterable[str] = (),
    ) -> Finding:
        finding = Finding(
            id=fid,
            severity=severity,
            title=title,
            detail=detail,
            evidence=evidence,
            category=category,
            fix=fix,
            manual=manual,
            refs=list(refs),
        )
        self.findings.append(finding)
        return finding

    def close(self) -> None:
        self.finished_at = util.now_iso()
        self.findings.sort(key=lambda f: f.sort_key)

    # ------------------------------------------------------------------ 汇总

    def by_severity(self) -> dict[str, int]:
        counts = {key: 0 for key in ORDER}
        for finding in self.findings:
            if finding.fixed:
                continue
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    @property
    def worst(self) -> str:
        pending = [f for f in self.findings if not f.fixed]
        if not pending:
            return Severity.INFO
        return min((f.severity for f in pending), key=lambda s: ORDER.get(s, 9))

    @property
    def fixable(self) -> list[Finding]:
        return [f for f in self.findings if f.fix and not f.fixed]

    @property
    def unfixed(self) -> list[Finding]:
        return [f for f in self.findings if not f.fixed]

    def fixable_actions(self) -> dict[str, dict]:
        """聚合可修复项：动作名 → 合并后的参数。"""
        merged: dict[str, dict] = {}
        for finding in self.fixable:
            bucket = merged.setdefault(finding.fix.action, {})
            bucket.update(finding.fix.params or {})
        return merged

    def summary_line(self) -> str:
        counts = self.by_severity()
        parts = [f"{LABEL[s]} {counts.get(s, 0)}" for s in (Severity.CRITICAL, Severity.PROBLEM, Severity.NOTICE)]
        total = len(self.unfixed)
        if total == 0:
            return "体检通过：未发现问题"
        return " / ".join(parts) + f"（共 {total} 项）"

    def to_dict(self) -> dict:
        return {
            "generatedAt": self.finished_at or self.started_at,
            "startedAt": self.started_at,
            "profile": self.profile_name,
            "env": self.env,
            "summary": {
                "worst": self.worst,
                "counts": self.by_severity(),
                "total": len(self.unfixed),
                "fixable": len(self.fixable),
            },
            "errors": self.errors,
            "findings": [f.to_dict() for f in self.findings],
        }
