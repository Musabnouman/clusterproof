"""The result format: what ClusterProof records about every check.

Every run can be saved as JSON in these shapes, and other programs read it: CI systems, or the next
run with --baseline. That makes this file a public contract: adding a field is fine, but renaming or
removing one needs a new SCHEMA_VERSION.
"""

from enum import StrEnum
from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field, model_validator

SCHEMA_VERSION = "1"


class Verdict(StrEnum):
    """What a check concluded about one control."""

    PROVEN = "proven"  # the control did its job, and the positive control showed the test was valid
    FAILED = "failed"  # the control did not do its job, although the test itself was valid
    INCONCLUSIVE = "inconclusive"  # the positive control failed: this run cannot say either way
    SKIPPED = "skipped"  # not applicable here, for example no runtime detector is installed


class Control(StrEnum):
    """The kind of security control a check tests. The order here is the report's order."""

    ADMISSION = "admission"
    RUNTIME_DETECTION = "runtime-detection"
    NETWORK = "network"
    ACCESS = "access"


class Evidence(BaseModel):
    """One observation behind a verdict, such as an API response or an alert."""

    kind: str = Field(description="What was observed: 'api-response', 'alert', 'probe', ...")
    summary: str = Field(description="One line a person can read.")
    detail: str | None = Field(default=None, description="Raw excerpt, such as the API's message.")
    observed_at: AwareDatetime | None = None


class PositiveControl(BaseModel):
    """A companion test that must behave as expected, or the main result means nothing.

    Usually the same action without the dangerous part: the safe twin pod is allowed, or a harmless
    action raises no alert. For a finding read from the cluster (a node with no detector), it shows
    that the reading itself works: the same query finds the detector on other nodes.
    """

    description: str
    passed: bool


class Fix(BaseModel):
    """A concrete change that should turn a failed check into a proven one."""

    summary: str
    snippet: str | None = Field(default=None, description="YAML or a command to apply.")


class CheckResult(BaseModel):
    """The outcome of one check against one control, in one place (a namespace or a node)."""

    check_id: str = Field(description="Stable ID, such as 'admission/privileged-pod'.")
    title: str
    control: Control
    scope: str | None = Field(
        default=None, description="Where it ran: 'namespace/shop', 'node/gpu-1'."
    )
    verdict: Verdict
    reason: str = Field(description="Why this verdict, in one sentence.")
    decided_by: str | None = Field(default=None, description="The control that acted, if known.")
    positive_control: PositiveControl | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    latency_ms: float | None = Field(
        default=None,
        description="From the test attack to Falco's alert, both by the clock of that node.",
    )
    fix: Fix | None = None

    @model_validator(mode="after")
    def _a_claim_needs_a_passed_control(self) -> "CheckResult":
        # The lesson of the lab: "proven" and "failed" are both claims about the security control,
        # and both are worthless if the test itself might be broken. So both need a companion test
        # that ran and passed. Forgetting it is an error, not a detail.
        if self.verdict in (Verdict.PROVEN, Verdict.FAILED):
            if self.positive_control is None:
                raise ValueError(f"a '{self.verdict}' verdict needs a positive control")
            if not self.positive_control.passed:
                raise ValueError("a check whose positive control failed must be 'inconclusive'")
        return self


class Target(BaseModel):
    """The cluster a run tested."""

    cluster: str = Field(description="The kubeconfig context or API server it talked to.")
    kubernetes_version: str | None = None
    nodes: int | None = None


class Report(BaseModel):
    """Everything one ClusterProof run found."""

    schema_version: Literal["1"] = SCHEMA_VERSION
    tool_version: str
    started_at: AwareDatetime
    finished_at: AwareDatetime
    target: Target
    results: list[CheckResult]

    def count(self, verdict: Verdict) -> int:
        """How many results have this verdict."""
        return sum(1 for result in self.results if result.verdict == verdict)
