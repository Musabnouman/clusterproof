"""A short warning in a chat channel.

Slack, Mattermost, Rocket.Chat and Google Chat all accept {"text": "..."} at a webhook address.
"""

import urllib3

from clusterproof.model import CheckResult, Report

SHOWN = 10  # results named in one message
TIMEOUT = 10  # seconds


class NotSent(Exception):
    """The warning did not arrive. The message never holds the address, which is a secret."""


def text(report: Report, bad: list[CheckResult], compared: bool) -> str:
    """What the channel sees: which protection, where, and how it did.

    The reasons are left out. They quote the cluster, and whoever writes a policy's message could
    otherwise write to the channel, with links and all.
    """
    what = "worse than in the accepted report" if compared else "not working"
    lines = [f"ClusterProof, cluster {report.target.cluster}: {len(bad)} {what}"]
    for result in bad[:SHOWN]:
        where = f" ({result.scope})" if result.scope else ""
        lines.append(f"- {result.verdict.value.upper()}: {result.title}{where}")
    if len(bad) > SHOWN:
        lines.append(f"- and {len(bad) - SHOWN} more")
    return "\n".join(lines)


def send(address: str, message: str) -> None:
    """Post the message, or raise NotSent."""
    if not address.startswith(("https://", "http://")):
        raise NotSent("the address does not start with https://")
    try:
        answer = urllib3.request(
            "POST", address, json={"text": message}, timeout=TIMEOUT, retries=False
        )
    except urllib3.exceptions.HTTPError as error:
        raise NotSent(f"no answer ({type(error).__name__})") from None  # the error has the address
    if not 200 <= answer.status < 300:
        raise NotSent(f"the answer was HTTP {answer.status}")
