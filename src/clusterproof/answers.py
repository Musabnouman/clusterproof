"""What a cluster can answer, and what it is called when there is no answer.

An error is not a "no". If the API server is too busy to say whether an account may read Secrets,
then nobody knows, and a check must not claim that it may not. So everything that is not a real
answer is an exception here, and no check can overlook it.

These shapes live apart from cluster.py, because that one loads the slow Kubernetes client.
"""

from dataclasses import dataclass


def full_stop(text: str) -> str:
    """End the sentence, unless it has an end already: some reasons are questions."""
    return text if text.endswith((".", "?")) else f"{text}."


class ClusterError(Exception):
    """A question got no usable answer. The message says why, in words that fit into a sentence."""

    def sentence(self) -> str:
        text = full_stop(str(self))
        return text[:1].upper() + text[1:]


class NotAllowed(ClusterError):
    """Our own account lacks the right to ask this."""


class Stopped(Exception):
    """Somebody stopped the run. This is no ClusterError, so that no check carries on after it."""


@dataclass(frozen=True)
class Reply:
    """The API server's answer to a request to create something."""

    allowed: bool
    status: int  # the HTTP status; not enough on its own (see checks/admission.py)
    message: str = ""  # why it was refused
    warnings: tuple[str, ...] = ()  # sent along with an allowed request
    made: dict | None = None  # what would be created, after every policy that changes requests


@dataclass(frozen=True)
class Review:
    """The API server's answer to "may this user do that?"."""

    allowed: bool
    reason: str = ""  # names the grant behind a yes


@dataclass(frozen=True)
class Node:
    name: str
    taints: tuple[str, ...]  # "reserved" signs, such as dedicated=gpu:NoSchedule
