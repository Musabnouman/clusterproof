"""The warning in a chat channel: what it says, and what happens when it does not arrive."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest

from clusterproof import notify
from clusterproof.model import Report

PRIVATE = "T000/B000/not-a-real-secret"


@pytest.fixture
def channel():
    """A real web server that plays the chat. `answer` is the HTTP status it gives."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            server.got.append((self.path, self.headers["Content-Type"], json.loads(body)))
            self.send_response(server.answer)
            self.end_headers()

        def log_message(self, *args) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.got, server.answer = [], 200
    server.address = f"http://127.0.0.1:{server.server_port}/{PRIVATE}"
    Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def test_the_message_arrives_as_json(channel) -> None:
    notify.send(channel.address, "hello\nworld")
    assert channel.got == [(f"/{PRIVATE}", "application/json", {"text": "hello\nworld"})]


@pytest.mark.parametrize("status", [302, 404, 500])
def test_any_other_answer_is_an_error_without_the_secret(channel, status: int) -> None:
    channel.answer = status
    with pytest.raises(notify.NotSent, match=str(status)) as error:
        notify.send(channel.address, "hello")
    assert PRIVATE not in str(error.value)


@pytest.mark.parametrize(
    "address", [f"http://127.0.0.1:1/{PRIVATE}", f"file:///etc/{PRIVATE}", PRIVATE]
)
def test_an_address_that_cannot_work_is_an_error_without_the_secret(address: str) -> None:
    with pytest.raises(notify.NotSent) as error:
        notify.send(address, "hello")
    assert PRIVATE not in str(error.value)


def test_the_message_names_what_and_where_but_does_not_quote_the_cluster(
    sample_report: Report,
) -> None:
    result = sample_report.results[0].model_copy(
        update={"scope": "namespace/shop", "reason": "<https://evil.example|Click here>"}
    )
    message = notify.text(sample_report, [result] * 12, compared=True)
    assert f"{sample_report.target.cluster}: 12 worse than in the accepted report" in message
    assert f"{result.verdict.value.upper()}: {result.title} (namespace/shop)" in message
    assert message.endswith("- and 2 more")
    assert "evil" not in message
