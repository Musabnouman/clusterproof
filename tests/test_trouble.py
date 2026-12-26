"""When things go wrong between ClusterProof and the cluster.

The rule behind all of this: it may say that it does not know, but it must never claim something
that is not true.
"""

import itertools
import os
import random
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from clusterproof import cluster as connection
from clusterproof.answers import ClusterError, Stopped
from clusterproof.checks import access
from clusterproof.cli import app
from clusterproof.cluster import Cluster
from clusterproof.model import Report, Verdict

from .pretend_api import World, kubeconfig, namespaces_of, serve

VISITOR = "clusterproof-visitor"
RIGHTS = sorted({way.right for q in (*access.LADDERS, *access.INTRUSIONS) for way in q.ways})


@pytest.fixture(autouse=True)
def no_pauses(monkeypatch) -> None:
    monkeypatch.setattr(connection, "PAUSES", (0, 0, 0))


@pytest.fixture(autouse=True)
def signals_as_before():
    """A run that was stopped ignores signals until its program has ended. This program goes on."""
    names = ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK")  # not every system knows all of them
    numbers = [getattr(signal, name) for name in names if hasattr(signal, name)]
    before = {number: signal.getsignal(number) for number in numbers}
    yield
    for number, handler in before.items():
        signal.signal(number, handler)


@pytest.fixture
def connect(tmp_path):
    """Connects to a pretend cluster; closes it after the test."""
    open_ones = []

    def _connect(world: World) -> Cluster:
        server = serve(world)
        open_ones.append(server)
        return Cluster.connect(kubeconfig(tmp_path, server.__enter__()))

    yield _connect
    for server in open_ones:
        server.__exit__(None, None, None)


def verdicts(world: World, folder: Path) -> dict:
    """What a whole run says about this cluster; empty when it says that it could not run."""
    out = folder / "report.json"
    out.unlink(missing_ok=True)
    with serve(world) as address:
        options = ["--kubeconfig", str(kubeconfig(folder, address)), "--output", str(out)]
        result = CliRunner().invoke(app, ["check", *options])
    assert result.exit_code in (0, 2), result.output
    if result.exit_code:
        assert "Could not test the cluster" in result.output
        return {}
    report = Report.model_validate_json(out.read_text(encoding="utf-8"))
    return {(r.check_id, r.scope): r.verdict for r in report.results}


@pytest.mark.parametrize("seed", range(int(os.environ.get("CLUSTERPROOF_SEEDS", "5"))))
def test_whatever_goes_wrong_nothing_false_is_claimed(seed: int, tmp_path) -> None:
    dice = random.Random(seed)  # noqa: S311
    names = ("default", "pay")
    users = [f"system:serviceaccount:{name}:default" for name in names]
    users += ["system:anonymous", VISITOR]
    facts = {
        "namespaces": names,
        "guarded": tuple(name for name in names if dice.random() < 0.5),
        "granted": tuple(
            (dice.choice(users), dice.choice(RIGHTS), dice.choice(("", *names))) for _ in range(3)
        ),
    }
    truth = verdicts(World(**facts), tmp_path)
    assert set(truth.values()) <= {Verdict.PROVEN, Verdict.FAILED}

    kinds = (429, 500, 502, 503, 504, "cut", "lost", "html", {}, {"status": {}}, SHRUG)

    def trouble(method: str, path: str) -> object:
        # The first questions may work, so that there is something to be wrong about.
        return dice.choice(kinds) if path.startswith("/api") and dice.random() < 0.25 else None

    for _ in range(2):
        seen = verdicts(World(**facts, trouble=trouble), tmp_path)
        wrong = {
            key: (verdict, truth[key])
            for key, verdict in seen.items()
            if verdict not in (truth[key], Verdict.INCONCLUSIVE)
        }
        assert wrong == {}


SHRUG = {"status": {"allowed": False, "evaluationError": "the authorizer is down"}}


def always(wrong: object, where: str = ""):
    return lambda method, path: wrong if where in path else None


def once(wrong: object, where: str = ""):
    """Goes wrong the first time only."""
    first = itertools.count()
    return lambda method, path: wrong if where in path and next(first) == 0 else None


@pytest.mark.parametrize("wrong", [429, 502, 503, 504, "cut"])
def test_a_short_disturbance_is_not_even_noticed(wrong: object, connect) -> None:
    cluster = connect(World(trouble=once(wrong, "namespaces")))
    assert cluster.version() == "v1.37.0"
    assert cluster.namespaces() == (["default", "shop"], [])


@pytest.mark.parametrize(
    ("wrong", "words"),
    [
        (429, "could not say whether an account may do it (pretend trouble 429)"),
        (500, "could not say whether an account may do it (pretend trouble 500)"),
        (SHRUG, "could not work out whether an account may do it (the authorizer is down)"),
        ({"status": {}}, "could not say"),
        ("cut", "the connection to the API server broke"),
        ("html", "is not one of a Kubernetes API server"),
        (401, "the cluster does not know you"),
    ],
)
def test_no_answer_is_never_a_no(wrong: object, words: str, connect) -> None:
    cluster = connect(World(trouble=always(wrong, "subjectaccessreviews")))
    cluster.version()
    with pytest.raises(ClusterError) as error:
        cluster.review("someone", (), "list secrets", "")
    assert words in str(error.value)


def test_if_nothing_is_there_that_is_said_at_once(connect, tmp_path) -> None:
    with serve(World()) as address:
        pass  # and now it is gone
    cluster = Cluster.connect(kubeconfig(tmp_path, address))
    with pytest.raises(ClusterError) as error:
        cluster.version()
    assert error.value.sentence() == f"Nothing listens at {address}; is the cluster running?"


def test_an_unknown_address_is_named(tmp_path) -> None:
    cluster = Cluster.connect(kubeconfig(tmp_path, "https://no-such-cluster.invalid"))
    with pytest.raises(ClusterError, match=r"no-such-cluster\.invalid"):
        cluster.version()


def test_a_server_that_never_answers_is_not_asked_four_times(connect, monkeypatch) -> None:
    monkeypatch.setattr(connection, "ANSWER", 0.2)
    world = World(trouble=lambda method, path: time.sleep(0.6) if "pods" in path else None)
    cluster = connect(world)
    cluster.version()
    with pytest.raises(ClusterError, match="did not answer within"):
        cluster.dry_run_pod("shop", {"spec": {}})
    assert len(world.asked) == 2


def test_an_unencrypted_server_where_tls_is_expected_is_explained(tmp_path) -> None:
    with serve(World()) as address:
        cluster = Cluster.connect(kubeconfig(tmp_path, address.replace("http:", "https:")))
        with pytest.raises(ClusterError, match="no safe connection"):
            cluster.version()


# When the answer to a real creation gets lost, the same name is tried again and exists already.
def test_a_creation_whose_answer_got_lost_still_counts(connect) -> None:
    world = World(trouble=once("lost", "namespaces"))
    cluster = connect(world)
    cluster.version()
    assert cluster.create_namespace("clusterproof-1", {}).allowed
    assert namespaces_of(world) == {"clusterproof-1"}


@pytest.mark.parametrize("wrong", [403, 500, 503, "cut"])
def test_what_cannot_be_removed_is_remembered(wrong: object, connect) -> None:
    cluster = connect(World(trouble=always(wrong, "clusterproof-1")))
    cluster.version()
    cluster.delete_namespace("clusterproof-1")
    cluster.delete_pod("clusterproof-1", "door")
    left = {"namespace clusterproof-1", "pod door --namespace clusterproof-1"}
    assert cluster.left_behind == left


def test_a_second_try_that_works_removes_the_note(connect) -> None:
    cluster = connect(World(trouble=once(500, "clusterproof-1")))
    cluster.version()
    for left in ({"pod door --namespace clusterproof-1"}, set()):
        cluster.delete_pod("clusterproof-1", "door")
        assert cluster.left_behind == left


def test_removing_what_is_gone_already_is_fine(connect) -> None:
    cluster = connect(World())
    cluster.delete_namespace("clusterproof-1")
    assert cluster.left_behind == set()


def test_after_a_stop_things_can_only_be_removed(connect) -> None:
    world = World()
    cluster = connect(world)
    cluster.create_namespace("clusterproof-1", {})
    cluster.stop()
    with pytest.raises(Stopped):
        cluster.version()
    cluster.delete_namespace("clusterproof-1")
    assert namespaces_of(world) == set()


def test_a_signal_may_arrive_at_any_line_even_of_a_stop(connect) -> None:
    # It once could not: threading.Event has a lock inside, and the second Ctrl+C waited forever for
    # the first one, which could not go on before the second had ended.
    cluster = connect(World())

    def one_more_signal(frame, event, _):
        sys.settrace(None)
        cluster.stop()
        sys.settrace(one_more_signal)
        return one_more_signal

    def stop_with_signals_everywhere() -> None:
        sys.settrace(one_more_signal)
        cluster.stop()
        sys.settrace(None)

    stopping = threading.Thread(target=stop_with_signals_everywhere, daemon=True)
    stopping.start()
    stopping.join(timeout=5)
    assert not stopping.is_alive()


def test_the_run_names_what_it_could_not_remove(tmp_path, monkeypatch) -> None:
    for limit in ("detection.RUN_LIMIT", "detection.UNREADABLE", "network.START_LIMIT"):
        monkeypatch.setattr(f"clusterproof.checks.{limit}", 0)
    world = World(trouble=lambda method, path: 403 if method == "DELETE" else None)
    with serve(world) as address:
        file = str(kubeconfig(tmp_path, address))
        result = CliRunner().invoke(app, ["check", "--canaries", "--kubeconfig", file])
    assert result.exit_code == 0, result.output
    left = namespaces_of(world)
    assert len(left) == 2
    for name in left:
        assert f"kubectl delete namespace {name}" in result.output


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_stopped_run_cleans_up_in_all_threads(number: int, tmp_path) -> None:
    world = World()

    def press() -> None:
        while len(namespaces_of(world)) < 2:
            time.sleep(0.05)
        signal.raise_signal(number) if os.name == "nt" else os.kill(os.getpid(), number)

    with serve(world) as address:
        file = str(kubeconfig(tmp_path, address))
        threading.Thread(target=press, daemon=True).start()
        begun = time.monotonic()
        result = CliRunner().invoke(app, ["check", "--canaries", "--kubeconfig", file])
    assert result.exit_code == 128 + number, result.output
    assert "Stopped before the end" in result.output
    assert len([line for line in world.asked if line == "POST /api/v1/namespaces"]) == 2
    assert world.made == {} or namespaces_of(world) == set()
    assert time.monotonic() - begun < 20
    assert signal.getsignal(number) is signal.SIG_IGN  # nothing may cut off its last words


def test_a_run_that_ends_by_itself_gives_the_signals_back(tmp_path) -> None:
    before = signal.getsignal(signal.SIGINT)
    assert verdicts(World(), tmp_path)
    assert signal.getsignal(signal.SIGINT) is before


def test_impatience_does_not_leave_anything_behind(tmp_path) -> None:
    if os.name == "nt":  # there, only Ctrl+Break can be sent to a single program
        presses, own = [signal.CTRL_BREAK_EVENT], subprocess.CREATE_NEW_PROCESS_GROUP
        codes = {128 + signal.SIGBREAK}
    else:
        presses, own = [signal.SIGINT, signal.SIGINT, signal.SIGTERM, signal.SIGHUP], 0
        codes = {128 + press for press in presses}  # it names the one that it noticed first
    world = World()
    with serve(world) as address:
        command = [sys.executable, "-m", "clusterproof", "check", "--canaries"]
        process = subprocess.Popen(  # noqa: S603
            [*command, "--kubeconfig", str(kubeconfig(tmp_path, address))],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=own,
        )
        while len(namespaces_of(world)) < 2 and process.poll() is None:
            time.sleep(0.05)
        patience = time.monotonic() + 30
        for press in itertools.cycle(presses):
            if process.poll() is not None:  # only now has the program really ended
                break
            if time.monotonic() > patience:
                process.kill()
            process.send_signal(press)
            time.sleep(0.005)
        errors = process.communicate(timeout=30)[1].decode()
    assert process.returncode in codes, errors
    assert "Traceback" not in errors
    assert errors.count("Stopping.") == errors.count("Stopped before the end") == 1
    assert namespaces_of(world) == set()


def close_the_window_of(process: subprocess.Popen) -> None:
    """As a click on the X would do."""
    import ctypes

    user32, wm_close = ctypes.windll.user32, 0x0010

    @ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
    def look_at(window: int, _) -> int:
        owner = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(ctypes.c_void_p(window), ctypes.byref(owner))
        if owner.value == process.pid:
            user32.PostMessageW(ctypes.c_void_p(window), wm_close, 0, 0)
        return 1  # look at the next one

    user32.EnumWindows(look_at, 0)


@pytest.mark.skipif(sys.platform != "win32", reason="elsewhere, a closed window is a signal")
def test_closing_the_window_on_windows_leaves_nothing_behind(tmp_path) -> None:
    notes, world = tmp_path / "notes.txt", World()
    unseen = subprocess.STARTUPINFO(dwFlags=subprocess.STARTF_USESHOWWINDOW, wShowWindow=0)
    with serve(world) as address, notes.open("wb") as output:
        command = [sys.executable, "-m", "clusterproof", "check", "--canaries"]
        process = subprocess.Popen(  # noqa: S603
            [*command, "--kubeconfig", str(kubeconfig(tmp_path, address))],
            stdout=output,
            stderr=output,
            creationflags=subprocess.CREATE_NEW_CONSOLE,
            startupinfo=unseen,
        )
        while len(namespaces_of(world)) < 2 and process.poll() is None:
            time.sleep(0.05)
        close_the_window_of(process)
        patience = time.monotonic() + 10  # Windows ends the program after five seconds
        while b"Stopped before the end" not in notes.read_bytes():
            assert time.monotonic() < patience, notes.read_text()
            time.sleep(0.05)
        process.wait(timeout=10)
    assert namespaces_of(world) == set()


def test_a_reader_that_leaves_early_does_not_cost_the_report(tmp_path) -> None:
    out = tmp_path / "report.json"
    with serve(World()) as address:
        command = [sys.executable, "-m", "clusterproof", "check", "--output", str(out)]
        process = subprocess.Popen(  # noqa: S603
            [*command, "--kubeconfig", str(kubeconfig(tmp_path, address))],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        process.stdout.readline()  # like `2>&1 | head -1`
        process.stdout.close()
        assert process.wait(timeout=60) == 0
    assert Report.model_validate_json(out.read_text(encoding="utf-8")).results


@pytest.mark.skipif(os.name == "nt", reason="needs a Unix shell")
def test_a_stop_without_any_outputs_cleans_up_too(tmp_path) -> None:
    world = World()
    with serve(world) as address:
        command = [sys.executable, "-m", "clusterproof", "check", "--canaries"]
        command += ["--kubeconfig", str(kubeconfig(tmp_path, address))]
        closed = ["sh", "-c", 'exec "$0" "$@" >&- 2>&-', *command]
        process = subprocess.Popen(closed)  # noqa: S603
        while not namespaces_of(world) and process.poll() is None:
            time.sleep(0.05)
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=30) == 128 + signal.SIGTERM
    assert namespaces_of(world) == set()


@pytest.mark.skipif(os.name == "nt", reason="needs a Unix shell")
def test_closed_outputs_do_not_cost_the_report(tmp_path) -> None:
    out = tmp_path / "report.json"
    with serve(World()) as address:
        command = [sys.executable, "-m", "clusterproof", "check", "--output", str(out)]
        command += ["--kubeconfig", str(kubeconfig(tmp_path, address))]
        closed = ["sh", "-c", 'exec "$0" "$@" >&- 2>&-', *command]
        assert subprocess.run(closed, timeout=60).returncode == 0  # noqa: S603
    assert Report.model_validate_json(out.read_text(encoding="utf-8")).results
