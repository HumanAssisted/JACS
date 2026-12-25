"""Native calls let the other Python threads run.

Signing, verifying, loading and network calls release the interpreter lock.
Without that, one call stops every other thread of the program.
"""

import base64
import http.server
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

jacs = pytest.importorskip("jacs")

from jacs import JacsAgent, SimpleAgent, simple
from jacs.client import JacsClient

MEGABYTE = 1024 * 1024


def _create(root: Path, algorithm: str = "ed25519") -> str:
    """Create a stored agent and return its config path."""
    config = str(root / "jacs.config.json")
    SimpleAgent.create_agent(
        name=root.name,
        password=os.environ["JACS_PRIVATE_KEY_PASSWORD"],
        algorithm=algorithm,
        data_directory=str(root / "jacs_data"),
        key_directory=str(root / "jacs_keys"),
        config_path=config,
    )
    return config


@pytest.fixture(scope="module")
def work(tmp_path_factory, ensure_private_key_password):
    """Two stored agents, and content that keeps them busy for a while."""
    # JACS refuses folders behind a link, and macOS has its temporary ones there.
    root = tmp_path_factory.mktemp("threads").resolve()
    config = _create(root / "first")
    agent = JacsAgent()
    agent.load(config)
    simple = SimpleAgent.load(config)
    message = {"text": "x" * (4 * MEGABYTE)}
    file = root / "large.txt"
    file.write_text(message["text"])
    folders = iter(range(1000))
    return SimpleNamespace(
        config=config,
        other_config=_create(root / "second"),
        root=root,
        create=lambda: _create(root / f"new-{next(folders)}"),
        agent=agent,
        simple=simple,
        text="x" * (16 * MEGABYTE),
        message=message,
        document=json.dumps(message),
        signed=simple.sign_message(message)["raw"],
        file=str(file),
    )


def _others_run_during(call, other=lambda: time.sleep(0.001), attempts=30, needed=3):
    """Whether another thread can repeat `other` all the time that `call` takes.

    If `call` holds the interpreter lock, the other thread stands still for
    nearly all of it. A busy machine can also stop a thread for a moment, so not
    every attempt must be good. One alone could be chance.
    """
    done = []
    good = 0
    stop = threading.Event()

    def repeat():
        while not stop.is_set():
            other()
            done.append(time.perf_counter())

    thread = threading.Thread(target=repeat, daemon=True)
    thread.start()
    try:
        for _ in range(attempts):
            start = time.perf_counter()
            call()
            end = time.perf_counter()
            moments = [start, *(t for t in list(done) if start < t < end), end]
            longest_pause = max(b - a for a, b in zip(moments, moments[1:]))
            good += longest_pause < (end - start) / 4
            if good == needed:
                return True
        return False
    finally:
        stop.set()
        thread.join()


@pytest.mark.parametrize(
    "call",
    [
        pytest.param(lambda w: JacsAgent().load(w.config), id="JacsAgent.load"),
        pytest.param(lambda w: w.agent.sign_string(w.text), id="JacsAgent.sign_string"),
        pytest.param(lambda w: w.agent.sign_batch([w.text]), id="JacsAgent.sign_batch"),
        pytest.param(
            lambda w: w.agent.create_document(w.document, None, None, True, None, None),
            id="JacsAgent.create_document",
        ),
        pytest.param(
            lambda w: w.agent.verify_document(w.signed), id="JacsAgent.verify_document"
        ),
        pytest.param(lambda w: SimpleAgent.load(w.config), id="SimpleAgent.load"),
        pytest.param(lambda w: w.create(), id="SimpleAgent.create_agent"),
        pytest.param(lambda w: w.simple.sign_message(w.message), id="SimpleAgent.sign_message"),
        pytest.param(lambda w: w.simple.sign_file(w.file, True), id="SimpleAgent.sign_file"),
        pytest.param(lambda w: w.simple.verify(w.signed), id="SimpleAgent.verify"),
    ],
)
def test_a_timer_keeps_ticking_during_a_long_call(work, call):
    assert _others_run_during(lambda: call(work))


@pytest.mark.parametrize("name", ["get_public_key_pem", "export_agent", "diagnostics"])
def test_a_timer_keeps_ticking_while_a_call_waits_for_a_busy_agent(work, name):
    def call():
        signer = threading.Thread(target=work.agent.sign_string, args=(work.text,))
        signer.start()
        time.sleep(0.005)
        getattr(work.agent, name)()
        signer.join()

    assert _others_run_during(call)


def test_two_agents_sign_at_the_same_time(work):
    other = SimpleAgent.load(work.other_config)
    # Its signatures must be short next to the long one, without a key derivation.
    other.set_keep_key_unlocked(True)
    assert _others_run_during(
        lambda: work.agent.sign_string(work.text),
        other=lambda: other.sign_string("small"),
    )


def _in_threads(count, target):
    """Run target(0) .. target(count - 1) at the same time; fail if one hangs."""
    errors = []

    def run(number):
        try:
            target(number)
        except BaseException as error:
            errors.append(error)

    threads = [
        threading.Thread(target=run, args=(number,), daemon=True) for number in range(count)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=300)
    assert not any(thread.is_alive() for thread in threads), "a thread hangs"
    assert errors == []


def test_one_agent_in_many_threads_makes_only_valid_signatures(work):
    public_key = base64.b64decode(work.simple.get_public_key_base64())

    def sign(number):
        for n in range(10):
            text = f"{number}-{n}"
            signature = work.agent.sign_string(text)
            assert work.agent.verify_string(text, signature, public_key, "ring-Ed25519")
            result = work.simple.verify(work.simple.sign_message({"text": text})["raw"])
            assert result["valid"], result
            assert result["data"]["text"] == text

    _in_threads(8, sign)


def test_all_kinds_of_calls_on_one_agent_finish(work):
    agent = JacsAgent()
    agent.load(work.config)
    password = os.environ["JACS_PRIVATE_KEY_PASSWORD"]
    public_key = base64.b64decode(work.simple.get_public_key_base64())

    def use(number):
        for n in range(5):
            text = f"{number}-{n}"
            if number == 0:
                agent.load(work.config)
            if number == 1:
                agent.set_private_key_password(password if n % 2 else None)
            assert agent.verify_string(text, agent.sign_string(text), public_key, "ring-Ed25519")
            assert "PUBLIC KEY" in agent.get_public_key_pem()
            assert agent.verify_agent(None)

    _in_threads(4, use)


# Only signatures of a text: on macOS the storage does not work in a forked child.
FORK = """
import os, signal, sys, threading, time
from jacs import JacsAgent

agent = JacsAgent()
agent.load(sys.argv[1])
stop = False

def sign():
    while not stop:
        agent.sign_string("x" * 200000)

threads = [threading.Thread(target=sign) for _ in range(2)]
for thread in threads:
    thread.start()
time.sleep(0.2)
codes = []
for _ in range(10):
    child = os.fork()
    if child == 0:
        # Ends the child if it waits for ever.
        signal.alarm(60)
        try:
            agent.sign_string("text")
            os._exit(0)
        finally:
            os._exit(1)
    codes.append(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
    if codes[-1]:
        break
stop = True
for thread in threads:
    thread.join()
sys.exit(f"exit codes of the children: {codes}" if any(codes) else 0)
"""


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_a_child_can_use_an_agent_that_other_threads_used_at_the_fork(work):
    command = [sys.executable, "-W", "ignore", "-c", FORK, work.config]
    done = subprocess.run(command, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr


# Another library has a handler that takes its lock, and holds it to sign.
HANDLER = """
import os, signal, sys, threading, time

lock = threading.Lock()
agents = []

def before():
    agents[0].sign_string("handler")
    lock.acquire()

os.register_at_fork(before=before, after_in_parent=lock.release, after_in_child=lock.release)
from jacs import JacsAgent

agents.append(JacsAgent())
agents[0].load(sys.argv[1])
stop = False

def sign():
    while not stop:
        with lock:
            time.sleep(0.001)
            agents[0].sign_string("text")
        time.sleep(0.001)

thread = threading.Thread(target=sign)
thread.start()
signal.alarm(120)
for _ in range(5):
    child = os.fork()
    if child == 0:
        os._exit(0)
    os.waitpid(child, 0)
stop = True
thread.join()
"""


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_fork_handlers_of_others_can_sign_and_wait_for_threads_that_sign(work):
    command = [sys.executable, "-W", "ignore", "-c", HANDLER, work.config]
    assert subprocess.run(command, timeout=300).returncode == 0


def test_loading_never_sees_half_a_key_rotation(work):
    config = _create(work.root / "rotates", "pq2025")
    owner = SimpleAgent.load(config)
    done = threading.Event()

    def use(number):
        if number == 0:
            try:
                for _ in range(3):
                    owner.rotate_keys()
            finally:
                done.set()
        while not done.is_set():
            agent = SimpleAgent.load(config)
            assert agent.verify(agent.sign_message({"n": 1})["raw"])["valid"]

    _in_threads(3, use)
    assert SimpleAgent.load(config).verify_self()["valid"]


def test_two_signatures_at_the_same_time_both_stay_in_a_text_file(work):
    signers = [SimpleAgent.load(work.config), SimpleAgent.load(work.other_config)]
    for n in range(5):
        file = work.root / f"signed-{n}.md"
        file.write_text("text\n" * 2000)
        start = threading.Barrier(2)

        def sign(number):
            start.wait()
            signers[number].sign_text_file(str(file), no_backup=True)

        _in_threads(2, sign)
        assert len(signers[0].verify_text_file(str(file))["signatures"]) == 2


def test_quickstart_in_many_threads_gives_one_agent(work):
    folder = work.root / "quickstart"
    folder.mkdir()
    ids = []
    start = threading.Barrier(6)

    def begin(_):
        start.wait()
        client = JacsClient.quickstart(
            name="first",
            domain="first.example.com",
            algorithm="ed25519",
            config_path=str(folder / "jacs.config.json"),
        )
        ids.append(client.agent_id)

    _in_threads(6, begin)
    assert len(ids) == 6 and len(set(ids)) == 1


def test_module_level_agent_works_while_another_one_is_created(work):
    simple.load(work.config)
    done = threading.Event()

    def use(number):
        if number == 0:
            try:
                for n in range(3):
                    folder = work.root / f"module-{n}"
                    simple.create(
                        name="module",
                        password=os.environ["JACS_PRIVATE_KEY_PASSWORD"],
                        algorithm="ed25519",
                        data_directory=str(folder / "jacs_data"),
                        key_directory=str(folder / "jacs_keys"),
                        config_path=str(folder / "jacs.config.json"),
                    )
            finally:
                done.set()
        while not done.is_set():
            simple.sign_message({"n": 1})

    try:
        _in_threads(2, use)
    finally:
        simple.reset()


def test_module_level_agent_does_not_come_back_after_a_reset(work):
    for _ in range(10):
        simple.load(work.config)
        thread = threading.Thread(target=simple._get_simple_agent)
        thread.start()
        time.sleep(0.004)
        simple.reset()
        thread.join()
        with pytest.raises(simple.AgentNotLoadedError):
            simple._get_simple_agent()


def test_agent_card_can_come_from_a_server_in_the_same_program(monkeypatch):
    monkeypatch.setenv("JACS_ALLOW_AGENT_CARD_FETCH", "true")
    card = b'{"name": "Local Bot"}'

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(card)))
            self.end_headers()
            self.wfile.write(card)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        fetched = jacs.fetch_agent_card(f"http://127.0.0.1:{server.server_port}", 3000)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    assert json.loads(fetched) == json.loads(card)


# Functions in src/lib.rs that call native code and keep the interpreter lock.
KEEP_THE_LOCK = {
    # Only convert the given value.
    "hash_string",
    "py_canonicalize_json",
    "canonicalize_json",
    "py_encode_verify_payload",
    "encode_verify_payload",
    "py_decode_verify_payload",
    "decode_verify_payload",
    "py_extract_document_id",
    "extract_document_id",
    "to_yaml",
    "from_yaml",
    "to_html",
    "from_html",
    "export_attestation_dsse",
    "hash_public_key_base64",
    "build_jwk_set_from_public_key",
    "create_config",
    # Only read a field or a setting.
    "new",
    "is_strict",
    "config_path",
    "ensure_network_access",
    # Ask questions in the terminal.
    "handle_agent_create_py",
    "handle_config_create_py",
}


def test_every_other_function_releases_the_lock():
    source = (Path(__file__).resolve().parents[1] / "src" / "lib.rs").read_text()
    functions = re.findall(r"^( *)fn (\w+)(.*?)^\1\}", source, re.MULTILINE | re.DOTALL)
    native = re.compile(r"self\s*\.inner\b|AgentWrapper::|jacs_binding_core::\w+\(")
    keep = {name for _, name, body in functions if native.search(body) and ".native" not in body}
    assert keep == KEEP_THE_LOCK, (
        "wrap native work in py.native(), or add the function here with the reason"
    )
    assert "detach(" not in source, "py.detach() alone does not make os.fork() wait"
