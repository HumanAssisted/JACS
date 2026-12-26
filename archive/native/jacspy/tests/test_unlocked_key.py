"""An agent keeps its key unlocked only on request, and never its password."""

import itertools
import json
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

jacs = pytest.importorskip("jacs")

from jacs import JacsAgent, SimpleAgent, simple
from jacs.client import JacsClient
from jacs.types import AgentNotLoadedError


@pytest.fixture(scope="module")
def stored(tmp_path_factory, ensure_private_key_password):
    # JACS refuses folders behind a link, and macOS has its temporary ones there.
    root = tmp_path_factory.mktemp("unlocked").resolve()
    config = str(root / "jacs.config.json")
    SimpleAgent.create_agent(
        name="unlocked",
        password=os.environ["JACS_PRIVATE_KEY_PASSWORD"],
        algorithm="ed25519",
        data_directory=str(root / "jacs_data"),
        key_directory=str(root / "jacs_keys"),
        config_path=config,
    )
    agent = JacsAgent()
    agent.load(config)
    return SimpleNamespace(config=config, agent=agent, simple=SimpleAgent.load(config))


def in_memory(*agents):
    return [json.loads(agent.diagnostics())["private_key_in_memory"] for agent in agents]


@pytest.fixture
def no_switches(monkeypatch):
    monkeypatch.delenv("JACS_KEEP_KEY_UNLOCKED", raising=False)
    monkeypatch.delenv("JACS_PASSWORD_FILE", raising=False)
    monkeypatch.setenv("JACS_KEYCHAIN_BACKEND", "disabled")


@pytest.mark.parametrize(
    "sign",
    [
        pytest.param(lambda s: (s.agent, s.agent.sign_string("text")), id="JacsAgent"),
        pytest.param(lambda s: (s.agent, s.agent.sign_batch(["a", "b"])), id="sign_batch"),
        pytest.param(lambda s: (s.simple, s.simple.sign_message({"n": 1})), id="SimpleAgent"),
    ],
)
def test_the_key_is_kept_only_on_request(stored, no_switches, monkeypatch, sign):
    agent, _ = sign(stored)
    assert in_memory(agent) == [False]
    agent.set_keep_key_unlocked(True)
    sign(stored)
    assert in_memory(agent) == [True]
    agent.forget_unlocked_key()
    assert in_memory(agent) == [False]
    sign(stored)
    assert in_memory(agent) == [True]
    agent.set_keep_key_unlocked(False)
    assert in_memory(agent) == [False]
    sign(stored)
    assert in_memory(agent) == [False]

    # The operator decides over the program.
    agent.set_keep_key_unlocked(True)
    monkeypatch.setenv("JACS_KEEP_KEY_UNLOCKED", "false")
    sign(stored)
    assert in_memory(agent) == [False]
    agent.set_keep_key_unlocked(False)


def test_client_keeps_its_key_only_on_request(stored, no_switches):
    client = JacsClient(config_path=stored.config)
    agent = client._agent
    client.sign_message({"n": 1})
    assert in_memory(agent) == [False]
    client.set_keep_key_unlocked(True)
    client.sign_message({"n": 1})
    assert in_memory(agent) == [True]
    client.forget_unlocked_key()
    assert in_memory(agent) == [False]
    client.sign_message({"n": 1})
    assert in_memory(agent) == [True]

    # Something else, like a traceback, can still refer to the agent.
    client.reset()
    assert in_memory(agent) == [False]
    agent.sign_string("text")
    assert in_memory(agent) == [False]
    for call in (client.forget_unlocked_key, lambda: client.set_keep_key_unlocked(True)):
        with pytest.raises(AgentNotLoadedError):
            call()


def test_module_keeps_the_key_only_on_request(stored, no_switches, tmp_path):
    files = itertools.count()

    def sign():
        simple.sign_message({"n": 1})
        # A file that has the signature already would not be signed again.
        text = tmp_path.resolve() / f"{next(files)}.md"
        text.write_text("text\n")
        simple.sign_text(str(text))
        return simple._global_agent, simple._simple_agent

    simple.reset()
    for call in (simple.forget_unlocked_key, lambda: simple.set_keep_key_unlocked(True)):
        with pytest.raises(AgentNotLoadedError):
            call()
    try:
        simple.load(stored.config)
        assert in_memory(*sign()) == [False, False]
        simple.set_keep_key_unlocked(True)
        assert in_memory(*sign()) == [True, True]
        simple.forget_unlocked_key()
        assert in_memory(simple._global_agent, simple._simple_agent) == [False, False]

        # It stays on when another agent is loaded. The old one keeps no key.
        old = sign()
        simple.load(stored.config)
        assert in_memory(*old) == [False, False]
        agents = sign()
        assert in_memory(*agents) == [True, True]

        simple.reset()
        assert in_memory(*agents) == [False, False]
        agents[0].sign_string("text")
        assert in_memory(*agents) == [False, False]

        simple.load(stored.config)
        assert in_memory(*sign()) == [False, False], "reset() also resets the switch"
    finally:
        simple.reset()


def test_an_ephemeral_agent_has_its_key_only_in_memory():
    client = JacsClient.ephemeral()
    client.set_keep_key_unlocked(False)
    client.forget_unlocked_key()
    assert client.sign_message({"n": 1})
    assert in_memory(client._agent) == [True]


@pytest.mark.parametrize("keep", [None, "true"])
@pytest.mark.parametrize(
    "sign",
    [
        pytest.param(lambda s: s.agent.sign_string("text"), id="JacsAgent.sign_string"),
        pytest.param(lambda s: s.agent.sign_batch(["text"]), id="JacsAgent.sign_batch"),
        pytest.param(lambda s: s.agent.sign_response('{"n": 1}'), id="JacsAgent.sign_response"),
        pytest.param(lambda s: s.simple.sign_message({"n": 1}), id="SimpleAgent.sign_message"),
        pytest.param(lambda s: s.simple.sign_string("text"), id="SimpleAgent.sign_string"),
    ],
)
def test_the_password_is_needed_for_every_signature(stored, monkeypatch, sign, keep):
    password = os.environ["JACS_PRIVATE_KEY_PASSWORD"]
    if keep:
        monkeypatch.setenv("JACS_KEEP_KEY_UNLOCKED", keep)
    else:
        monkeypatch.delenv("JACS_KEEP_KEY_UNLOCKED", raising=False)
    monkeypatch.setenv("JACS_KEYCHAIN_BACKEND", "disabled")
    monkeypatch.delenv("JACS_PASSWORD_FILE", raising=False)

    assert sign(stored)
    monkeypatch.setenv("JACS_PRIVATE_KEY_PASSWORD", "Wr0ng!TestP@ss")
    with pytest.raises(RuntimeError, match="could not decrypt private key"):
        sign(stored)
    monkeypatch.delenv("JACS_PRIVATE_KEY_PASSWORD")
    with pytest.raises(RuntimeError, match="No private key password available"):
        sign(stored)
    monkeypatch.setenv("JACS_PRIVATE_KEY_PASSWORD", password)
    assert sign(stored)


def test_a_cleared_agent_password_stops_every_signing_call(stored, monkeypatch):
    password = os.environ["JACS_PRIVATE_KEY_PASSWORD"]
    monkeypatch.setenv("JACS_KEYCHAIN_BACKEND", "disabled")
    monkeypatch.delenv("JACS_PASSWORD_FILE", raising=False)
    monkeypatch.delenv("JACS_PRIVATE_KEY_PASSWORD")
    monkeypatch.setenv("JACS_KEEP_KEY_UNLOCKED", "true")
    agent = JacsAgent()
    agent.set_private_key_password(password)
    agent.load(stored.config)
    for sign in (
        lambda: agent.sign_string("text"),
        lambda: agent.sign_response('{"n": 1}'),
        lambda: agent.build_auth_header(),
    ):
        assert sign()
        agent.set_private_key_password(None)
        with pytest.raises(RuntimeError, match="No private key password available"):
            sign()
        agent.set_private_key_password(password)


# Only calls that write no document: on macOS the storage does not work in a
# forked child. An Ed25519 signature of the same text is always the same.
FORK = """
import os, sys
from jacs import SimpleAgent

agent = SimpleAgent.load(sys.argv[1])
agent.set_keep_key_unlocked(True)
signature = agent.sign_string("text")
child = os.fork()
if child == 0:
    # An exception must not reach the code of the parent.
    try:
        password = os.environ.pop("JACS_PRIVATE_KEY_PASSWORD")
        try:
            agent.sign_string("text")
            os._exit(2)
        except RuntimeError:
            pass
        os.environ["JACS_PRIVATE_KEY_PASSWORD"] = password
        os._exit(0 if agent.sign_string("text") == agent.sign_string("text") == signature else 3)
    finally:
        os._exit(4)
assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 0
assert agent.sign_string("text") == signature
"""


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_a_forked_child_signs_with_a_key_that_it_unlocked_itself(stored):
    env = {**os.environ, "JACS_KEYCHAIN_BACKEND": "disabled"}
    env.pop("JACS_PASSWORD_FILE", None)
    env.pop("JACS_KEEP_KEY_UNLOCKED", None)
    command = [sys.executable, "-c", FORK, stored.config]
    done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr
