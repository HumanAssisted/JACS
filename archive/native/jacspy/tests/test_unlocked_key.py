"""An agent keeps its key unlocked after the first signature, but not its password."""

import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

jacs = pytest.importorskip("jacs")

from jacs import JacsAgent, SimpleAgent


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


@pytest.mark.parametrize("keep", [None, "false"])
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
    command = [sys.executable, "-c", FORK, stored.config]
    done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr
