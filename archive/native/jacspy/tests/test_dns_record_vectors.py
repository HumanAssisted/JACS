"""What the DNS helpers tell an owner to publish, checked with the shared vectors.

The Python package has no record reader of its own, so `build_record` and
`read_record` are test code. `dns_record_vectors.json`, which JACS and haiai share,
proves that they build and refuse what the native code does.
"""

import base64
import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("jacs")

from jacs import simple
from jacs.client import JacsClient

VECTORS = json.loads(
    (
        Path(__file__).resolve().parents[4] / "tests" / "fixtures" / "dns_record_vectors.json"
    ).read_text(encoding="utf-8")
)
KEYS = {
    entry["algorithm"]: base64.b64decode(entry["public_key_raw_base64"])
    for entry in VECTORS["valid"]
}
# A raw key is the end of the decoded PEM text, with or without an algorithm header.
RAW_KEY_LENGTH = {"pq2025": 2592, "mldsa87-ecdsa-p384-sha512": 2689, "ring-Ed25519": 32}


def build_record(agent_id, key, encoding="base64"):
    digest = hashlib.sha256(key).digest()
    text = base64.b64encode(digest).decode() if encoding == "base64" else digest.hex()
    return (
        f"v=jacs; jacs_agent_id={agent_id}; alg=SHA-256; enc={encoding}; "
        f"jac_public_key_hash={text}"
    )


def read_record(txt):
    """Return (agent ID, key digest), or None for a value that verifiers refuse."""
    fields = {}
    for part in txt.split(";"):
        name, _, value = (text.strip() for text in part.partition("="))
        if not value or name in fields:
            return None
        fields[name] = value
    if fields.get("v") != "jacs" or fields.get("alg") != "SHA-256":
        return None
    if "jacs_agent_id" not in fields or not fields.get("uri", "https://").startswith("https://"):
        return None
    text = fields.get("jac_public_key_hash", "")
    try:
        if fields.get("enc") == "base64":
            digest = base64.b64decode(text, validate=True)
        elif fields.get("enc") == "hex":
            digest = bytes.fromhex(text)
        else:
            return None
    except ValueError:
        return None
    return (fields["jacs_agent_id"], digest) if len(digest) == 32 else None


def records_match(records, agent_id, key):
    """One broken record of this agent refuses the whole set; other agents do not count."""
    own = [read_record(r) for r in records if r.startswith("v=jacs;") and agent_id in r]
    return None not in own and (agent_id, hashlib.sha256(key).digest()) in own


@pytest.mark.parametrize("form", ["valid", "valid_spki"])
def test_valid_vectors_are_built_and_accepted(form):
    assert VECTORS[form]
    for entry in VECTORS[form]:
        check_valid_vector(entry)


def check_valid_vector(entry):
    agent_id, key = entry["agent_id"], base64.b64decode(entry["public_key_raw_base64"])
    assert KEYS.get(entry["algorithm"], key) == key
    pem_body = "".join(entry["public_key_pem"].splitlines()[1:-1])
    assert base64.b64decode(pem_body).endswith(key)
    uri = f"https://{VECTORS['domain']}/.well-known/jacs-pubkey.json"
    value = build_record(agent_id, key)
    assert entry["txt_value"] == value
    assert entry["txt_value_hex"] == build_record(agent_id, key, "hex")
    assert entry["txt_value_with_uri"] == f"{value}; uri={uri}"
    assert entry["zone_line"] == f'{VECTORS["record_name"]}. 3600 IN TXT "{value}"'
    for field in ("txt_value", "txt_value_hex", "txt_value_with_uri"):
        assert records_match([entry[field]], agent_id, key), field


@pytest.mark.parametrize("entry", VECTORS["invalid"], ids=lambda entry: entry["name"])
def test_invalid_vectors_are_refused(entry):
    assert read_record(entry["txt_value"]) is None


def test_a_record_for_other_key_bytes_does_not_match():
    for entry in VECTORS["valid_form_but_wrong_key"]:
        assert read_record(entry["txt_value"]) is not None
        assert not records_match([entry["txt_value"]], entry["agent_id"], KEYS[entry["key_from"]])


@pytest.mark.parametrize("entry", VECTORS["record_sets"], ids=lambda entry: entry["name"])
def test_record_sets_give_the_stated_answer(entry):
    key = KEYS[entry["key_from"]]
    assert records_match(entry["records"], entry["agent_id"], key) is entry["matches"]


@pytest.fixture(params=sorted(RAW_KEY_LENGTH))
def published_agent(request, tmp_path, monkeypatch):
    """A new agent for the vectors' domain, its algorithm and its raw public key."""
    monkeypatch.chdir(tmp_path)
    info = simple.create(
        name="dns-agent",
        password="TestP@ss123!#",
        algorithm=request.param,
        data_directory="jacs_data",
        key_directory="keys",
        config_path="jacs.config.json",
        domain=VECTORS["domain"],
    )
    yield info, request.param, raw_key(simple.get_public_key(), request.param)
    simple.reset()


def raw_key(pem, algorithm):
    body = "".join(line for line in pem.splitlines() if not line.startswith("-----"))
    return base64.b64decode(body)[-RAW_KEY_LENGTH[algorithm] :]


def test_get_dns_record_is_the_record_that_verifiers_accept(published_agent):
    info, _algorithm, key = published_agent
    value = build_record(info.agent_id, key)
    line = simple.get_dns_record(VECTORS["domain"], 600)
    assert line == f'{VECTORS["record_name"]}. 600 IN TXT "{value}"'
    # The same record as the native instructions, which the Rust tests give to the resolver.
    setup = simple.get_setup_instructions(VECTORS["domain"], 600)
    assert line == setup["dns_record_bind"]
    assert setup["dns_record_value"] == value


def test_creation_gives_the_record_name_and_the_bare_value(published_agent):
    info, _algorithm, key = published_agent
    value = build_record(info.agent_id, key)
    assert info.dns_record == f'{VECTORS["record_name"]}. 3600 IN TXT "{value}"'
    assert info.dns_record_name == VECTORS["record_name"]
    assert info.dns_record_value == value


def test_quickstart_gives_the_record_of_a_new_agent(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("JACS_PRIVATE_KEY_PASSWORD", "TestP@ss123!#")
    try:
        for options in ({}, {"config_path": "client/jacs.config.json"}):
            if options:
                (tmp_path / "client").mkdir(mode=0o700)
                client = JacsClient.quickstart(name="a", domain=VECTORS["domain"], **options)
                info = client._agent_info
                # The records of the module functions are those of the client's agent.
                simple._adopt_client_state(client)
            else:
                info = simple.quickstart(name="a", domain=VECTORS["domain"])
            assert info.dns_record == simple.get_dns_record(VECTORS["domain"])
            assert info.dns_record_name == VECTORS["record_name"]
            assert f'"{info.dns_record_value}"' == info.dns_record.split(" IN TXT ")[1]
            assert read_record(info.dns_record_value)[0] == info.agent_id
    finally:
        simple.reset()


@pytest.fixture(params=sorted(RAW_KEY_LENGTH))
def ephemeral_agent(request):
    """An agent in memory as the agent of the module, and its algorithm."""
    info = simple._adopt_client_state(JacsClient.ephemeral(request.param))
    yield info, request.param
    simple.reset()


def test_the_helpers_work_on_an_ephemeral_agent(ephemeral_agent):
    info, algorithm = ephemeral_agent
    key = raw_key(simple.get_public_key(), algorithm)
    value = build_record(info.agent_id, key)
    assert simple.get_dns_record(VECTORS["domain"]) == (
        f'{VECTORS["record_name"]}. 3600 IN TXT "{value}"'
    )
    setup = simple.get_setup_instructions(VECTORS["domain"], 600)
    assert setup["dns_record_value"] == value
    test_get_well_known_json_is_the_document_that_verifiers_accept((info, algorithm, key))


def test_a_domain_that_is_no_dns_name_is_refused(ephemeral_agent):
    for domain in ("", "https://agent.example.com", "$(id)"):
        for helper in (simple.get_dns_record, simple.get_setup_instructions):
            with pytest.raises(simple.JacsError, match="bare DNS hostname"):
                helper(domain)
    with_dot = simple.get_dns_record(VECTORS["domain"] + ".")
    assert with_dot == simple.get_dns_record(VECTORS["domain"])


def test_get_well_known_json_is_the_document_that_verifiers_accept(published_agent):
    info, algorithm, key = published_agent
    document = simple.get_well_known_json()
    signature = json.loads(simple.sign_message({"n": 1}).raw)["jacsSignature"]
    # What a resolver compares with the signature of a document.
    assert document["agentId"] == signature["agentID"] == info.agent_id
    assert document["agentVersion"] == signature["agentVersion"]
    assert document["algorithm"] == signature["signingAlgorithm"] == algorithm
    assert document["publicKeyHash"] == signature["publicKeyHash"]
    # What it compares with the DNS record.
    assert document["publicKey"] == simple.get_public_key()
    assert raw_key(document["publicKey"], algorithm) == key
    assert document["timestamp"]
