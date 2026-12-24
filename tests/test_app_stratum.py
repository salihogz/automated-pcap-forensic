# tests/test_app_stratum.py
"""Stratum okuyucusu: yöntem tanınır, cüzdan ve parola saklanmaz."""
import pytest

from modules.app_layer.stratum import StratumMessage, read_stratum


@pytest.mark.parametrize(("payload", "method", "from_miner"), [
    (b'{"id": 1, "method": "mining.subscribe", "params": []}\n', "mining.subscribe", True),
    (b'{"worker": "eth1", "params": ["0xab", "x"], "id": 2, "method": "eth_submitLogin"}\n', "eth_submitLogin", True),
    (b'{"id":null,"method":"mining.notify","params":["bf"]}\n', "mining.notify", False),
    (b'{"method":"login","params":{"login":"4Abc","pass":"x","agent":"XMRig/6"}}\n', "login", True),
    (b'{"jsonrpc":"2.0","method":"job","params":{"blob":"07","job_id":"1"}}\n', "job", False),
])
def test_known_methods(payload, method, from_miner):
    assert read_stratum(payload) == StratumMessage(method, from_miner)


@pytest.mark.parametrize("payload", [
    b"", b"{", b'{"jsonrpc":"2.0","id":2,"result":true}\n', b'{"method":"login","params":{"user":"ali"}}',
    b'{"method":"job","params":{}}', b'{"method":"eth_getBalance"}', b'GET /?"method":"mining.submit" HTTP/1.1',
    b'{"x":"' + b"a" * 2000 + b'","method":"mining.submit"}',
])
def test_other_payloads_are_ignored(payload):
    assert read_stratum(payload) is None
