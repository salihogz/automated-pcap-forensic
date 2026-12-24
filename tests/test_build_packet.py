# tests/test_build_packet.py
"""Hızlı kurucu, dondurulmuş sınıfın kendi kurucusundan ayırt edilememeli."""
import pickle
from dataclasses import FrozenInstanceError, fields

import pytest

from modules.models import PacketInfo, build_packet

VALUES = tuple(f"{index}:{field.name}" for index, field in enumerate(fields(PacketInfo)))


def test_same_object_as_the_regular_constructor():
    fast, regular = build_packet(*VALUES), PacketInfo(*VALUES)
    assert type(fast) is PacketInfo
    assert fast == regular and hash(fast) == hash(regular) and repr(fast) == repr(regular)
    assert fast.to_dict() == regular.to_dict() == {f.name: v for f, v in zip(fields(PacketInfo), VALUES, strict=True)}
    assert pickle.loads(pickle.dumps(fast)) == regular


def test_missing_trailing_fields_get_the_same_defaults():
    required = VALUES[:12]
    assert build_packet(*required) == PacketInfo(*required)


def test_evidence_stays_immutable():
    packet = build_packet(*VALUES)
    with pytest.raises(FrozenInstanceError):
        packet.src_ip = "203.0.113.1"
    with pytest.raises(FrozenInstanceError):
        del packet.src_ip


def test_wrong_number_of_fields_is_an_error():
    with pytest.raises(TypeError):
        build_packet(*VALUES, "fazla")
