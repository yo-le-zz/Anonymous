"""Fuzzing : tout ce qui vient d'un pair ou du réseau, avec des données aléatoires.

Plus long : HYPOTHESIS_PROFILE=long uv run pytest tests/test_fuzz.py
"""

import os

from fastapi.testclient import TestClient
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from anonymous.client import crypto, framing, protocol, text, view

settings.register_profile("long", max_examples=20_000, deadline=None)
settings.register_profile("quick", max_examples=150, deadline=None)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "quick"))

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=20), inner, max_size=6),
    max_leaves=20,
)


def _only(call, *allowed):
    """Une entrée hostile est refusée proprement, jamais par une autre erreur."""
    try:
        call()
    except allowed:
        pass


@given(st.binary(max_size=500) | json_values.map(lambda v: __import__("json").dumps(v).encode()))
def test_payload_decoders(data):
    for payload in (protocol.TextPayload, protocol.ReactionPayload, protocol.FileMetadataPayload):
        _only(lambda: payload.decode(data), KeyError, ValueError)


@given(json_values)
def test_envelope_parser(data):
    _only(lambda: crypto.Envelope.from_dict(data), KeyError, TypeError, ValueError, OverflowError)


@given(st.text(max_size=200))
def test_invites_codes_and_display(value):
    _only(lambda: crypto.Room.from_invite("anon2:" + value), ValueError)
    _only(lambda: crypto.parse_exchange_code("anonx2:" + value), ValueError)
    name = text.safe_filename(value)
    assert name and "/" not in name and "\\" not in name and name not in (".", "..")
    assert "\x1b" not in text.clean(value)


@given(st.text(max_size=200), st.integers(-5, 80), st.integers(-5, 80))
def test_wrap_terminates_and_loses_nothing(value, first, following):
    assert "".join(view.wrap(value, first, following)).replace(" ", "") == value.replace(" ", "")


@given(st.lists(st.binary(max_size=64), max_size=8))
def test_unframe(chunks):
    _only(lambda: list(framing.unframe_stream(chunks, max_frame=128)), ValueError)


@settings(suppress_health_check=[HealthCheck.too_slow])
@given(
    st.sampled_from(["/messages", "/session", "/rooms", "/uploads", "/auth/login", "/admin/claim"]),
    json_values,
)
def test_server_never_crashes(path, body):
    from anonymous.server.app import app

    response = TestClient(app, raise_server_exceptions=True).post(
        path, content=__import__("json").dumps(body), headers={"content-type": "application/json"}
    )
    assert response.status_code < 500 or response.status_code in (503, 507)
