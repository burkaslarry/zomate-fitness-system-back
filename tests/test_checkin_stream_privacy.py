"""[F003][S001] Legacy public check-in streams fail closed without disclosing any event."""
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from app.main import app


def test_public_checkin_stream_is_closed():
    """[F003][S001] No anonymous socket is ever accepted into the broadcast manager."""
    with pytest.raises(WebSocketDisconnect) as error:
        with TestClient(app).websocket_connect("/ws/checkins"):
            pytest.fail("Public attendance stream accepted a connection")
    assert error.value.code == 1008
