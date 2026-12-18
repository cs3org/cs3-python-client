"""
test_auth.py

Tests that the Auth class reports a gateway it cannot reach as UnavailableException.
"""

import grpc
import pytest
from unittest.mock import Mock

from cs3client.exceptions import UnavailableException, UnknownException
from .fixtures import (  # noqa: F401 (they are used, the framework is not detecting it)
    mock_config,
    mock_logger,
    cs3_client_insecure,
    auth_instance,
)


class RpcError(grpc.RpcError):
    """A gRPC error as the channel raises it, for a call that got no answer."""

    def __init__(self, code):
        self._code = code

    def code(self):
        return self._code

    def details(self):
        return "failed to connect to all addresses"


@pytest.mark.parametrize("grpc_code", [grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.DEADLINE_EXCEEDED])
def test_get_token_unavailable(auth_instance, grpc_code):  # noqa: F811 (not a redefinition)
    auth_instance._gateway = Mock()
    auth_instance._gateway.Authenticate.side_effect = RpcError(grpc_code)

    with pytest.raises(UnavailableException, match="failed to connect") as excinfo:
        auth_instance.get_token()
    assert isinstance(excinfo.value, UnknownException)


def test_get_token_other_grpc_error_is_unchanged(auth_instance):  # noqa: F811 (not a redefinition)
    auth_instance._gateway = Mock()
    error = RpcError(grpc.StatusCode.INTERNAL)
    auth_instance._gateway.Authenticate.side_effect = error

    with pytest.raises(grpc.RpcError) as excinfo:
        auth_instance.get_token()
    assert excinfo.value is error
