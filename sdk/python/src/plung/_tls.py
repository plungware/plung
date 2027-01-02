"""TLS 1.3 to the daemon, with certificates on both sides.

This is the only file that uses cryptography, and only for the connection. Which
values are encrypted in the database is still a matter of the daemon alone.
"""

from __future__ import annotations

import os
import socket
import ssl
from typing import NoReturn

from ._errors import OperationalError
from ._links import Target
from ._token import check_private_file, check_trusted_file


class _Socket(ssl.SSLSocket):
    def recv(self, buflen: int = 1024, flags: int = 0) -> bytes:
        try:
            return super().recv(buflen, flags)
        except ssl.SSLWantReadError:  # the same as for a plain socket
            raise BlockingIOError from None


def _refuse_password() -> NoReturn:
    # Without this, OpenSSL would ask for it on the terminal.
    raise OperationalError("the TLS key has a password, which plung does not support")


def make_context(target: Target) -> ssl.SSLContext:
    """Read the files. The authorities that the system trusts are not used."""
    ca_file, cert_file, key_file = (
        os.fspath(path or "") for path in (target.ca_file, target.cert_file, target.key_file)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # which checks the server
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.sslsocket_class = _Socket
    try:
        check_private_file(key_file)
        check_trusted_file(cert_file)
        check_trusted_file(ca_file)
        context.load_verify_locations(cafile=ca_file)
        context.load_cert_chain(cert_file, key_file, password=_refuse_password)
    except ssl.SSLError as error:
        raise OperationalError(
            "a TLS file is not in PEM format, or the key is not the one of the certificate"
        ) from error
    except OSError as error:
        raise OperationalError("a TLS file cannot be opened or read") from error
    return context


def shake_hands(
    context: ssl.SSLContext, connected: socket.socket, name: str, timeout: float
) -> ssl.SSLSocket:
    """Takes the connected socket over. Afterwards it is certain who the server is,
    but not yet whether it accepts this client: an answer says that."""
    try:
        connected.settimeout(timeout)
        return context.wrap_socket(connected, server_hostname=name)
    except ssl.SSLCertVerificationError as error:
        connected.close()
        raise OperationalError(
            "the certificate of the server is not accepted: "
            f"{error.verify_message.rstrip('.')}. The token was not sent"
        ) from error
    except TimeoutError:
        connected.close()
        raise
    except OSError as error:
        connected.close()
        raise OperationalError(
            "no TLS connection could be made; does the daemon listen with TLS here?"
        ) from error
    except BaseException:
        connected.close()
        raise
