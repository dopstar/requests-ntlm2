"""Requests response hooks for the NTLM challenge-response exchange."""

import io
from typing import Any, BinaryIO, Dict, Optional, Tuple, cast
from urllib.parse import urlparse

from ntlm_auth.session_security import SessionSecurity
from requests import PreparedRequest, Response
from requests.auth import AuthBase

from ._channel_binding import get_cbt_data
from .constants import NtlmCompatibility
from .dance import HttpNtlmContext, get_ntlm_credentials


def get_auth_type_from_header(header: str) -> Optional[str]:
    """
    Given a WWW-Authenticate or Proxy-Authenticate header, returns the
    authentication type to use. We prefer NTLM over Negotiate if the server
    supports it.
    """
    if "ntlm" in header.lower():
        return "NTLM"
    elif "negotiate" in header.lower():
        return "Negotiate"
    return None


class HttpNtlmAuth(AuthBase):
    """
    HTTP NTLM Authentication Handler for Requests.
    """

    def __init__(
        self,
        username: str,
        password: str,
        send_cbt: bool = True,
        ntlm_compatibility: int = NtlmCompatibility.NTLMv2_DEFAULT,
        ntlm_strict_mode: bool = False,
    ) -> None:
        """Create an authentication handler for NTLM over HTTP.

        :param str username: Username in 'domain\\username' format
        :param str password: Password
        :param bool send_cbt: Will send the channel bindings over a
                              HTTPS channel (Default: True)
        :param ntlm_compatibility: The Lan Manager Compatibility Level to use with the auth message
        :param ntlm_strict_mode: If False, attempt to repair malformed target info in Type 2 NTLM
                                challenge messages.
        """

        self.username, self.password, self.domain = get_ntlm_credentials(username, password)

        if self.domain:
            self.domain = self.domain.upper()
        self.password = password
        self.send_cbt = send_cbt
        self.ntlm_compatibility = ntlm_compatibility
        self.ntlm_strict_mode = ntlm_strict_mode

        # This exposes the encrypt/decrypt methods used to encrypt and decrypt
        # messages sent after ntlm authentication. These methods are utilised
        # by libraries that call requests_ntlm to encrypt and decrypt the
        # messages sent after authentication
        self.session_security: Optional[SessionSecurity] = None
        # Origin of the request this handler was attached to. Redirects copy
        # the response hook without re-running __call__, so this binding is
        # what stops a cross-host redirect from harvesting an NTLM response
        # computed for an attacker-chosen challenge.
        self._bound_origin: Optional[Tuple[str, str]] = None

    def retry_using_http_ntlm_auth(
        self,
        auth_header_field: str,
        auth_header: str,
        response: Response,
        auth_type: str,
        kwargs: Dict[str, Any],
    ) -> Response:
        """Send the negotiate and authenticate requests and retain both intermediate responses."""
        # Get the certificate of the server if using HTTPS for CBT
        cbt_data = None
        if self.send_cbt:
            cbt_data = get_cbt_data(response)

        # Attempt to authenticate using HTTP NTLM challenge/response
        if auth_header in response.request.headers:
            return response

        content_length = int(
            response.request.headers.get("Content-Length", "0"), base=10
        )
        body = response.request.body
        if hasattr(body, "seek"):
            seek = cast(BinaryIO, body).seek
            if content_length > 0:
                try:
                    seek(-content_length, 1)
                except (io.UnsupportedOperation, OSError, ValueError):
                    seek(0, 0)
            else:
                seek(0, 0)

        # Consume content and release the original connection
        # to allow our new request to reuse the same one.
        _ = response.content
        response.raw.release_conn()
        request = response.request.copy()

        ntlm_context = HttpNtlmContext(
            self.username,
            self.password,
            domain=self.domain,
            auth_type=auth_type,
            cbt_data=cbt_data,
            ntlm_compatibility=self.ntlm_compatibility,
            ntlm_strict_mode=self.ntlm_strict_mode
        )
        request.headers[auth_header] = ntlm_context.get_negotiate_header()

        # A streaming response breaks authentication.
        # This can be fixed by not streaming this request, which is safe
        # because the returned response3 will still have stream=True set if
        # specified in args. In addition, we expect this request to give us a
        # challenge and not the real content, so the content will be short
        # anyway.
        args_nostream = dict(kwargs, stream=False)
        response2 = response.connection.send(request, **args_nostream)

        # needed to make NTLM auth compatible with requests-2.3.0

        # Consume content and release the original connection
        # to allow our new request to reuse the same one.
        _ = response2.content
        response2.raw.release_conn()
        request = response2.request.copy()

        # this is important for some web applications that store
        # authentication-related info in cookies (it took a long time to
        # figure out)
        cookie = response2.headers.get("set-cookie")
        if cookie:
            request.headers["Cookie"] = cookie

        # get the challenge
        ntlm_context.set_challenge_from_header(response2.headers[auth_header_field])

        # build response
        # Get the response based on the challenge message
        request.headers[auth_header] = ntlm_context.get_authenticate_header()
        response3 = response2.connection.send(request, **kwargs)

        # Update the history.
        response3.history.append(response)
        response3.history.append(response2)

        # Get the session_security object created by ntlm-auth for signing and
        # sealing of messages
        self.session_security = ntlm_context.session_security

        return response3

    def _challenge_is_for_bound_origin(self, r: Response) -> bool:
        if self._bound_origin is None:
            return True
        bound_scheme, bound_host = self._bound_origin
        parsed = urlparse(r.url or "")
        if (parsed.hostname or "").lower() != bound_host:
            return False
        # Never answer a challenge after an https to http downgrade.
        return not (bound_scheme == "https" and parsed.scheme == "http")

    def response_hook(self, r: Response, **kwargs: Any) -> Response:
        """The actual hook handler."""
        if not self._challenge_is_for_bound_origin(r):
            return r
        if r.status_code == 401:
            # Handle server auth.
            www_authenticate = r.headers.get("www-authenticate", "")
            auth_type = get_auth_type_from_header(www_authenticate)

            if auth_type is not None:
                return self.retry_using_http_ntlm_auth(
                    "www-authenticate", "Authorization", r, auth_type, kwargs
                )
        elif r.status_code == 407:
            # If we didn't have server auth, do proxy auth.
            proxy_authenticate = r.headers.get("proxy-authenticate", "")
            auth_type = get_auth_type_from_header(proxy_authenticate)
            if auth_type is not None:
                return self.retry_using_http_ntlm_auth(
                    "proxy-authenticate", "Proxy-Authorization", r, auth_type, kwargs
                )

        return r

    def __call__(self, r: PreparedRequest) -> PreparedRequest:
        # we must keep the connection because NTLM authenticates the
        # connection, not single requests
        r.headers["Connection"] = "Keep-Alive"
        parsed = urlparse(r.url or "")
        self._bound_origin = (parsed.scheme.lower(), (parsed.hostname or "").lower())

        r.register_hook("response", self.response_hook)
        return r

    def extract_username_and_password(self) -> Tuple[str, str]:
        """Return the username and password, restoring the domain prefix when present."""
        if self.domain:
            return f"{self.domain}\\{self.username}", self.password
        return self.username, self.password
