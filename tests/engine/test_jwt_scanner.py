"""Tests for JWTScanner."""

from __future__ import annotations

import base64
import json
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from isitsecure.engine.auth.protocols import AuthSession
from isitsecure.engine.constants import JWTAttackConfig
from isitsecure.engine.enums import AuthProvider, EndpointMethod
from isitsecure.engine.models import (
    DeepFinding,
    DiscoveredEndpoint,
    FindingSource,
)
from isitsecure.engine.scanners.jwt_scanner import JWTScanner
from isitsecure.engine.shared.rate_limited_client import TargetUnresponsiveError
from isitsecure.engine.scanners.protocols import DASTScannerProtocol
from isitsecure.engine.enums import FindingCategory, SeverityLevel


# --- Helpers ---


def _encode_jwt_part(data: dict) -> str:
    """Base64url encode a dict for JWT."""
    return base64.urlsafe_b64encode(
        json.dumps(data).encode()
    ).rstrip(b"=").decode()


def _make_jwt(
    header: dict | None = None,
    payload: dict | None = None,
    signature: str = "fakesig",
) -> str:
    """Create a fake JWT string for testing."""
    if header is None:
        header = {"alg": "HS256", "typ": "JWT"}
    if payload is None:
        payload = {"sub": "user123", "exp": 9999999999, "iat": 1000000000, "iss": "test"}
    return f"{_encode_jwt_part(header)}.{_encode_jwt_part(payload)}.{signature}"


def _make_auth_session(token: str | None = None) -> AuthSession:
    """Create a minimal AuthSession."""
    return AuthSession(
        user_id="user-123",
        access_token=token or _make_jwt(),
        provider=AuthProvider.SUPABASE,
    )


def _make_endpoint(
    url: str = "https://example.com/api/me",
    method: EndpointMethod = EndpointMethod.GET,
) -> DiscoveredEndpoint:
    return DiscoveredEndpoint(url=url, method=method, requires_auth=True)


def _make_response(status_code: int = 200) -> MagicMock:
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status_code
    resp.text = '{"data": "ok"}'
    return resp


class TestJWTScannerProtocolCompliance:
    """Protocol compliance tests for JWTScanner."""

    def test_implements_dast_protocol(self) -> None:
        """JWTScanner should implement DASTScannerProtocol."""
        scanner = JWTScanner()
        assert isinstance(scanner, DASTScannerProtocol)

    def test_has_scanner_name(self) -> None:
        scanner = JWTScanner()
        assert isinstance(scanner.scanner_name, str)
        assert len(scanner.scanner_name) > 0

    def test_has_scan_method(self) -> None:
        scanner = JWTScanner()
        assert hasattr(scanner, "scan")
        assert callable(scanner.scan)


class TestJWTScanner:
    """Tests for the JWTScanner."""

    # --- Basic Properties ---

    def test_scanner_name(self) -> None:
        scanner = JWTScanner()
        assert scanner.scanner_name == JWTAttackConfig.SCANNER_NAME

    def test_scan_categories(self) -> None:
        scanner = JWTScanner()
        assert FindingCategory.AUTH_WEAKNESS in scanner.scan_categories

    # --- Missing Claims ---

    def test_detects_missing_exp(self) -> None:
        """JWT without exp claim -> finding."""
        token = _make_jwt(payload={"sub": "user123", "iat": 1000000000, "iss": "test"})
        session = _make_auth_session(token)
        scanner = JWTScanner(auth_session=session)

        payload = scanner._decode_jwt_payload(token)
        findings = scanner._check_missing_claims(payload)

        exp_findings = [f for f in findings if f.title == JWTAttackConfig.TITLE_MISSING_EXP]
        assert len(exp_findings) == 1
        assert exp_findings[0].severity == SeverityLevel.HIGH
        assert exp_findings[0].confidence == JWTAttackConfig.CONFIDENCE_MISSING_EXP

    def test_detects_missing_claims(self) -> None:
        """JWT missing iat and iss -> finding."""
        token = _make_jwt(payload={"sub": "user123", "exp": 9999999999})
        session = _make_auth_session(token)
        scanner = JWTScanner(auth_session=session)

        payload = scanner._decode_jwt_payload(token)
        findings = scanner._check_missing_claims(payload)

        claim_findings = [
            f for f in findings if f.title == JWTAttackConfig.TITLE_MISSING_CLAIMS
        ]
        assert len(claim_findings) == 1
        assert "iat" in claim_findings[0].description
        assert "iss" in claim_findings[0].description

    def test_no_finding_all_claims_present(self) -> None:
        """JWT with all required claims -> no finding."""
        token = _make_jwt(
            payload={"sub": "user123", "exp": 9999999999, "iat": 1000000000, "iss": "test"}
        )
        scanner = JWTScanner(auth_session=_make_auth_session(token))

        payload = scanner._decode_jwt_payload(token)
        findings = scanner._check_missing_claims(payload)

        assert len(findings) == 0

    # --- Algorithm None Attack ---

    @pytest.mark.asyncio
    async def test_detects_alg_none_accepted(self) -> None:
        """Server accepting alg:none JWT -> CRITICAL finding."""
        token = _make_jwt()
        session = _make_auth_session(token)
        endpoint = _make_endpoint()
        scanner = JWTScanner(auth_session=session, test_endpoint=endpoint.url)

        async def get_side_effect(url, headers=None, **kw):
            # Controls (garbage, bad signature, anonymous) are rejected; the
            # real token and the alg:none forgery are accepted.
            tok = (headers or {}).get("Authorization", "").removeprefix("Bearer ")
            if tok == token or tok.endswith("."):
                return _make_response(status_code=200)
            return _make_response(status_code=401)

        with patch(
            "isitsecure.engine.scanners.jwt_scanner.RateLimitedClient"
        ) as MockClient:
            mock_client = AsyncMock()
            mock_client.get = AsyncMock(side_effect=get_side_effect)
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            MockClient.return_value = mock_client

            findings = await scanner.scan(endpoints=[endpoint])

        alg_none_findings = [
            f for f in findings if f.title == JWTAttackConfig.TITLE_ALG_NONE
        ]
        assert len(alg_none_findings) == 1
        assert alg_none_findings[0].severity == SeverityLevel.CRITICAL
        assert alg_none_findings[0].confidence == JWTAttackConfig.CONFIDENCE_ALG_NONE

    @pytest.mark.asyncio
    async def test_alg_none_rejected(self) -> None:
        """Server rejecting alg:none JWT -> no finding for alg:none."""
        token = _make_jwt()
        session = _make_auth_session(token)
        endpoint = _make_endpoint()
        scanner = JWTScanner(auth_session=session, test_endpoint=endpoint.url)

        mock_resp_401 = _make_response(status_code=401)

        with patch(
            "isitsecure.engine.scanners.jwt_scanner.RateLimitedClient"
        ) as MockClient:
            mock_client = AsyncMock()
            mock_client.get = AsyncMock(return_value=mock_resp_401)
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            MockClient.return_value = mock_client

            findings = await scanner.scan(endpoints=[endpoint])

        alg_none_findings = [
            f for f in findings if f.title == JWTAttackConfig.TITLE_ALG_NONE
        ]
        assert len(alg_none_findings) == 0

    # --- Weak Secret Attack ---

    @pytest.mark.asyncio
    async def test_detects_weak_secret(self) -> None:
        """Server accepting JWT signed with weak secret -> CRITICAL finding."""
        token = _make_jwt()
        session = _make_auth_session(token)
        endpoint = _make_endpoint()
        scanner = JWTScanner(auth_session=session, test_endpoint=endpoint.url)

        mock_resp_401 = _make_response(status_code=401)
        mock_resp_200 = _make_response(status_code=200)

        accepted = scanner._sign_hs256(
            scanner._decode_jwt_payload(token),
            JWTAttackConfig.COMMON_WEAK_SECRETS[2],
        )

        async def get_side_effect(url, headers=None, **kw):
            auth = (headers or {}).get("Authorization", "")
            if auth == f"Bearer {token}" or auth == f"Bearer {accepted}":
                return mock_resp_200
            return mock_resp_401

        with patch(
            "isitsecure.engine.scanners.jwt_scanner.RateLimitedClient"
        ) as MockClient:
            mock_client = AsyncMock()
            mock_client.get = AsyncMock(side_effect=get_side_effect)
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            MockClient.return_value = mock_client

            findings = await scanner.scan(endpoints=[endpoint])

        weak_findings = [
            f for f in findings if f.title == JWTAttackConfig.TITLE_WEAK_SECRET
        ]
        assert len(weak_findings) == 1
        assert weak_findings[0].severity == SeverityLevel.CRITICAL
        assert weak_findings[0].confidence == JWTAttackConfig.CONFIDENCE_WEAK_SECRET

    # --- Error Handling ---

    @pytest.mark.asyncio
    async def test_handles_errors(self) -> None:
        """Scanner handles HTTP errors gracefully."""
        token = _make_jwt()
        session = _make_auth_session(token)
        endpoint = _make_endpoint()
        scanner = JWTScanner(auth_session=session, test_endpoint=endpoint.url)

        with patch(
            "isitsecure.engine.scanners.jwt_scanner.RateLimitedClient"
        ) as MockClient:
            mock_client = AsyncMock()
            mock_client.get = AsyncMock(
                side_effect=httpx.ConnectError("Connection refused")
            )
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=None)
            MockClient.return_value = mock_client

            findings = await scanner.scan(endpoints=[endpoint])

        # Should still have claim-based findings (no errors for passive checks)
        # but no active test findings
        alg_none_findings = [
            f for f in findings if f.title == JWTAttackConfig.TITLE_ALG_NONE
        ]
        assert len(alg_none_findings) == 0

    @pytest.mark.asyncio
    async def test_no_auth_session_returns_empty(self) -> None:
        """No auth session -> 0 findings."""
        scanner = JWTScanner()
        findings = await scanner.scan(endpoints=[_make_endpoint()])
        assert findings == []

    @pytest.mark.asyncio
    async def test_invalid_jwt_returns_empty(self) -> None:
        """Invalid JWT string -> 0 findings."""
        session = _make_auth_session(token="not-a-jwt")
        scanner = JWTScanner(auth_session=session)
        findings = await scanner.scan(endpoints=[_make_endpoint()])
        assert findings == []


# --- Negative control / key confusion (B2 #5, #6) ---


class _FakeServer:
    """Tiny fake API: decides a response per Authorization header."""

    def __init__(self, handler, jwks=None) -> None:
        self._handler = handler
        self._jwks = jwks
        self.requests: list[str] = []

    def client(self) -> AsyncMock:
        async def get(url, headers=None, **kw):
            resp = MagicMock(spec=httpx.Response)
            if url.endswith("jwks.json"):
                if self._jwks is None:
                    resp.status_code, resp.text = 404, "nope"
                    resp.json = MagicMock(side_effect=ValueError("no"))
                else:
                    resp.status_code = 200
                    resp.text = json.dumps(self._jwks)
                    resp.json = lambda: self._jwks
                return resp
            auth = (headers or {}).get("Authorization", "")
            token = auth.removeprefix("Bearer ")
            self.requests.append(token)
            resp.status_code, resp.text = self._handler(token)
            return resp

        c = AsyncMock()
        c.get = AsyncMock(side_effect=get)
        c.__aenter__ = AsyncMock(return_value=c)
        c.__aexit__ = AsyncMock(return_value=None)
        return c


async def _run(server: _FakeServer, token: str | None = None):
    endpoint = _make_endpoint()
    scanner = JWTScanner(
        auth_session=_make_auth_session(token or _make_jwt()),
        test_endpoint=endpoint.url,
    )
    with patch("isitsecure.engine.scanners.jwt_scanner.RateLimitedClient") as M:
        M.return_value = server.client()
        return await scanner.scan(endpoints=[endpoint])


def _hs256_ok(tok: str, secret: bytes) -> bool:
    import hashlib
    import hmac

    try:
        h, p, s = tok.split(".")
        hdr = json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))
    except Exception:
        return False
    if hdr.get("alg") != "HS256":
        return False
    sig = hmac.new(secret, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(sig).rstrip(b"=").decode() == s


class TestNegativeControl:
    @pytest.mark.asyncio
    async def test_public_endpoint_ignoring_token_yields_no_forgery_findings(self) -> None:
        """Endpoint returns the same 200 for any token: no CRITICAL forgery."""
        findings = await _run(_FakeServer(lambda tok: (200, "<html>public</html>")))
        assert not [f for f in findings if f.severity == SeverityLevel.CRITICAL]

    @pytest.mark.asyncio
    async def test_real_alg_none_acceptor_still_reported(self) -> None:
        """Positive control: accepts alg=none, rejects garbage."""
        real = _make_jwt()

        def handler(tok: str):
            hdr = tok.split(".")[0]
            try:
                alg = json.loads(base64.urlsafe_b64decode(hdr + "=" * (-len(hdr) % 4))).get("alg")
            except Exception:
                return 401, "bad token"
            if alg == "none" or tok == real:
                return 200, '{"data": "ok"}'
            return 401, "bad token"

        findings = await _run(_FakeServer(handler), real)
        alg = [f for f in findings if f.title == JWTAttackConfig.TITLE_ALG_NONE]
        assert len(alg) == 1
        assert alg[0].severity == SeverityLevel.CRITICAL
        assert "control" in alg[0].evidence

    @pytest.mark.asyncio
    async def test_body_discrimination_when_control_also_2xx(self) -> None:
        """Garbage gets anonymous 200 body; forged alg=none gets the user body."""
        real = _make_jwt()

        def handler(tok: str):
            hdr = tok.split(".")[0]
            try:
                alg = json.loads(base64.urlsafe_b64decode(hdr + "=" * (-len(hdr) % 4))).get("alg")
            except Exception:
                alg = None
            if alg == "none" or tok == real:
                return 200, '{"user": "u1"}'
            return 200, '{"anonymous": true}'

        findings = await _run(_FakeServer(handler), real)
        assert JWTAttackConfig.TITLE_ALG_NONE in [f.title for f in findings]

    @pytest.mark.asyncio
    async def test_weak_secret_positive_and_suppressed(self) -> None:
        real = _make_jwt()

        def handler(tok: str):
            if tok == real or _hs256_ok(tok, b"secret"):
                return 200, '{"data": "ok"}'
            return 401, "no"

        findings = await _run(_FakeServer(handler), real)
        weak = [f for f in findings if f.title == JWTAttackConfig.TITLE_WEAK_SECRET]
        assert len(weak) == 1
        findings = await _run(_FakeServer(lambda t: (200, "same")), real)
        assert not [f for f in findings if f.title == JWTAttackConfig.TITLE_WEAK_SECRET]

    @pytest.mark.asyncio
    async def test_claim_manipulation_requires_control_rejection(self) -> None:
        token = _make_jwt(payload={"sub": "u1", "exp": 9999999999, "iat": 1, "iss": "t"})
        findings = await _run(_FakeServer(lambda t: (200, "same")), token)
        assert not [f for f in findings if f.title.startswith("JWT claim")]

        def handler(tok: str):
            if tok == token or _hs256_ok(tok, b""):
                return 200, "ok"
            return 401, "no"

        findings = await _run(_FakeServer(handler), token)
        assert [f for f in findings if f.title.startswith("JWT claim")]


def _rsa_jwk_and_pem():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    pub = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    nums = pub.public_numbers()

    def b64(i: int) -> str:
        raw = i.to_bytes((i.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return {"kty": "RSA", "kid": "k1", "n": b64(nums.n), "e": b64(nums.e)}, pem


class TestInvalidSignatureAndUnauthControls:
    @staticmethod
    def _well_formed(tok: str) -> bool:
        return len(tok.split(".")) == 3 and tok != "invalid.invalid.invalid"

    @pytest.mark.asyncio
    async def test_signature_ignoring_soft_200_not_reported(self) -> None:
        """Rejects garbage and anonymous, but any well-formed token gets 200.

        The old garbage-only control would call alg=none/weak-secret accepted;
        the invalid-signature control shows the signature is never checked
        (soft-200), so there is no proof of forgery.
        """
        real = _make_jwt()

        def handler(tok: str):
            return (200, "ok") if self._well_formed(tok) else (401, "no")

        findings = await _run(_FakeServer(handler), real)
        assert not [f for f in findings if f.severity == SeverityLevel.CRITICAL]

    @pytest.mark.asyncio
    async def test_unauthenticated_200_not_reported(self) -> None:
        """Garbage is rejected but the anonymous request is served: public route."""
        real = _make_jwt()

        def handler(tok: str):
            if tok == "invalid.invalid.invalid":
                return 401, "no"
            return 200, "same"

        findings = await _run(_FakeServer(handler), real)
        assert not [f for f in findings if f.severity == SeverityLevel.CRITICAL]

    @pytest.mark.asyncio
    async def test_real_alg_none_acceptor_beats_all_controls(self) -> None:
        real = _make_jwt()

        def handler(tok: str):
            hdr = tok.split(".")[0]
            try:
                alg = json.loads(base64.urlsafe_b64decode(hdr + "=" * (-len(hdr) % 4))).get("alg")
            except Exception:
                return 401, "bad"
            return (200, "ok") if alg == "none" or tok == real else (401, "bad")

        server = _FakeServer(handler)
        findings = await _run(server, real)
        assert [f for f in findings if f.title == JWTAttackConfig.TITLE_ALG_NONE]
        # controls were actually sent: anonymous and bad-signature variants
        assert "" in server.requests
        assert any(
            t.split(".")[0] == real.split(".")[0] and t != real and t.count(".") == 2
            for t in server.requests
        )

    @pytest.mark.asyncio
    async def test_suppressed_controls_skip_forgery_tests(self) -> None:
        """Controls not sent (target unresponsive) while a probe would land on a
        forged request: no finding, rather than a Critical with no control."""
        real = _make_jwt()

        def handler(tok: str):
            hdr = tok.split(".")[0]
            try:
                alg = json.loads(base64.urlsafe_b64decode(hdr + "=" * (-len(hdr) % 4))).get("alg")
            except Exception:
                alg = None
            if tok == real or alg == "none":
                return 200, "ok"
            raise TargetUnresponsiveError("suppressed")

        findings = await _run(_FakeServer(handler), real)
        assert not [f for f in findings if f.severity == SeverityLevel.CRITICAL]

    @pytest.mark.asyncio
    async def test_optional_auth_personalised_body_still_reported(self) -> None:
        """Optional-auth route (Juice Shop /rest/user/whoami shape): anonymous,
        garbage and bad-signature callers get 200 {"user":{}}; the real token
        gets the personalised body. alg=none accepted -> same personalised body."""
        real = _make_jwt()

        def handler(tok: str):
            hdr = tok.split(".")[0]
            try:
                alg = json.loads(base64.urlsafe_b64decode(hdr + "=" * (-len(hdr) % 4))).get("alg")
            except Exception:
                alg = None
            if tok == real or alg == "none":
                return 200, '{"user": {"id": 1, "email": "a@b.c"}}'
            return 200, '{"user": {}}'

        findings = await _run(_FakeServer(handler), real)
        assert [f for f in findings if f.title == JWTAttackConfig.TITLE_ALG_NONE]

    @pytest.mark.asyncio
    async def test_optional_auth_route_not_accepting_alg_none_not_reported(self) -> None:
        """Same whoami shape, but the server looks tokens up (never accepts
        alg=none): forged gets the anonymous body -> no finding."""
        real = _make_jwt()

        def handler(tok: str):
            if tok == real:
                return 200, '{"user": {"id": 1, "email": "a@b.c"}}'
            return 200, '{"user": {}}'

        findings = await _run(_FakeServer(handler), real)
        assert not [f for f in findings if f.severity == SeverityLevel.CRITICAL]

    def test_bad_signature_token_keeps_header_and_payload(self) -> None:
        real = _make_jwt()
        bad = JWTScanner._bad_signature_token(real)
        assert bad != real
        assert bad.split(".")[:2] == real.split(".")[:2]
        assert JWTScanner._bad_signature_token("notajwt") == JWTScanner.CONTROL_TOKEN


class TestKeyConfusion:
    @pytest.mark.asyncio
    async def test_pem_confusable_server_is_found(self) -> None:
        jwk, pem = _rsa_jwk_and_pem()
        real = _make_jwt(header={"alg": "RS256", "typ": "JWT"})

        def handler(tok: str):
            if tok == real or _hs256_ok(tok, pem):
                return 200, '{"data": "ok"}'
            return 401, "no"

        findings = await _run(_FakeServer(handler, {"keys": [jwk]}), real)
        kc = [f for f in findings if f.title == JWTAttackConfig.TITLE_KEY_CONFUSION]
        assert len(kc) == 1
        assert kc[0].severity == SeverityLevel.CRITICAL

    @pytest.mark.asyncio
    async def test_non_confusable_server_not_reported(self) -> None:
        jwk, _ = _rsa_jwk_and_pem()
        real = _make_jwt(header={"alg": "RS256", "typ": "JWT"})
        server = _FakeServer(lambda t: (200, "ok") if t == real else (401, "no"), {"keys": [jwk]})
        titles = [f.title for f in await _run(server, real)]
        assert JWTAttackConfig.TITLE_KEY_CONFUSION not in titles
        assert JWTAttackConfig.TITLE_JWKS_EXPOSED in titles

    @pytest.mark.asyncio
    async def test_token_ignoring_server_not_reported_as_confusion(self) -> None:
        jwk, _ = _rsa_jwk_and_pem()
        server = _FakeServer(lambda t: (200, "same"), {"keys": [jwk]})
        titles = [f.title for f in await _run(server)]
        assert JWTAttackConfig.TITLE_KEY_CONFUSION not in titles

    def test_candidates_include_pem_and_skip_ec(self) -> None:
        jwk, pem = _rsa_jwk_and_pem()
        scanner = JWTScanner()
        assert pem in scanner._extract_public_key_candidates(jwk)
        assert scanner._extract_public_key_candidates({"kty": "EC", "x": "a", "y": "b"}) == []

    @pytest.mark.asyncio
    async def test_html_200_jwks_path_not_reported_as_jwks(self) -> None:
        server = _FakeServer(lambda t: (200, "<html></html>"))

        def client():
            c = AsyncMock()

            async def get(url, headers=None, **kw):
                r = MagicMock(spec=httpx.Response)
                r.status_code = 200
                r.text = "<html></html>"
                r.json = MagicMock(side_effect=ValueError("not json"))
                return r

            c.get = AsyncMock(side_effect=get)
            c.__aenter__ = AsyncMock(return_value=c)
            c.__aexit__ = AsyncMock(return_value=None)
            return c

        server.client = client
        findings = await _run(server)
        assert JWTAttackConfig.TITLE_JWKS_EXPOSED not in [f.title for f in findings]


# --- #295: the token may travel in a header other than Authorization ---

from isitsecure.engine.scanners.jwt_scanner import TokenCarrier, token_carriers  # noqa: E402

CUSTOM = "x-session-auth"
URL = "https://example.com/api/me"


class _HeaderServer:
    """Fake API that sees the whole header dict; ``handler(headers) -> (status, text)``."""

    def __init__(self, handler, jwks=None) -> None:
        self._handler, self._jwks = handler, jwks
        self.seen: list[dict] = []

    def client(self) -> AsyncMock:
        async def get(url, headers=None, **kw):
            resp = MagicMock(spec=httpx.Response)
            if url.endswith("jwks.json"):
                resp.status_code = 200 if self._jwks else 404
                resp.text = json.dumps(self._jwks or {})
                resp.json = (lambda: self._jwks) if self._jwks else MagicMock(
                    side_effect=ValueError("no"))
                return resp
            self.seen.append(dict(headers or {}))
            resp.status_code, resp.text = self._handler(dict(headers or {}))
            return resp

        c = AsyncMock()
        c.get = AsyncMock(side_effect=get)
        c.__aenter__ = AsyncMock(return_value=c)
        c.__aexit__ = AsyncMock(return_value=None)
        return c


def _session(headers: dict, token: str | None = None) -> AuthSession:
    return AuthSession(
        user_id="user-123", access_token=token if token is not None else _make_jwt(),
        headers=headers, provider=AuthProvider.BROWSER,
    )


async def _scan_with(server: _HeaderServer, session: AuthSession):
    scanner = JWTScanner(auth_session=session, test_endpoint=URL)
    with patch("isitsecure.engine.scanners.jwt_scanner.RateLimitedClient") as M:
        M.return_value = server.client()
        return await scanner.scan(endpoints=[_make_endpoint(URL)])


def _alg(token: str) -> str | None:
    try:
        head = token.split(".")[0]
        return json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))).get("alg")
    except Exception:  # noqa: BLE001
        return None


def _reads(header: str, real: str, *, accept_none: bool):
    """A backend that authenticates ONLY from ``header`` and ignores every other header."""
    def handler(headers: dict):
        token = headers.get(header, "").removeprefix("Bearer ")
        if token == real or (accept_none and _alg(token) == "none"):
            return 200, '{"user": "me"}'
        return 401, '{"error": "unauthorized"}'
    return handler


def _critical(findings):
    return [f for f in findings if f.severity == SeverityLevel.CRITICAL]


def _not_assessed(findings):
    return [f for f in findings if f.title == JWTAttackConfig.TITLE_NOT_ASSESSED]


class TestTokenCarriers:
    def test_authorization_bearer_session_is_one_default_carrier(self) -> None:
        token = _make_jwt()
        (carrier,) = token_carriers(_session({}, token))
        assert carrier == TokenCarrier("Authorization", "Bearer ", token)
        (same,) = token_carriers(_session({"Authorization": f"Bearer {token}"}, token))
        assert same == carrier

    def test_found_by_value_with_or_without_a_scheme_and_never_in_cookies(self) -> None:
        token, other = _make_jwt(), _make_jwt(payload={"sub": "other"})
        session = _session(
            {"X-Other": f"bearer {other}", CUSTOM: token, "Cookie": f"sid={token}",
             "apikey": "pk_123", "X-Trace": "a.b.c"},
            token,
        )
        carriers = token_carriers(session)
        assert [(c.header, c.prefix) for c in carriers] == [(CUSTOM, ""), ("X-Other", "bearer ")]
        assert carriers[0].token == token                      # the session's own token first

    def test_unsigned_session_token_is_a_carrier(self) -> None:
        unsigned = ".".join(_make_jwt(header={"alg": "none"}).split(".")[:2]) + "."
        (carrier,) = token_carriers(_session({CUSTOM: unsigned}, unsigned))
        assert (carrier.header, carrier.token) == (CUSTOM, unsigned)

    def test_bounded_and_empty_without_a_jwt(self) -> None:
        many = {f"x-h{i}": _make_jwt(payload={"sub": str(i)}) for i in range(6)}
        assert len(token_carriers(_session(many))) == JWTAttackConfig.MAX_TOKEN_CARRIERS
        assert token_carriers(None) == []
        assert token_carriers(_session({"Cookie": "sid=1"}, "")) == []
        assert token_carriers(_session({}, "opaque-token")) == []


class TestTokenInANonAuthorizationHeader:
    @pytest.mark.asyncio
    async def test_alg_none_is_found_in_the_header_the_backend_reads(self) -> None:
        token = _make_jwt()
        server = _HeaderServer(_reads(CUSTOM, token, accept_none=True))
        findings = await _scan_with(server, _session({CUSTOM: token}, token))
        (finding,) = [f for f in findings if f.title == JWTAttackConfig.TITLE_ALG_NONE]
        assert finding.severity == SeverityLevel.CRITICAL
        assert CUSTOM in finding.technical_detail and CUSTOM in finding.evidence
        assert not _not_assessed(findings)
        assert all("Authorization" not in h for h in server.seen)   # never the wrong header
        assert any(CUSTOM not in h for h in server.seen)            # the no-token control

    @pytest.mark.asyncio
    async def test_sound_backend_reading_a_custom_header_is_clean(self) -> None:
        token = _make_jwt()
        server = _HeaderServer(_reads(CUSTOM, token, accept_none=False))
        findings = await _scan_with(server, _session({CUSTOM: token}, token))
        assert not _critical(findings) and not _not_assessed(findings)

    @pytest.mark.asyncio
    async def test_second_carrier_is_tested_when_the_first_is_ignored(self) -> None:
        """Two JWTs in the session: the backend ignores Authorization and reads the other."""
        login, real = _make_jwt(payload={"sub": "u", "exp": 9}), _make_jwt()
        server = _HeaderServer(_reads(CUSTOM, real, accept_none=True))
        session = _session({"Authorization": f"Bearer {login}", CUSTOM: real}, login)
        findings = await _scan_with(server, session)
        (finding,) = [f for f in findings if f.title == JWTAttackConfig.TITLE_ALG_NONE]
        assert CUSTOM in finding.technical_detail
        assert not _not_assessed(findings)

    @pytest.mark.asyncio
    async def test_other_session_headers_are_sent_on_every_request(self) -> None:
        token = _make_jwt()

        def handler(headers: dict):                     # needs the apikey AND the token
            if headers.get("apikey") != "pk_123":
                return 403, "no apikey"
            return _reads("Authorization", token, accept_none=True)(headers)

        session = _session(
            {"Authorization": f"Bearer {token}", "apikey": "pk_123", "Cookie": "sid=1"}, token,
        )
        server = _HeaderServer(handler)
        findings = await _scan_with(server, session)
        assert [f.title for f in _critical(findings)] == [JWTAttackConfig.TITLE_ALG_NONE]
        assert all(h.get("apikey") == "pk_123" and h.get("Cookie") == "sid=1" for h in server.seen)
        assert "Authorization" not in _critical(findings)[0].technical_detail.split("\n")[-1]

    @pytest.mark.asyncio
    async def test_plain_bearer_session_sends_only_authorization_as_before(self) -> None:
        token = _make_jwt()
        server = _HeaderServer(_reads("Authorization", token, accept_none=False))
        await _scan_with(server, _session({}, token))
        assert all(set(h) <= {"Authorization"} for h in server.seen)
        assert {} in server.seen                         # the unauthenticated control

    @pytest.mark.asyncio
    async def test_jwks_exposure_is_reported_once_for_several_carriers(self) -> None:
        jwk, _ = _rsa_jwk_and_pem()
        a, b = _make_jwt(), _make_jwt(payload={"sub": "b"})
        server = _HeaderServer(_reads(CUSTOM, b, accept_none=False), jwks={"keys": [jwk]})
        findings = await _scan_with(
            server, _session({"Authorization": f"Bearer {a}", CUSTOM: b}, a))
        assert [f.title for f in findings].count(JWTAttackConfig.TITLE_JWKS_EXPOSED) == 1


class TestForgeryTestsNotAssessed:
    @pytest.mark.asyncio
    async def test_backend_ignoring_the_tested_header_is_reported_not_silent(self) -> None:
        """#295: the token is sent in Authorization but the backend reads another header."""
        token = _make_jwt()
        server = _HeaderServer(_reads(CUSTOM, token, accept_none=True))   # never sees CUSTOM
        findings = await _scan_with(server, _session({}, token))
        assert not _critical(findings)
        (info,) = _not_assessed(findings)
        assert info.severity == SeverityLevel.INFO and info.endpoint_url == URL
        assert JWTAttackConfig.REASON_TOKEN_REJECTED.format(status=401) in info.technical_detail

    @pytest.mark.asyncio
    async def test_public_endpoint_is_reported_as_not_assessed(self) -> None:
        server = _HeaderServer(lambda headers: (200, "<html>app</html>"))
        findings = await _scan_with(server, _session({}, _make_jwt()))
        assert not _critical(findings)
        (info,) = _not_assessed(findings)
        assert JWTAttackConfig.REASON_TOKEN_IGNORED in info.technical_detail
        assert "Authorization" in info.evidence

    @pytest.mark.asyncio
    async def test_reasons_and_header_note_survive_export_redaction(self) -> None:
        """A "Header: text" line is masked by the report redactor; the wording must not be."""
        from isitsecure.engine.shared.redaction import redact_text

        token = _make_jwt()
        (info,) = _not_assessed(await _scan_with(
            _HeaderServer(lambda h: (200, "same")),
            _session({"Authorization": f"Bearer {token}", CUSTOM: token}, token),
        ))
        assert redact_text(info.technical_detail) == info.technical_detail
        assert redact_text(info.evidence) == info.evidence
        assert JWTAttackConfig.REASON_TOKEN_IGNORED in info.evidence
        server = _HeaderServer(_reads(CUSTOM, token, accept_none=True))
        (found,) = _critical(await _scan_with(server, _session({CUSTOM: token}, token)))
        assert CUSTOM in redact_text(found.technical_detail)
        assert CUSTOM in redact_text(found.evidence)

    @pytest.mark.asyncio
    async def test_every_carrier_must_fail_before_it_is_reported(self) -> None:
        a, b = _make_jwt(), _make_jwt(payload={"sub": "b"})
        session = _session({"Authorization": f"Bearer {a}", CUSTOM: b}, a)
        ignored = await _scan_with(_HeaderServer(lambda h: (200, "same")), session)
        (info,) = _not_assessed(ignored)
        assert "Authorization" in info.technical_detail and CUSTOM in info.technical_detail
        sound = await _scan_with(_HeaderServer(_reads(CUSTOM, b, accept_none=False)), session)
        assert not _not_assessed(sound)                  # one carrier mattered: assessed

    @pytest.mark.asyncio
    async def test_failed_control_requests_are_reported_not_assessed(self) -> None:
        def boom(headers: dict):
            raise httpx.ConnectError("down")

        findings = await _scan_with(_HeaderServer(boom), _session({}, _make_jwt()))
        (info,) = _not_assessed(findings)
        assert JWTAttackConfig.REASON_NO_BASELINE in info.technical_detail

    @pytest.mark.asyncio
    async def test_optional_auth_endpoint_with_a_personalised_body_is_assessed(self) -> None:
        token = _make_jwt()

        def handler(headers: dict):
            mine = headers.get("Authorization") == f"Bearer {token}"
            return 200, '{"user": "me"}' if mine else '{"user": null}'

        findings = await _scan_with(_HeaderServer(handler), _session({}, token))
        assert not _critical(findings) and not _not_assessed(findings)
