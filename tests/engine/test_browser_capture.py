"""Tests for robust browser-login capture: JWT-shape detection, nested-blob extraction, wire
sniffing, structural submit, login-page discovery, cookie-only sessions and storage_state.

Pure-logic tests use fakes; ``TestBrowserAuthLive`` drives real headless Chromium against a
localhost static fixture (skipped when Chromium is unavailable). No third-party network.
"""

from __future__ import annotations

import base64
import json
import logging
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from isitsecure.engine.auth.browser_auth import BrowserAuthProvider
from isitsecure.engine.auth.browser_login_helper import (
    BrowserCaptureConfig,
    BrowserLoginHelper,
    find_jwt_deep,
)
from isitsecure.engine.auth.protocols import AuthCredentials
from isitsecure.engine.constants import BrowserLoginConfig
from isitsecure.engine.enums import AuthProvider
from isitsecure.engine.shared.jwt_utils import looks_like_jwt


def _b64(obj: object, pad: bool = False) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(obj).encode()).decode()
    return raw if pad else raw.rstrip("=")


def make_jwt(payload: dict | None = None, pad: bool = False) -> str:
    return ".".join([
        _b64({"alg": "HS256", "typ": "JWT"}, pad),
        _b64(payload or {"sub": "user-1", "role": "user"}, pad),
        "c2lnbmF0dXJl",
    ])


JWT = make_jwt()
JWT2 = make_jwt({"sub": "user-1", "tenantId": "acct-9", "exp": 9999999999})


class TestLooksLikeJwt:
    def test_valid_jwt(self):
        assert looks_like_jwt(JWT)

    def test_padded_segments_accepted(self):
        assert looks_like_jwt(make_jwt(pad=True))

    def test_unpadded_payload_with_odd_length_accepted(self):
        assert looks_like_jwt(make_jwt({"sub": "a"}))

    def test_unsigned_alg_none_token_with_empty_signature_accepted(self):
        unsigned = ".".join(make_jwt({"tenantId": "a1"}).split(".")[:2]) + "."
        assert looks_like_jwt(unsigned)

    @pytest.mark.parametrize("value", [
        "", "abc", "a.b", "a.b.c.d", "1.2.3", "example.com.au", "v1.2.3",
        "not.a.jwt", "eyJ.eyJ.sig", "a.b.", "example.com.", "..", ".x.y", "eyJ.eyJ.",
        f"{_b64({'alg': 'none'})}..",
    ])
    def test_non_jwt_dotted_strings_rejected(self, value):
        assert not looks_like_jwt(value)

    def test_non_string_rejected(self):
        assert not looks_like_jwt(None)
        assert not looks_like_jwt(123)
        assert not looks_like_jwt(["a", "b", "c"])

    def test_segments_that_decode_to_non_objects_rejected(self):
        bad = f"{_b64([1, 2])}.{_b64('str')}.sig"
        assert not looks_like_jwt(bad)

    def test_empty_json_objects_rejected(self):
        assert not looks_like_jwt(f"{_b64({})}.{_b64({})}.sig")


class TestFindJwtDeep:
    def test_bare_jwt(self):
        assert find_jwt_deep(JWT) == JWT

    def test_quoted_jwt(self):
        assert find_jwt_deep(f'"{JWT}"') == JWT

    def test_nested_dict_json(self):
        assert find_jwt_deep(json.dumps({"a": {"b": [{"c": JWT}]}})) == JWT

    def test_double_serialized_redux_persist(self):
        inner = json.dumps({"userReducer": json.dumps({"token": JWT, "name": "x"})})
        outer = json.dumps({"reducers": inner, "_persist": json.dumps({"version": -1})})
        assert find_jwt_deep(outer) == JWT

    def test_prefers_access_over_refresh_and_id(self):
        refresh, ident = make_jwt({"sub": "r"}), make_jwt({"sub": "i"})
        blob = json.dumps({
            "refresh_token": refresh, "id_token": ident, "access_token": JWT,
        })
        assert find_jwt_deep(blob) == JWT

    def test_none_for_non_jwt_values(self):
        assert find_jwt_deep(json.dumps({"theme": "dark", "v": "1.2.3"})) is None
        assert find_jwt_deep("plain") is None
        assert find_jwt_deep(None) is None

    def test_depth_bound_prevents_runaway(self):
        node: object = JWT
        for _ in range(BrowserCaptureConfig.MAX_JWT_SEARCH_DEPTH + 3):
            node = {"k": node}
        assert find_jwt_deep(node) is None


class TestExtractTokenShapeFallback:
    async def test_finds_jwt_under_arbitrary_key(self):
        page = MagicMock()

        async def evaluate(script):
            if "Object.keys" in script:
                return ["apptoken"]
            if "Object.entries(localStorage)" in script:
                return [["apptoken", JWT]]
            return None

        page.evaluate = evaluate
        assert await BrowserLoginHelper.extract_token(page) == JWT

    async def test_finds_nested_blob_in_session_storage(self):
        blob = json.dumps({"x": json.dumps({"accessToken": JWT})})
        page = MagicMock()

        async def evaluate(script):
            if "Object.entries(sessionStorage)" in script:
                return [["x", blob]]
            if "Object.keys" in script:
                return []
            return None

        page.evaluate = evaluate
        assert await BrowserLoginHelper.extract_token(page) == JWT

    async def test_well_known_key_still_wins_and_skips_scan(self):
        """Regression: the original key-based path returns before any shape scan."""
        calls: list[str] = []
        page = MagicMock()

        async def evaluate(script):
            calls.append(script)
            if "localStorage.getItem('access_token')" in script:
                return "plain-opaque-token"
            return None

        page.evaluate = evaluate
        assert await BrowserLoginHelper.extract_token(page) == "plain-opaque-token"
        assert not any("Object.entries" in c for c in calls)

    async def _scan(self, entries):
        page = MagicMock()

        async def evaluate(script):
            if "Object.entries(localStorage)" in script:
                return entries
            return [] if "Object" in script else None

        page.evaluate = evaluate
        return await BrowserLoginHelper.extract_token(page)

    async def test_shape_scan_rejects_anon_and_picks_user_over_earlier_entries(self):
        anon = make_jwt({"role": "anon", "exp": 9999999999})
        analytics = make_jwt({"iss": "analytics"})            # no sub/exp
        user = make_jwt({"sub": "u1"})
        assert await self._scan([["a", anon], ["b", analytics]]) is None
        assert await self._scan([["a", anon], ["b", analytics], ["c", user]]) == user

    async def test_shape_scan_skips_id_and_refresh_named_keys(self):
        idt, refresh = make_jwt({"sub": "id"}), make_jwt({"sub": "rf"})
        assert await self._scan([["id_token", idt], ["refresh_token", refresh]]) is None
        acc = make_jwt({"sub": "acc"})
        assert await self._scan([["id_token", idt], ["session", acc]]) == acc

    async def test_hostile_blobs_are_bounded(self):
        deep = "[" * 100000 + "]" * 100000                      # RecursionError in json.loads
        huge = '"' + "a" * (BrowserCaptureConfig.MAX_BLOB_CHARS + 10) + '"'
        nested = json.dumps(JWT)
        for _ in range(BrowserCaptureConfig.MAX_JWT_SEARCH_DEPTH + 3):
            nested = json.dumps(nested)
        assert await self._scan([["a", deep], ["b", huge], ["c", nested]]) is None

    async def test_non_jwt_values_yield_none(self):
        page = MagicMock()

        async def evaluate(script):
            return [] if "Object" in script else None

        page.evaluate = evaluate
        assert await BrowserLoginHelper.extract_token(page) is None


class _Req:
    def __init__(self, headers):
        self.headers = headers


class TestTokenSniffer:
    def _attach(self):
        handlers = []
        page = MagicMock()
        page.on = lambda event, cb: handlers.append((event, cb))
        sniffed = BrowserLoginHelper.attach_token_sniffer(page)
        assert handlers and handlers[0][0] == "request"
        return sniffed, handlers[0][1]

    def test_captures_bearer_jwt_and_apikey(self):
        sniffed, cb = self._attach()
        cb(_Req({"authorization": f"Bearer {JWT}", "apikey": "pk_123"}))
        assert sniffed == {"authorization": f"Bearer {JWT}", "apikey": "pk_123"}

    def test_ignores_non_jwt_bearer(self):
        sniffed, cb = self._attach()
        cb(_Req({"authorization": "Bearer opaque-token"}))
        assert "authorization" not in sniffed

    def test_latest_identity_token_wins(self):
        sniffed, cb = self._attach()
        other = make_jwt({"sub": "other"})
        cb(_Req({"authorization": f"Bearer {JWT}"}))
        cb(_Req({"authorization": f"Bearer {other}"}))
        assert sniffed["authorization"] == f"Bearer {other}"

    def test_pre_login_anon_bearer_does_not_beat_post_login_user_token(self):
        sniffed, cb = self._attach()
        anon = make_jwt({"role": "anon", "iss": "supabase", "exp": 9999999999})
        cb(_Req({"authorization": f"Bearer {anon}", "apikey": anon}))
        cb(_Req({"authorization": f"Bearer {anon}"}))          # anon w/o apikey header
        assert "authorization" not in sniffed                   # anon never accepted
        real = make_jwt({"sub": "u1", "exp": 9999999999})
        cb(_Req({"authorization": f"Bearer {real}", "apikey": anon}))
        assert sniffed["authorization"] == f"Bearer {real}"

    def test_bearer_equal_to_apikey_ignored(self):
        sniffed, cb = self._attach()
        key = make_jwt({"iss": "x"})                            # rank 0, but == apikey
        cb(_Req({"authorization": f"Bearer {key}", "apikey": key}))
        assert "authorization" not in sniffed

    def test_sub_token_not_displaced_by_later_exp_only_token(self):
        sniffed, cb = self._attach()
        cb(_Req({"authorization": f"Bearer {JWT}"}))            # has sub
        cb(_Req({"authorization": f"Bearer {make_jwt({'exp': 1})}"}))
        assert sniffed["authorization"] == f"Bearer {JWT}"

    def test_jwt_in_a_header_of_the_apps_own_is_recorded(self):
        sniffed, cb = self._attach()
        cb(_Req({"x-session-auth": JWT, "accept": "application/json"}))
        assert sniffed == {
            "token_header": "x-session-auth", "token_header_value": JWT,
            "token_header_requests": "1", "token_header_companions": "{}",
        }

    def test_app_set_headers_sent_with_the_token_are_kept_as_companions(self):
        sniffed, cb = self._attach()
        cb(_Req({
            "x-session-auth": JWT, "x-api-key": "k-123", "x-tenant": "t9",
            "accept": "*/*", "user-agent": "UA", "origin": "https://a.test", "cookie": "s=1",
            "sec-fetch-mode": "cors", "content-type": "application/json", ":path": "/x",
            "if-none-match": "abc", "authorization": "Basic zzz",
        }))
        assert json.loads(sniffed["token_header_companions"]) == {
            "x-api-key": "k-123", "x-tenant": "t9",
        }

    def test_custom_header_keeps_its_scheme_and_ignores_non_jwt_and_apikey(self):
        sniffed, cb = self._attach()
        key = make_jwt({"iss": "x"})
        cb(_Req({"x-trace": "abc.def.ghi", "x-key": key, "apikey": key}))
        assert "token_header" not in sniffed
        cb(_Req({"x-session-auth": f"Bearer {JWT}"}))
        assert sniffed["token_header_value"] == f"Bearer {JWT}"

    def test_custom_header_does_not_replace_the_bearer_capture(self):
        sniffed, cb = self._attach()
        other = make_jwt({"sub": "other", "exp": 9999999999})
        cb(_Req({"authorization": f"Bearer {JWT}", "x-session-auth": other, "cookie": JWT}))
        assert sniffed["authorization"] == f"Bearer {JWT}"
        assert sniffed["token_header"] == "x-session-auth"

    def test_most_sent_custom_header_wins_over_a_one_off_login_token(self):
        """A login flow sends a one-off token once; the session token rides every later call."""
        sniffed, cb = self._attach()
        session = make_jwt({"tenantId": "a1", "exp": 9999999999})
        cb(_Req({"x-bootstrap-token": JWT}))                 # has ``sub``, seen first
        assert sniffed["token_header"] == "x-bootstrap-token"
        cb(_Req({"x-session-auth": session}))
        assert sniffed["token_header"] == "x-session-auth"       # 1 against 1: the latest
        cb(_Req({"x-session-auth": session}))
        cb(_Req({"x-bootstrap-token": JWT}))                 # 2 against 2: the latest again
        assert sniffed["token_header"] == "x-bootstrap-token"
        cb(_Req({"x-session-auth": session}))            # 3 against 2: the most sent
        assert sniffed["token_header_value"] == session
        cb(_Req({"x-other": make_jwt({"sub": "z"})}))    # a newcomer does not displace it
        assert sniffed["token_header"] == "x-session-auth"

    def test_header_read_failure_never_raises(self):
        sniffed, cb = self._attach()

        class Boom:
            @property
            def headers(self):
                raise RuntimeError("x")

        cb(Boom())
        assert sniffed == {}

    def test_page_without_on_is_tolerated(self):
        assert BrowserLoginHelper.attach_token_sniffer(object()) == {}


class TestClickSubmitFallbacks:
    async def test_structural_fallback_used_when_no_selector_matches(self):
        page = AsyncMock()
        page.query_selector = AsyncMock(return_value=None)
        page.evaluate = AsyncMock(return_value=True)
        assert await BrowserLoginHelper.click_submit(page) is True
        page.keyboard.press.assert_not_called()

    async def test_enter_key_fallback(self):
        pw = AsyncMock()
        pw.is_visible = AsyncMock(return_value=True)

        async def qs(selector):
            return pw if selector == 'input[type="password"]' else None

        page = AsyncMock()
        page.query_selector = qs
        page.evaluate = AsyncMock(return_value=False)
        assert await BrowserLoginHelper.click_submit(page) is True
        pw.focus.assert_awaited_once()
        page.keyboard.press.assert_awaited_once_with("Enter")

    async def test_false_when_nothing_works(self):
        page = AsyncMock()
        page.query_selector = AsyncMock(return_value=None)
        page.evaluate = AsyncMock(side_effect=RuntimeError("boom"))
        assert await BrowserLoginHelper.click_submit(page) is False


class TestGotoLoginPage:
    async def test_noop_when_form_present(self):
        page = AsyncMock()
        page.evaluate = AsyncMock(return_value={"ok": True})
        assert await BrowserLoginHelper.goto_login_page(page, "http://x.test") is True
        page.goto.assert_not_called()

    async def test_follows_login_link(self):
        page = AsyncMock()
        state = {"on_login": False}

        async def evaluate(script, *args):
            if args:  # login-link finder
                return "/signin-here"
            return {"ok": state["on_login"]}

        async def goto(url, **kw):
            state["on_login"] = url.endswith("/signin-here")

        page.evaluate = evaluate
        page.goto = goto
        assert await BrowserLoginHelper.goto_login_page(page, "http://x.test/app") is True

    async def test_total_time_budget_bounds_navigations(self, monkeypatch):
        monkeypatch.setattr(BrowserCaptureConfig, "LOGIN_DISCOVERY_BUDGET_S", 0.0)
        timeouts: list[int] = []
        visited: list[str] = []
        page = AsyncMock()

        async def evaluate(script, *args):
            return "" if args else {"ok": False}

        async def goto(url, **kw):
            visited.append(url)
            timeouts.append(kw["timeout"])

        page.evaluate = evaluate
        page.goto = goto
        assert await BrowserLoginHelper.goto_login_page(page, "http://x.test/start") is False
        assert visited == ["http://x.test/start"]   # no probes, only the restore

    async def test_per_wait_timeouts_capped_by_remaining_budget(self, monkeypatch):
        monkeypatch.setattr(BrowserCaptureConfig, "LOGIN_DISCOVERY_BUDGET_S", 2.0)
        seen: list[int] = []
        page = AsyncMock()

        async def evaluate(script, *args):
            return "/l" if args else {"ok": False}

        async def goto(url, **kw):
            seen.append(kw["timeout"])

        page.evaluate = evaluate
        page.goto = goto
        await BrowserLoginHelper.goto_login_page(page, "http://x.test/start")
        assert seen and max(seen[:-1]) <= 2000      # probes capped; last is the restore

    async def test_tries_common_routes_then_restores_start_url(self):
        visited: list[str] = []
        page = AsyncMock()

        async def evaluate(script, *args):
            return "" if args else {"ok": False}

        async def goto(url, **kw):
            visited.append(url)

        page.evaluate = evaluate
        page.goto = goto
        assert await BrowserLoginHelper.goto_login_page(page, "http://x.test/start") is False
        assert visited[0] == "http://x.test/#/login"
        assert visited[-1] == "http://x.test/start"  # returned to the given page


# ---------------------------------------------------------------------------
# Live Chromium against a localhost static fixture
# ---------------------------------------------------------------------------

_FORM = """<!doctype html><html><body>
<form onsubmit="return false">
  <input type="email" name="email"><input type="password" name="password">
  <div role="button" id="go">Anmelden</div>
</form>
<script>
document.getElementById('go').onclick = function () { ON_LOGIN };
</script></body></html>"""

_PAGES = {
    # token buried in a double-serialized redux-persist blob under an arbitrary key
    "redux.html": _FORM.replace("ON_LOGIN", (
        "localStorage.setItem('persist:root', JSON.stringify({user: JSON.stringify("
        "{session: {accessToken: '@JWT@'}})}));")),
    # token only ever appears on the wire
    "wire.html": _FORM.replace("ON_LOGIN", (
        "fetch('/api/me', {headers: {Authorization: 'Bearer @JWT@'}});")),
    # cookie-only session
    "cookie.html": _FORM.replace("ON_LOGIN", "document.cookie='sid=abc123; path=/';"),
    # two JWTs in storage; the app sends the SECOND one, in a header of its own
    "custom.html": _FORM.replace("ON_LOGIN", (
        "localStorage.setItem('access_token', '@JWT@');"
        "localStorage.setItem('sess', JSON.stringify({t: '@JWT2@'}));"
        "fetch('/api/me', {headers: {'X-Session-Auth': '@JWT2@', 'X-Api-Key': 'k-123'}});")),
    # a one-off login token is stored and sent first; the session token is only sent once the
    # app loads again (as a dashboard would)
    "oneoff.html": _FORM.replace("ON_LOGIN", (
        "localStorage.setItem('access_token', '@JWT@');"
        "localStorage.setItem('sess', '@JWT2@');"
        "fetch('/api/me', {headers: {'X-Bootstrap-Token': '@JWT@'}});")).replace(
        "<script>", "<script>\nif (localStorage.getItem('sess')) { for (const i of [1, 2, 3]) "
        "fetch('/api/me', {headers: {'X-Session-Auth': localStorage.getItem('sess')}}); }\n"),
    # a JWT in a custom header that the app does NOT store (a third-party script's token)
    "foreign.html": _FORM.replace("ON_LOGIN", (
        "localStorage.setItem('access_token', '@JWT@');"
        "fetch('/api/me', {headers: {'X-Vendor-Auth': '@JWT2@'}});")),
    # legacy path: opaque (non-JWT) token under a well-known key must behave exactly as before
    "legacy.html": _FORM.replace(
        "ON_LOGIN", "localStorage.setItem('access_token', 'opaque-token-value-123');"),
    # nothing at all
    "none.html": _FORM.replace("ON_LOGIN", "document.title='x';"),
    # bare origin with a login link (the form lives on redux.html)
    "index.html": '<!doctype html><html><body><a href="/redux.html">Sign in</a></body></html>',
}


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    root: Path = tmp_path_factory.mktemp("site")
    for name, html in _PAGES.items():
        (root / name).write_text(html.replace("@JWT@", JWT).replace("@JWT2@", JWT2))
    (root / "api").mkdir()
    (root / "api" / "me").write_text("{}")
    handler = partial(SimpleHTTPRequestHandler, directory=str(root))
    handler.log_message = lambda *a, **k: None  # type: ignore[attr-defined]
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture(autouse=True)
def _fast_polls(monkeypatch):
    monkeypatch.setattr(BrowserCaptureConfig, "POST_LOGIN_TOKEN_POLLS", 3)
    monkeypatch.setattr(BrowserCaptureConfig, "POST_LOGIN_TOKEN_POLL_MS", 100)
    monkeypatch.setattr(BrowserLoginConfig, "NETWORK_IDLE_TIMEOUT_MS", 2000)
    monkeypatch.setattr(BrowserLoginConfig, "LOGIN_WAIT_TIMEOUT_MS", 3000)


def _creds(url: str) -> AuthCredentials:
    return AuthCredentials(
        provider=AuthProvider.BROWSER, email="u@example.test",
        password="Sup3r-secret!", login_url=url,  # noqa: S106
    )


async def _login(url: str):
    try:
        return await BrowserAuthProvider().authenticate(_creds(url))
    except ImportError:
        pytest.skip("playwright not installed")
    except Exception as exc:  # noqa: BLE001
        if "Executable doesn't exist" in str(exc):
            pytest.skip("chromium not installed")
        raise


class TestBrowserAuthLive:
    async def test_nested_redux_blob_token_and_storage_state(self, site):
        session = await _login(f"{site}/redux.html")
        assert session.access_token == JWT
        assert session.headers["Authorization"] == f"Bearer {JWT}"
        state = session.user_metadata["storage_state"]
        names = [e["name"] for o in state["origins"] for e in o["localStorage"]]
        assert "persist:root" in names
        assert "cookies" in session.user_metadata

    async def test_legacy_well_known_key_unchanged(self, site):
        session = await _login(f"{site}/legacy.html")
        assert session.access_token == "opaque-token-value-123"  # noqa: S105
        assert session.headers == {"Authorization": "Bearer opaque-token-value-123"}

    async def test_wire_sniffed_token(self, site):
        session = await _login(f"{site}/wire.html")
        assert session.access_token == JWT

    async def test_token_sent_in_the_apps_own_header_beats_another_stored_jwt(self, site):
        session = await _login(f"{site}/custom.html")
        assert session.access_token == JWT2
        # the API key the app sends next to the token comes along; browser headers do not
        assert session.headers == {"x-session-auth": JWT2, "x-api-key": "k-123"}

    async def test_one_off_login_token_loses_to_the_session_token_after_a_reload(self, site):
        """Several stored JWTs and one request so far: the provider reloads and the wire decides."""
        session = await _login(f"{site}/oneoff.html")
        assert session.access_token == JWT2
        assert session.headers == {"x-session-auth": JWT2}

    async def test_custom_header_jwt_not_in_storage_is_not_the_session(self, site):
        session = await _login(f"{site}/foreign.html")
        assert session.access_token == JWT
        assert session.headers == {"Authorization": f"Bearer {JWT}"}

    async def test_cookie_only_session_accepted_with_warning(self, site, caplog):
        with caplog.at_level(logging.WARNING):
            session = await _login(f"{site}/cookie.html")
        assert session.access_token == ""
        assert "sid=abc123" in session.headers["Cookie"]
        assert "Authorization" not in session.headers
        assert session.user_metadata["cookies"] == {"sid": "abc123"}
        warning = " ".join(r.getMessage() for r in caplog.records)
        assert "NO bearer token" in warning
        assert "abc123" not in warning and "Sup3r-secret" not in warning

    async def test_no_token_no_cookies_raises(self, site):
        with pytest.raises(ValueError, match=BrowserLoginConfig.ERROR_NO_TOKEN_FOUND):
            await _login(f"{site}/none.html")

    async def test_bare_origin_discovers_login_page(self, site):
        session = await _login(f"{site}/index.html")
        assert session.access_token == JWT


class TestReadTokenPrecedence:
    async def test_wire_token_preferred_over_storage_shape_scan(self):
        from isitsecure.engine.auth.browser_auth import _read_token

        stale = make_jwt({"sub": "stale-storage-user"})
        real = make_jwt({"sub": "wire-user"})
        page = MagicMock()

        async def evaluate(script):
            if "Object.entries(localStorage)" in script:
                return [["whatever", stale]]
            return [] if "Object" in script else None

        page.evaluate = evaluate
        token, source = await _read_token(page, {"authorization": f"Bearer {real}"})
        assert (token, source) == (real, "wire")

    async def test_wire_bearer_equal_to_apikey_ignored(self):
        from isitsecure.engine.auth.browser_auth import _wire_bearer

        key = make_jwt({"iss": "x"})
        assert _wire_bearer({"authorization": f"Bearer {key}", "apikey": key}) == ""


class TestCookieOnlyHeaders:
    def _session(self):
        from isitsecure.engine.auth.protocols import AuthSession

        return AuthSession(
            user_id="u", access_token="", headers={"Cookie": "sid=1"},
            provider=AuthProvider.BROWSER,
        )

    def test_build_auth_headers_has_no_empty_bearer(self):
        from isitsecure.engine.shared.auth_headers import build_auth_headers

        headers = build_auth_headers(self._session())
        assert "Authorization" not in headers
        assert headers["Cookie"] == "sid=1"

    def test_build_auth_headers_token_session_unchanged(self):
        from isitsecure.engine.auth.protocols import AuthSession
        from isitsecure.engine.shared.auth_headers import build_auth_headers

        s = AuthSession(user_id="u", access_token="tok", provider=AuthProvider.BROWSER)
        assert build_auth_headers(s)["Authorization"] == "Bearer tok"

    def test_privilege_escalation_headers(self):
        from isitsecure.engine.scanners.privilege_escalation_scanner import (
            PrivilegeEscalationScanner,
        )

        s = self._session()
        assert PrivilegeEscalationScanner._build_auth_headers(s) == {"Cookie": "sid=1"}
        sup = PrivilegeEscalationScanner._build_supabase_headers(s, "k")
        assert "Authorization" not in sup
        assert sup["Cookie"] == "sid=1" and sup["apikey"] == "k"

    async def test_idor_probe_sends_cookies_not_empty_bearer(self):
        from isitsecure.engine.scanners.idor_scanner import IDORScanner

        sent: dict = {}
        resp = MagicMock(status_code=200, text="[]")

        class Client:
            async def request(self, method, url, **kw):
                sent.update(kw["headers"])
                return resp

        await IDORScanner()._probe_with_session(Client(), "http://x.test/a", "GET", self._session())
        assert "Authorization" not in sent
        assert sent["Cookie"] == "sid=1"
