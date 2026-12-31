"""Unit & regression tests for sent-to-CN checks, DB cache/history, and HTTP route uniqueness."""
from __future__ import annotations

import ast
import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from proxy_pool.db import ProxyDatabase
from proxy_pool.models import AppSettings, ProbeResult, ProxyCandidate, compute_sent_cn_status
from proxy_pool.prober import (
    _is_valid_ip,
    _parse_probe_json,
    check_sent_cn_batch,
    enrich_ips_via_ip_api,
    parse_google_gl,
    parse_meta_country_code,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestSentCnParsers(unittest.TestCase):
    def test_parse_google_gl(self) -> None:
        self.assertEqual(parse_google_gl('{"INNERTUBE_CONTEXT_GL":"US","GL":"HK"}'), "HK")
        self.assertEqual(parse_google_gl(r'ytcfg.set({\"GL\":\"CN\"})'), "CN")
        self.assertIsNone(parse_google_gl("<html>no gl token</html>"))

    def test_parse_meta_country_code_prefers_scoped_json(self) -> None:
        html = (
            '<div>"country_code":"ZZ"</div>'
            '<script type="application/json">'
            '{"PolarisViewer":{"locale":"en_US","country_code":"US"}}'
            "</script>"
        )
        self.assertEqual(parse_meta_country_code(html), "US")

    def test_parse_meta_country_code_fallback_and_escaped(self) -> None:
        self.assertEqual(parse_meta_country_code(r'\"country_code\":\"CN\"'), "CN")
        self.assertIsNone(parse_meta_country_code("<html>empty</html>"))

    def test_compute_sent_cn_status_matrix(self) -> None:
        self.assertEqual(compute_sent_cn_status("US", "US"), "clean")
        self.assertEqual(compute_sent_cn_status("CN", "US"), "partial")
        self.assertEqual(compute_sent_cn_status("US", "CN"), "partial")
        self.assertEqual(compute_sent_cn_status("CN", "CN"), "both")
        self.assertEqual(compute_sent_cn_status("US", None), "unknown")
        self.assertEqual(compute_sent_cn_status(None, None), "unknown")
        self.assertEqual(compute_sent_cn_status("CN", None), "partial")
        self.assertEqual(compute_sent_cn_status(None, "CN"), "partial")


class TestSentCnDatabase(unittest.TestCase):
    def test_errors_cache_history_and_gateway_filters(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = ProxyDatabase(Path(td) / "test.sqlite3")
            try:
                cands = [
                    ProxyCandidate(protocol="http", host="1.1.1.1", port=8080, source_id="s1", country_code="US"),
                    ProxyCandidate(protocol="http", host="2.2.2.2", port=8080, source_id="s1", country_code="US"),
                    ProxyCandidate(protocol="http", host="3.3.3.3", port=8080, source_id="s1", country_code="HK"),
                    ProxyCandidate(protocol="http", host="4.4.4.4", port=8080, source_id="s1", country_code="SG"),
                ]
                _, _, ids = db.upsert_candidates(cands)
                db.apply_probe_results(
                    [ProbeResult(proxy_id=pid, ok=True, latency_ms=100 + i * 10, exit_ip=f"10.0.0.{i+1}") for i, pid in enumerate(ids)]
                )

                drifts0 = db.update_sent_cn_results([
                    {"proxy_id": ids[0], "exit_ip": "10.0.0.1", "google_region": "US", "meta_region": "US"},
                    {"proxy_id": ids[1], "exit_ip": "10.0.0.2", "google_region": "US", "meta_region": "CN"},
                    {"proxy_id": ids[2], "exit_ip": "10.0.0.3", "google_region": "CN", "meta_region": "CN"},
                    {"proxy_id": ids[3], "exit_ip": "10.0.0.4", "google_region": "SG", "meta_region": None, "meta_error": "HTTP 429"},
                ])
                # First check from unknown -> known should NOT be recorded as drift
                self.assertEqual(drifts0, [])

                d3 = db.get_proxy_detail(ids[3])
                assert d3 is not None
                self.assertEqual(d3["sent_cn"], "unknown")
                self.assertIsNone(d3["google_error"])
                self.assertEqual(d3["meta_error"], "HTTP 429")

                # Cache stores only known non-unknown results
                cached = db.get_recent_sent_cn_by_ips(["10.0.0.1", "10.0.0.2", "10.0.0.4"], ttl_minutes=180)
                self.assertIn("10.0.0.1", cached)
                self.assertIn("10.0.0.2", cached)
                self.assertNotIn("10.0.0.4", cached)

                # Regular probe without sent_cn_checked must preserve sent_cn fields & errors
                db.apply_probe_results([ProbeResult(proxy_id=ids[3], ok=True, latency_ms=80, exit_ip="10.0.0.4", sent_cn_checked=False)])
                d3_after = db.get_proxy_detail(ids[3])
                assert d3_after is not None
                self.assertEqual(d3_after["google_region"], "SG")
                self.assertEqual(d3_after["meta_error"], "HTTP 429")

                # Drift from clean -> partial triggers history record
                drifts1 = db.update_sent_cn_results([
                    {"proxy_id": ids[0], "exit_ip": "10.0.0.1", "google_region": "US", "meta_region": "CN"},
                ])
                self.assertEqual(len(drifts1), 1)
                self.assertEqual(drifts1[0]["old_sent_cn"], "clean")
                self.assertEqual(drifts1[0]["new_sent_cn"], "partial")
                self.assertEqual(len(db.get_sent_cn_history(limit=10)), 1)

                # Unknown helper & stats
                self.assertEqual(db.get_unknown_sent_cn_proxy_ids(only_previously_checked=True), [ids[3]])
                st = db.get_stats()
                self.assertEqual(st["sent_cn_unknown_checked"], 1)
                self.assertEqual(st["sent_cn_unchecked_valid"], 0)

                # Gateway exclude_sent_cn filters
                gw = db.create_gateway({"name": "g", "listen_port": 19009, "origin_filter": "public", "exclude_sent_cn": "any"})
                self.assertEqual([r["id"] for r in db.query_gateway_candidates(gw)], [ids[3]])
                gw = db.update_gateway(gw["id"], {**gw, "exclude_sent_cn": "google"}) or gw
                self.assertEqual(sorted(r["id"] for r in db.query_gateway_candidates(gw)), sorted([ids[0], ids[1], ids[3]]))
                gw = db.update_gateway(gw["id"], {**gw, "exclude_sent_cn": "strict_clean"}) or gw
                self.assertEqual(db.query_gateway_candidates(gw), [])

                # Faceted chip summary
                chips = db.get_chip_summary(sent_cn="partial")
                self.assertEqual(chips["sent_cn"]["partial"], 2)
                self.assertEqual(chips["sent_cn"]["both"], 1)
                self.assertEqual(chips["sent_cn"]["unknown"], 1)
            finally:
                db.close()


class TestSentCnBatchDedupeAndRetry(unittest.TestCase):
    def test_dedupes_same_exit_ip_and_reuses_cache(self) -> None:
        settings = AppSettings(concurrency=8)
        proxies = [
            {"id": 1, "protocol": "http", "host": "h1", "port": 80, "status": "valid", "latency_ms": 100, "exit_ip": "1.2.3.4"},
            {"id": 2, "protocol": "http", "host": "h2", "port": 80, "status": "valid", "latency_ms": 200, "exit_ip": "1.2.3.4"},
            {"id": 3, "protocol": "http", "host": "h3", "port": 80, "status": "valid", "latency_ms": 300, "exit_ip": "1.2.3.4"},
            {"id": 4, "protocol": "http", "host": "h4", "port": 80, "status": "valid", "latency_ms": 100, "exit_ip": "5.6.7.8"},
        ]
        cached = {
            "5.6.7.8": {"google_region": "JP", "meta_region": "JP", "google_error": None, "meta_error": None},
        }
        mock_probe = AsyncMock(
            return_value={
                "proxy_id": 1,
                "exit_ip": "1.2.3.4",
                "google_region": "US",
                "meta_region": "CN",
                "google_error": None,
                "meta_error": None,
                "sent_cn": "partial",
            }
        )
        with patch("proxy_pool.prober.check_sent_cn_for_proxy", mock_probe):
            res = asyncio.run(
                check_sent_cn_batch(proxies, settings, asyncio.Event(), cached_by_ip=cached, retry_unknown_pass=True)
            )
        # Only 1 network call for the 3 nodes sharing 1.2.3.4, and 0 for cached 5.6.7.8!
        self.assertEqual(mock_probe.await_count, 1)
        by_id = {r["proxy_id"]: r for r in res}
        self.assertEqual(by_id[1]["sent_cn"], "partial")
        self.assertEqual(by_id[2]["sent_cn"], "partial")
        self.assertTrue(by_id[2]["deduped"])
        self.assertTrue(by_id[3]["deduped"])
        self.assertEqual(by_id[4]["sent_cn"], "clean")
        self.assertTrue(by_id[4]["from_cache"])

    def test_pass2_retries_only_missing_side(self) -> None:
        settings = AppSettings(concurrency=4)
        proxies = [
            {"id": 10, "protocol": "http", "host": "a", "port": 80, "status": "valid", "latency_ms": 50, "exit_ip": "9.9.9.9"},
        ]
        calls: list[tuple[bool, bool, str | None]] = []

        async def _fake(proxy, settings, cache, cev, check_google=True, check_meta=True, existing_google=None, existing_meta=None):
            calls.append((check_google, check_meta, existing_google))
            if len(calls) == 1:
                return {
                    "proxy_id": 10, "exit_ip": "9.9.9.9",
                    "google_region": "US", "meta_region": None,
                    "google_error": None, "meta_error": "timeout", "sent_cn": "unknown",
                }
            return {
                "proxy_id": 10, "exit_ip": "9.9.9.9",
                "google_region": "US", "meta_region": "US",
                "google_error": None, "meta_error": None, "sent_cn": "clean",
            }

        with patch("proxy_pool.prober.check_sent_cn_for_proxy", side_effect=_fake), \
             patch("proxy_pool.prober.asyncio.sleep", new=AsyncMock()):
            res = asyncio.run(check_sent_cn_batch(proxies, settings, asyncio.Event(), retry_unknown_pass=True))

        self.assertEqual(calls, [(True, True, None), (False, True, "US")])
        self.assertEqual(res[0]["sent_cn"], "clean")


class TestServerRouteUniqueness(unittest.TestCase):
    def test_no_duplicate_exact_routes_in_do_get_and_do_post(self) -> None:
        src = (REPO_ROOT / "proxy_pool" / "server.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        routes_by_method: dict[str, list[str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name in ("do_GET", "do_POST"):
                seen: list[str] = []
                for sub in ast.walk(node):
                    if isinstance(sub, ast.If) and isinstance(sub.test, ast.Compare):
                        if (
                            isinstance(sub.test.left, ast.Name)
                            and sub.test.left.id == "path"
                            and len(sub.test.ops) == 1
                            and isinstance(sub.test.ops[0], ast.Eq)
                            and len(sub.test.comparators) == 1
                            and isinstance(sub.test.comparators[0], ast.Constant)
                            and isinstance(sub.test.comparators[0].value, str)
                        ):
                            seen.append(sub.test.comparators[0].value)
                routes_by_method[node.name] = seen
                dups = [p for p in set(seen) if seen.count(p) > 1]
                self.assertEqual(dups, [], f"Duplicate routes in {node.name}: {dups}")

        post_routes = set(routes_by_method.get("do_POST", []))
        get_routes = set(routes_by_method.get("do_GET", []))
        for required in (
            "/api/settings/notify",
            "/api/proxies/test",
            "/api/settings/probe",
            "/api/proxies/check-sent-cn",
            "/api/actions/check-sent-cn",
            "/api/sent-cn/history/clear",
        ):
            self.assertIn(required, post_routes)
        self.assertIn("/api/sent-cn/history", get_routes)



class TestProbeJsonIPv6(unittest.TestCase):
    """Dual-check reads the exit IP from cloudflare /cdn-cgi/trace; it can be IPv6."""

    def test_cloudflare_trace_ipv6(self) -> None:
        body = (
            b"fl=975f55\nh=www.cloudflare.com\n"
            b"ip=2606:82c0:3f4a:a0bf:7983:f491:e0e2:6758\n"
            b"ts=1\nvisit_scheme=https\ncolo=HKG\n"
        )
        ip, _anon, _geo = _parse_probe_json(body, None)
        self.assertEqual(ip, "2606:82c0:3f4a:a0bf:7983:f491:e0e2:6758")

    def test_cloudflare_trace_ipv4_still_works(self) -> None:
        body = b"fl=1\nh=www.cloudflare.com\nip=130.17.217.17\nvisit_scheme=https\ncolo=HKG\n"
        ip, _anon, _geo = _parse_probe_json(body, None)
        self.assertEqual(ip, "130.17.217.17")

    def test_httpbin_origin_ipv6(self) -> None:
        body = b'{"origin":"2606:82c0:3f4a:a0bf:7983:f491:e0e2:6758","headers":{}}'
        ip, _anon, _geo = _parse_probe_json(body, None)
        self.assertEqual(ip, "2606:82c0:3f4a:a0bf:7983:f491:e0e2:6758")

    def test_is_valid_ip_and_enrich_accepts_ipv6(self) -> None:
        import io, json
        from unittest.mock import MagicMock

        self.assertTrue(_is_valid_ip("130.17.217.17"))
        self.assertTrue(_is_valid_ip("2606:82c0:3f4a:a0bf:7983:f491:e0e2:6758"))
        self.assertFalse(_is_valid_ip("not-an-ip"))
        self.assertFalse(_is_valid_ip(""))

        captured: list[bytes] = []

        class _FakeResp(io.BytesIO):
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        def _fake_urlopen(req, timeout=10.0):
            captured.append(req.data)
            rows = [{
                "status": "success",
                "query": "2606:82c0:3f4a:a0bf:7983:f491:e0e2:6758",
                "countryCode": "US",
                "country": "United States",
                "regionName": "California",
                "city": "Los Angeles",
                "isp": "Test ISP",
                "org": "Test Org",
                "as": "AS12345 Test",
                "hosting": True,
                "mobile": False,
                "proxy": False,
            }]
            return _FakeResp(json.dumps(rows).encode("utf-8"))

        with patch("proxy_pool.prober.urllib.request.urlopen", side_effect=_fake_urlopen):
            out = enrich_ips_via_ip_api(["2606:82c0:3f4a:a0bf:7983:f491:e0e2:6758", "bad-ip"])
        sent = json.loads(captured[0].decode("utf-8"))
        self.assertEqual(sent, [{"query": "2606:82c0:3f4a:a0bf:7983:f491:e0e2:6758"}])
        self.assertIn("2606:82c0:3f4a:a0bf:7983:f491:e0e2:6758", out)

if __name__ == "__main__":
    unittest.main()
