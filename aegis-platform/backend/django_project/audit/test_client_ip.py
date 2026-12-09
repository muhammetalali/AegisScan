from __future__ import annotations

import pytest

from django_project.audit.services import client_ip_from_request


def _request(meta: dict) -> object:
    class FakeRequest:
        META = meta
    return FakeRequest()


class TestClientIpFromRequest:
    def test_x_real_ip_takes_precedence_over_xff(self):
        request = _request({
            'HTTP_X_REAL_IP': '203.0.113.10',
            'HTTP_X_FORWARDED_FOR': '198.51.100.7, 192.0.2.1',
            'REMOTE_ADDR': '10.0.0.1',
        })
        assert client_ip_from_request(request) == '203.0.113.10'

    def test_remote_addr_takes_precedence_over_xff_when_no_x_real_ip(self):
        request = _request({
            'HTTP_X_FORWARDED_FOR': '198.51.100.7, 192.0.2.1',
            'REMOTE_ADDR': '10.0.0.1',
        })
        assert client_ip_from_request(request) == '10.0.0.1'

    def test_injected_xff_does_not_change_ip_when_x_real_ip_present(self):
        request = _request({
            'HTTP_X_REAL_IP': '203.0.113.10',
            'HTTP_X_FORWARDED_FOR': '1.2.3.4',
            'REMOTE_ADDR': '10.0.0.1',
        })
        assert client_ip_from_request(request) == '203.0.113.10'

    def test_injected_xff_does_not_change_ip_when_remote_addr_present(self):
        request = _request({
            'HTTP_X_FORWARDED_FOR': '1.2.3.4',
            'REMOTE_ADDR': '10.0.0.1',
        })
        assert client_ip_from_request(request) == '10.0.0.1'

    def test_xff_ignored_without_trusted_proxies(self):
        request = _request({
            'HTTP_X_FORWARDED_FOR': '198.51.100.7',
        })
        assert client_ip_from_request(request) == '127.0.0.1'

    def test_trusted_proxies_enable_xff_parsing(self, monkeypatch):
        monkeypatch.setenv('AEGIS_TRUSTED_PROXIES', '10.0.0.0/8')
        request = _request({
            'HTTP_X_FORWARDED_FOR': '198.51.100.7, 10.0.0.2',
            'REMOTE_ADDR': '10.0.0.1',
        })
        assert client_ip_from_request(request) == '198.51.100.7'

    def test_trusted_proxies_walks_xff_right_to_left(self, monkeypatch):
        monkeypatch.setenv('AEGIS_TRUSTED_PROXIES', '10.0.0.0/8')
        request = _request({
            'HTTP_X_FORWARDED_FOR': '198.51.100.7, 10.0.0.3, 10.0.0.2',
            'REMOTE_ADDR': '10.0.0.1',
        })
        assert client_ip_from_request(request) == '198.51.100.7'

    def test_trusted_proxies_all_trusted_fails_closed(self, monkeypatch):
        monkeypatch.setenv('AEGIS_TRUSTED_PROXIES', '10.0.0.0/8,198.51.100.0/24')
        request = _request({
            'HTTP_X_FORWARDED_FOR': '198.51.100.7, 10.0.0.2',
            'REMOTE_ADDR': '10.0.0.1',
        })
        assert client_ip_from_request(request) == '127.0.0.1'

    def test_ipv6_x_real_ip(self):
        request = _request({
            'HTTP_X_REAL_IP': '2001:db8::1',
            'HTTP_X_FORWARDED_FOR': '2001:db8::2',
            'REMOTE_ADDR': '::1',
        })
        assert client_ip_from_request(request) == '2001:db8::1'

    def test_ipv6_remote_addr(self):
        request = _request({
            'HTTP_X_FORWARDED_FOR': '2001:db8::2',
            'REMOTE_ADDR': '::1',
        })
        assert client_ip_from_request(request) == '::1'

    def test_ipv6_trusted_proxy(self, monkeypatch):
        monkeypatch.setenv('AEGIS_TRUSTED_PROXIES', '2001:db8::/32')
        request = _request({
            'HTTP_X_FORWARDED_FOR': '198.51.100.7, 2001:db8::2',
            'REMOTE_ADDR': '2001:db8::1',
        })
        assert client_ip_from_request(request) == '198.51.100.7'

    def test_invalid_x_real_ip_falls_back_to_remote_addr(self):
        request = _request({
            'HTTP_X_REAL_IP': 'not-an-ip',
            'REMOTE_ADDR': '10.0.0.1',
        })
        assert client_ip_from_request(request) == '10.0.0.1'

    def test_invalid_remote_addr_does_not_trust_xff(self, monkeypatch):
        monkeypatch.setenv('AEGIS_TRUSTED_PROXIES', '10.0.0.0/8')
        request = _request({
            'HTTP_X_FORWARDED_FOR': '198.51.100.7, 10.0.0.2',
            'REMOTE_ADDR': 'bad-addr',
        })
        assert client_ip_from_request(request) == '127.0.0.1'

    def test_untrusted_direct_peer_cannot_spoof_xff(self, monkeypatch):
        monkeypatch.setenv('AEGIS_TRUSTED_PROXIES', '10.0.0.0/8')
        request = _request({
            'HTTP_X_FORWARDED_FOR': '198.51.100.7',
            'REMOTE_ADDR': '203.0.113.20',
        })
        assert client_ip_from_request(request) == '203.0.113.20'

    def test_single_ipv6_trusted_proxy_uses_host_prefix(self, monkeypatch):
        monkeypatch.setenv('AEGIS_TRUSTED_PROXIES', '2001:db8::1')
        request = _request({
            'HTTP_X_FORWARDED_FOR': '198.51.100.7',
            'REMOTE_ADDR': '2001:db8::1',
        })
        assert client_ip_from_request(request) == '198.51.100.7'

    def test_empty_meta_returns_loopback(self):
        request = _request({})
        assert client_ip_from_request(request) == '127.0.0.1'

    def test_xff_with_invalid_hops_skips_them(self, monkeypatch):
        monkeypatch.setenv('AEGIS_TRUSTED_PROXIES', '10.0.0.0/8')
        request = _request({
            'HTTP_X_FORWARDED_FOR': '198.51.100.7, invalid-hop, 10.0.0.2',
            'REMOTE_ADDR': '10.0.0.1',
        })
        assert client_ip_from_request(request) == '198.51.100.7'
