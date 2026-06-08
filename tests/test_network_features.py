"""Tests for the network-shape feature collectors."""

from __future__ import annotations

from collections import namedtuple
from unittest.mock import patch

import psutil

from apps.agent.solen_agent.collect import network

Conn = namedtuple('Conn', ['fd', 'family', 'type', 'laddr', 'raddr', 'status', 'pid'])
Addr = namedtuple('Addr', ['ip', 'port'])


def _listen(ip, port):
    return Conn(0, 2, 1, Addr(ip, port), None, psutil.CONN_LISTEN, 0)


def _established(rip, rport):
    return Conn(0, 2, 1, Addr('10.0.0.5', 12345), Addr(rip, rport), psutil.CONN_ESTABLISHED, 0)


def test_loopback_listeners_excluded():
    conns = [_listen('127.0.0.1', 5000), _listen('::1', 9000)]
    with patch.object(network.psutil, 'net_connections', return_value=conns):
        assert network.count_external_listen_ports() == 0


def test_external_listeners_counted():
    conns = [
        _listen('0.0.0.0', 22),       # external
        _listen('192.168.1.5', 8080), # external (LAN)
        _listen('127.0.0.1', 5000),   # loopback — skipped
    ]
    with patch.object(network.psutil, 'net_connections', return_value=conns):
        assert network.count_external_listen_ports() == 2


def test_external_listeners_dedupes_by_addr_port():
    """psutil sometimes returns duplicate LISTEN rows for IPv4 + IPv6 wildcard."""
    conns = [_listen('0.0.0.0', 22), _listen('0.0.0.0', 22)]
    with patch.object(network.psutil, 'net_connections', return_value=conns):
        assert network.count_external_listen_ports() == 1


def test_external_listeners_dedupes_dual_stack_wildcards():
    """Dual-stack listeners appear as both `0.0.0.0:N` and `:::N` — they're
    the same socket and must collapse to one count."""
    conns = [_listen('0.0.0.0', 8080), _listen('::', 8080)]
    with patch.object(network.psutil, 'net_connections', return_value=conns):
        assert network.count_external_listen_ports() == 1


def test_link_local_ipv6_listener_is_external():
    """`fe80::` is reachable from the LAN segment — must not be lumped
    with loopback."""
    conns = [_listen('fe80::1', 8080)]
    with patch.object(network.psutil, 'net_connections', return_value=conns):
        assert network.count_external_listen_ports() == 1


def test_outbound_excludes_private_and_loopback():
    conns = [
        _established('10.0.0.5', 443),       # private — skip
        _established('127.0.0.1', 80),       # loopback — skip
        _established('169.254.0.1', 80),     # link-local — skip
        _established('8.8.8.8', 443),        # external — count
        _established('1.1.1.1', 53),         # external — count
    ]
    with patch.object(network.psutil, 'net_connections', return_value=conns):
        assert network.count_outbound_connections() == 2


def test_only_established_outbound_count():
    conns = [
        _established('8.8.8.8', 443),
        Conn(0, 2, 1, Addr('10.0.0.5', 12345), Addr('8.8.8.8', 443), psutil.CONN_TIME_WAIT, 0),
    ]
    with patch.object(network.psutil, 'net_connections', return_value=conns):
        assert network.count_outbound_connections() == 1


def test_permission_denied_returns_0():
    with patch.object(network.psutil, 'net_connections', side_effect=psutil.AccessDenied):
        assert network.count_external_listen_ports() == 0
        assert network.count_outbound_connections() == 0


def test_ipv4_mapped_private_classified_internal():
    """Finding 17: ::ffff:10.0.0.1 must classify the same as 10.0.0.1 (private,
    internal) so a v4-mapped private peer isn't counted as an external beacon."""
    conns = [_established('::ffff:10.0.0.1', 443)]
    with patch.object(network.psutil, 'net_connections', return_value=conns):
        assert network.count_outbound_connections() == 0


def test_ipv4_mapped_public_counts_external():
    conns = [_established('::ffff:8.8.8.8', 443)]
    with patch.object(network.psutil, 'net_connections', return_value=conns):
        assert network.count_outbound_connections() == 1


def test_ipv4_mapped_loopback_listener_excluded():
    listeners = [_listen('::ffff:127.0.0.1', 8080)]
    with patch.object(network.psutil, 'net_connections', return_value=listeners):
        assert network.count_external_listen_ports() == 0


def test_invalid_remote_address_fails_closed():
    """psutil sometimes returns a hostname instead of an IP. We fail
    closed — refuse to fabricate beacon counts from a name we couldn't
    resolve. Operators wanting hostname accounting can pre-resolve."""
    conns = [_established('not-an-ip', 443)]
    with patch.object(network.psutil, 'net_connections', return_value=conns):
        assert network.count_outbound_connections() == 0
