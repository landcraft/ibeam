"""
Tests for the network preflight performed before a login attempt.

An unresolvable Gateway upstream hostname must be reported as a network fault and
must not spend an entry from IBEAM_MAX_FAILED_AUTH (issue #294).
"""
import socket

from unittest import mock

import pytest

from selenium.common import TimeoutException

from ibeam.src.handlers.login_handler import LoginHandler
from ibeam.src.utils.network_utils import hostname_from_gateway_config, resolve_host


def raises_name_resolution_error(*args, **kwargs):
    raise socket.gaierror(-3, 'Temporary failure in name resolution')


def resolves_to_a_fake_address(*args, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('203.0.113.7', 443))]


def make_login_handler(preflight_hostname='api.ibkr.com', max_failed_auth=5):
    return LoginHandler(
        secrets_handler=mock.Mock(),
        two_fa_handler=mock.Mock(),
        driver_factory=mock.Mock(),
        targets={},
        base_url='https://localhost:5000',
        route_auth='/sso/Login',
        two_fa_select_target='IB Key',
        strict_two_fa_code=True,
        max_immediate_attempts=1,
        oauth_timeout=1,
        max_presubmit_buffer=30,
        min_presubmit_buffer=5,
        max_failed_auth=max_failed_auth,
        outputs_dir='/tmp',
        count_timeout_as_failed=True,
        preflight_hostname=preflight_hostname,
    )


@pytest.fixture
def browser():
    with mock.patch('ibeam.src.handlers.login_handler.start_up_browser') as start_up_browser:
        yield start_up_browser


def test_resolve_host_returns_none_when_host_resolves(monkeypatch):
    monkeypatch.setattr(socket, 'getaddrinfo', resolves_to_a_fake_address)

    assert resolve_host('api.ibkr.com') is None


def test_resolve_host_reports_unresolvable_host(monkeypatch):
    monkeypatch.setattr(socket, 'getaddrinfo', raises_name_resolution_error)

    fault = resolve_host('api.ibkr.com')

    assert fault is not None
    assert 'cannot resolve api.ibkr.com' in fault
    assert 'Temporary failure in name resolution' in fault


def test_hostname_is_read_from_gateway_conf(tmp_path):
    gateway_root = tmp_path / 'gateway'
    (gateway_root / 'root').mkdir(parents=True)
    (gateway_root / 'root' / 'conf.yaml').write_text(
        'ip2loc: "US"\nproxyRemoteSsl: true\nproxyRemoteHost: "https://api.ibkr.com"\n'
    )

    assert hostname_from_gateway_config(str(gateway_root), str(tmp_path / 'inputs')) == 'api.ibkr.com'


def test_inputs_conf_yaml_takes_precedence(tmp_path):
    inputs_dir = tmp_path / 'inputs'
    inputs_dir.mkdir()
    (inputs_dir / 'conf.yaml').write_text('proxyRemoteHost: "https://upstream.example.com:8443"\n')
    gateway_root = tmp_path / 'gateway'
    (gateway_root / 'root').mkdir(parents=True)
    (gateway_root / 'root' / 'conf.yaml').write_text('proxyRemoteHost: "https://api.ibkr.com"\n')

    assert hostname_from_gateway_config(str(gateway_root), str(inputs_dir)) == 'upstream.example.com'


def test_hostname_accepts_unquoted_and_scheme_less_values(tmp_path):
    (tmp_path / 'root').mkdir()
    (tmp_path / 'root' / 'conf.yaml').write_text('proxyRemoteHost: api.ibkr.com\n')

    assert hostname_from_gateway_config(str(tmp_path), None) == 'api.ibkr.com'


def test_hostname_is_none_when_key_missing_or_empty(tmp_path):
    (tmp_path / 'root').mkdir()
    conf = tmp_path / 'root' / 'conf.yaml'
    conf.write_text('proxyRemoteHost: ""\n')
    assert hostname_from_gateway_config(str(tmp_path), None) is None

    conf.write_text('listenPort: 5000\n')
    assert hostname_from_gateway_config(str(tmp_path), None) is None


def test_hostname_is_none_when_no_config_exists(tmp_path):
    assert hostname_from_gateway_config(str(tmp_path / 'missing'), str(tmp_path / 'missing2')) is None


def test_login_is_skipped_when_the_host_does_not_resolve(monkeypatch, browser):
    monkeypatch.setattr(socket, 'getaddrinfo', raises_name_resolution_error)
    handler = make_login_handler()

    assert handler.login() == (False, False)
    assert not browser.called


def test_unresolvable_host_does_not_spend_a_failed_auth_attempt(monkeypatch, browser):
    """A DNS outage must not eat into IBEAM_MAX_FAILED_AUTH.

    The browser is made to start and the page load to time out, which is what a login
    attempt against an unresolvable host looks like: with the preflight removed the
    timeout is charged as a failed login (failed_attempts 3 -> 4).
    """
    monkeypatch.setattr(socket, 'getaddrinfo', raises_name_resolution_error)
    browser.return_value = (mock.Mock(), None)
    handler = make_login_handler(max_failed_auth=5)
    handler.failed_attempts = 3

    with mock.patch.object(handler, 'load_page', side_effect=TimeoutException('page load timed out')):
        success, shutdown = handler.login()

    assert success is False
    assert shutdown is False
    assert handler.failed_attempts == 3


def test_login_proceeds_when_the_host_resolves(monkeypatch, browser):
    monkeypatch.setattr(socket, 'getaddrinfo', resolves_to_a_fake_address)
    browser.side_effect = RuntimeError('stop here, the browser is not under test')
    handler = make_login_handler()

    assert handler.login() == (False, False)
    assert browser.called


def test_login_logs_in_again_once_dns_recovers(monkeypatch, browser):
    """The cycle after DNS comes back must attempt the login normally."""
    handler = make_login_handler()
    handler.failed_attempts = 2

    monkeypatch.setattr(socket, 'getaddrinfo', raises_name_resolution_error)
    assert handler.login() == (False, False)
    assert not browser.called
    assert handler.failed_attempts == 2

    monkeypatch.setattr(socket, 'getaddrinfo', resolves_to_a_fake_address)
    browser.side_effect = RuntimeError('stop here, the browser is not under test')
    handler.login()
    assert browser.called
    assert handler.failed_attempts == 2


def test_preflight_is_skipped_when_disabled(monkeypatch, browser):
    monkeypatch.setattr(socket, 'getaddrinfo', raises_name_resolution_error)
    browser.side_effect = RuntimeError('stop here, the browser is not under test')
    handler = make_login_handler(preflight_hostname='')

    handler.login()

    assert browser.called
