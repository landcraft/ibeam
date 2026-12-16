import re
import socket
import urllib.parse
from pathlib import Path
from typing import Optional

DEFAULT_PREFLIGHT_PORT = 443
_PROXY_REMOTE_HOST_RE = re.compile(r'^\s*proxyRemoteHost\s*:\s*(?P<value>[^#\n]*)', re.MULTILINE)


def resolve_host(host: str, port: int = DEFAULT_PREFLIGHT_PORT) -> Optional[str]:
    """Resolve a hostname and report why it failed.

    Deliberately a plain ``socket.getaddrinfo`` call with no timeout thread: a
    slow lookup delaying one maintenance cycle is fine, and the next cycle
    retries.

    :param host: hostname to resolve
    :param port: port the hostname is resolved for
    :return: None when ``host`` resolves, otherwise a short description of the fault
    :rtype: Optional[str]
    """
    try:
        socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        return None
    except socket.gaierror as e:
        return f'cannot resolve {host} ({e})'


def hostname_from_gateway_config(gateway_dir, inputs_dir) -> Optional[str]:
    """Read the Gateway's upstream hostname from ``proxyRemoteHost`` in conf.yaml.

    ``<inputs_dir>/conf.yaml`` wins when present because ``InputsHandler`` copies
    it over ``<gateway_dir>/root/conf.yaml``; otherwise the Gateway's own
    conf.yaml is used. Returns None when the key is absent, empty, or no config
    can be read — in that case the login preflight stays disabled unless
    IBEAM_AUTH_PREFLIGHT_HOSTNAME is set explicitly.

    :param gateway_dir: path to the IB Gateway root (holds ``root/conf.yaml``)
    :param inputs_dir: path to the IBeam Inputs Directory
    :return: hostname without scheme/quotes, or None
    :rtype: Optional[str]
    """
    candidates = []
    if isinstance(inputs_dir, str) and inputs_dir:
        candidates.append(Path(inputs_dir) / 'conf.yaml')
    if isinstance(gateway_dir, str) and gateway_dir:
        candidates.append(Path(gateway_dir) / 'root' / 'conf.yaml')

    for path in candidates:
        try:
            text = path.read_text(encoding='utf-8')
        except OSError:
            continue
        match = _PROXY_REMOTE_HOST_RE.search(text)
        if not match:
            continue
        raw = match.group('value').strip().strip('"').strip("'").strip()
        if not raw:
            return None
        parsed = urllib.parse.urlparse(raw if '://' in raw else '//' + raw)
        if parsed.hostname:
            return parsed.hostname
        return None
    return None
