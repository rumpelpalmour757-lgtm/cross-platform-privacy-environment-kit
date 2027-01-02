"""One small question: can an ordinary program reach the internet right now?

Resolves and opens a verified TLS connection to a public test page, the way a
browser or a terminal would. Sends no request body and reports no address.
"""
import queue
import socket
import ssl
from threading import Thread

HOSTS = ('example.com', 'www.iana.org')


def _resolve(host, answer):
    try:
        answer.put([row[4][0] for row in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)])
    except (OSError, UnicodeError):
        answer.put([])


def _connect(host, address, timeout):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    with socket.create_connection((address, 443), timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host):
            return True


def reach_address(address='1.1.1.1', host='cloudflare-dns.com', timeout=6):
    """The same without a name lookup."""
    try:
        return _connect(host, address, timeout)
    except (OSError, ValueError):
        return False


def probe(hosts=HOSTS, timeout=6):
    """'ok', 'dns' when no name resolved, or 'connect' when names resolve but nothing answers."""
    resolved = False
    for host in hosts:
        answer = queue.Queue()
        # getaddrinfo cannot be cancelled. A stuck lookup stays in its own thread.
        Thread(target=_resolve, args=(host, answer), daemon=True).start()
        try:
            addresses = answer.get(timeout=timeout)
        except queue.Empty:
            continue
        for address in dict.fromkeys(addresses[:1] + addresses[-1:]):
            resolved = True
            try:
                if _connect(host, address, timeout):
                    return 'ok'
            except (OSError, ValueError):
                continue
    return 'connect' if resolved else 'dns'
