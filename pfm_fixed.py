#!/usr/bin/env python3

"""ProxyForge 2.1.0: proxy collector and checker. Python 3.11+, no dependencies.

Runs on Linux, Windows, macOS and Android (Termux), and tunes itself to each.

  python pfm_fixed.py                          # asks what you want
  python pfm_fixed.py --type socks5            # saves proxies.txt
  python pfm_fixed.py --type all --supersonic  # saves TYPE_proxies.txt for each
  python pfm_fixed.py --type http --quick --count 50

Output is always plain IP:PORT, one per line, fastest first.

Sync API:  get_proxies("socks5", count=20)
Async API: await get_proxies_async("socks5", count=20)
Several:   await get_many_async(["http", "socks5"])
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import csv
import errno
import gzip
import inspect
import io
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import struct
import threading
import time
import urllib.error
import urllib.request
import uuid
import zlib
from collections import Counter, deque
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from functools import lru_cache
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

VERSION = '2.1.0'
USER_AGENT = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36'


# ---- Models ----

PROTOCOLS = ('http', 'https', 'socks4', 'socks5')

@dataclass(frozen=True, slots=True)
class Proxy:
    protocol: str
    host: str
    port: int
    username: str = field(default='', repr=False)
    password: str = field(default='', repr=False)

    @property
    def endpoint(self) -> str:
        host = f'[{self.host}]' if ':' in self.host else self.host
        return f'{host}:{self.port}'

    def uri(self, credentials: bool=False) -> str:
        auth = ''
        if self.username or self.password:
            auth = f"{quote(self.username, safe='')}:{quote(self.password, safe='')}@" if credentials else 'REDACTED@'
        return f'{self.protocol}://{auth}{self.endpoint}'

def parse_proxy(value: str, hint: str='http', allow_private: bool=False) -> Proxy | None:
    """Accept literal IPv4/[IPv6], URI, or IPv4:port:user:password.

    A source's `https` hint denotes HTTP CONNECT capability; an explicit
    https:// URI denotes TLS to the proxy itself. Bare auto inputs use HTTP
    here; the extraction module expands auto candidates across three protocols.
    """
    value = value.strip().strip('"\'')
    if not value or any((ord(c) < 32 or c.isspace() for c in value)):
        return None
    explicit = '://' in value
    if not explicit:
        parts = value.split(':', 3)
        if len(parts) == 4 and parts[1].isdigit() and (parts[0].count('.') == 3):
            host, port, user, password = parts
            value = f"{quote(user, safe='')}:{quote(password, safe='')}@{host}:{port}"
        proto = 'http' if hint in ('auto', 'https') else hint
        value = f'{proto}://{value}'
    try:
        u = urlsplit(value)
        proto = {'socks5h': 'socks5', 'socks4a': 'socks4'}.get(u.scheme.lower(), u.scheme.lower())
        if proto not in PROTOCOLS or u.path not in ('', '/') or u.query or u.fragment:
            return None
        ip = ipaddress.ip_address(u.hostname or '')
        if '%' in str(ip) or (not allow_private and (not ip.is_global)):
            return None
        if not u.port or not 1 <= u.port <= 65535:
            return None
        user, password = (unquote(u.username or ''), unquote(u.password or ''))
        if any((ord(c) < 32 for c in user + password)):
            return None
        return Proxy(proto, str(ip), u.port, user, password)
    except (ValueError, TypeError):
        return None


# ---- Web sources ----

def decode_field(value):
    try:
        return base64.b64decode(value, validate=True).decode('ascii')
    except (ValueError, UnicodeError, binascii.Error):
        return ''

class PublicListHTML(HTMLParser):

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows, self.row, self.cell = ([], [], None)
        self.decoy = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'tr':
            self.row = []
            self.decoy = 'pv-decoy' in attrs.get('class', '').split()
        if tag in ('td', 'th'):
            self.cell = []
        if self.cell is not None:
            for key in ('data-ip', 'data-port'):
                if attrs.get(key):
                    self.cell.append(decode_field(attrs[key]))
            if attrs.get('data-text'):
                self.cell.append(attrs['data-text'])
            if attrs.get('data-p'):
                self.cell.append(decode_field(attrs['data-p'])[::-1])

    def handle_data(self, data):
        if self.cell is not None:
            encoded = re.search('Base64\\.decode\\(["\']([A-Za-z0-9+/=]+)["\']\\)', data)
            self.cell.append(decode_field(encoded[1]) if encoded else data)

    def handle_endtag(self, tag):
        if tag in ('td', 'th') and self.cell is not None:
            self.row.append(' '.join(self.cell).strip())
            self.cell = None
        elif tag == 'tr' and self.row and (not self.decoy):
            self.rows.append(self.row)

def web_pairs(text, hint):
    """Match row-local IP/port and protocol; support public display encodings."""
    parser = PublicListHTML()
    parser.feed(text)
    for row in parser.rows:
        endpoint = None
        for index, cell in enumerate(row):
            match = re.search('(?<![\\d.])((?:\\d{1,3}\\.){3}\\d{1,3})(?::(\\d{1,5}))?', cell)
            if not match:
                continue
            try:
                ipaddress.ip_address(match[1])
            except ValueError:
                continue
            port = match[2]
            if not port and index + 1 < len(row):
                p = re.fullmatch('\\s*(\\d{1,5})\\s*', row[index + 1])
                port = p[1] if p else None
            if port:
                endpoint = f'{match[1]}:{port}'
                break
        if endpoint:
            protocols = re.findall('https?|socks\\s*[45]', ' '.join(row).lower())
            for protocol in dict.fromkeys((p.replace(' ', '') for p in protocols)):
                yield (endpoint, 'http' if protocol == 'https' else protocol)
            if not protocols:
                yield (endpoint, hint)
    for encoded in re.findall('\\bProxy\\(["\']([A-Za-z0-9+/=]+)["\']\\)', text):
        yield (decode_field(encoded), hint)
    match = re.search('\\bfpsList\\s*=\\s*(\\[[\\s\\S]*?\\])\\s*;', text)
    if match:
        try:
            rows = json.loads(match[1])
        except (ValueError, RecursionError):
            return
        if isinstance(rows, list):
            for row in rows:
                if isinstance(row, dict) and row.get('ip') and row.get('port'):
                    for protocol in re.findall('https?|socks[45]', str(row.get('protocol', hint)).lower()):
                        yield (f"{row['ip']}:{row['port']}", 'http' if protocol == 'https' else protocol)


# ---- Extract ----

TOKEN = re.compile('(?<![\\w.:])(?:(?:https?|socks4a?|socks5h?)://)?(?:[^\\s<>\\"\'@/]+@)?(?:\\[[0-9a-fA-F:]+\\]|\\d{1,3}(?:\\.\\d{1,3}){3}):\\d{1,5}(?!\\d)(?::[^\\s<>\\"\']+)?', re.I)

# Falls back to the address itself in lines such as IP:PORT:Country.
ADDRESS = re.compile(r'(?<![\w.:])\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}(?!\d)')

class TableParser(HTMLParser):

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows: list[list[str]] = []
        self.row: list[str] = []
        self.cell: list[str] | None = None

    def handle_starttag(self, tag, attrs):
        if tag == 'tr':
            self.row = []
        elif tag in ('td', 'th'):
            self.cell = []

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag):
        if tag in ('td', 'th') and self.cell is not None:
            self.row.append(''.join(self.cell).strip())
            self.cell = None
        elif tag == 'tr' and self.row:
            self.rows.append(self.row)

def _objects(obj, hint: str, depth: int=0) -> Iterator[tuple[str, str]]:
    if depth > 24:
        return
    if isinstance(obj, str):
        yield (obj, hint)
    elif isinstance(obj, list):
        for item in obj:
            yield from _objects(item, hint, depth + 1)
    elif isinstance(obj, dict):
        d = {str(k).lower(): v for k, v in obj.items()}
        protocols = d.get('protocols', d.get('protocol', d.get('type', hint)))
        if not isinstance(protocols, list):
            protocols = re.findall('https?|socks[45]|auto', str(protocols).lower())
        protocols = [str(p).lower() for p in protocols if str(p).lower() in ('http', 'https', 'socks4', 'socks5', 'auto')]
        if not protocols and ('protocol' in d or 'protocols' in d) and (d.get('ip') or d.get('host') or d.get('addr') or d.get('ip_address')):
            return
        protocols = protocols or [hint]
        host = d.get('ip', d.get('host', d.get('ipaddress', d.get('ip_address', d.get('addr')))))
        port = d.get('port')
        if host and port:
            host = str(host)
            endpoint = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
            user, password = (d.get('username', ''), d.get('password', ''))
            if user or password:
                endpoint = f"{quote(str(user), safe='')}:{quote(str(password), safe='')}@{endpoint}"
            for p in protocols:
                yield (endpoint, p)
        else:
            for k, value in d.items():
                next_hint = k if k in ('http', 'https', 'socks4', 'socks5') else protocols[0]
                yield from _objects(value, next_hint, depth + 1)

def extract(text: str, hint: str='auto', fmt: str='auto', *, allow_private: bool=False, limit: int=100000, proxy_type: str='all') -> list[Proxy]:
    """Parse text, JSON, CSV, or HTML without executing page code."""
    if limit < 1:
        return []
    stripped = text.lstrip('\ufeff \n\r\t')
    if fmt == 'auto' and stripped:
        first = stripped.splitlines()[0].lower()
        columns = {c.strip().strip('"') for c in first.split(',')}
        if 'port' in columns and columns.intersection({'ip', 'host', 'ipaddress'}):
            fmt = 'csv'
    values: Iterator[tuple[str, str]]
    if fmt == 'web_html':
        values = web_pairs(text, hint)
    elif fmt == 'json' or (fmt == 'auto' and stripped.startswith(('{', '[')) and (not re.match('\\[[\\da-fA-F:]+\\]:', stripped))):
        try:
            values = _objects(json.loads(stripped), hint)
        except (ValueError, RecursionError):
            return []
    elif fmt == 'html' or (fmt == 'auto' and '<table' in text.lower()):
        parser = TableParser()
        parser.feed(text)
        values = ((f'{row[0]}:{row[1]}', hint) for row in parser.rows if len(row) >= 2)
    elif fmt == 'csv_rows':
        values = ((f'{row[0].strip()}:{row[1].strip()}', hint) for row in csv.reader(io.StringIO(text)) if len(row) >= 2)
    elif fmt == 'csv':
        values = (pair for row in csv.DictReader(io.StringIO(text)) for pair in _objects(row, hint))
    else:
        values = ((line.strip(), hint) for line in text.splitlines() if line.strip() and (not line.lstrip().startswith(('#', ';', '//'))))
    found: dict[Proxy, None] = {}
    for value, protocol in values:
        candidates = [value]
        if not parse_proxy(value, protocol, allow_private):
            if '://' in value and (not value.lower().startswith(('http://', 'https://', 'socks4://', 'socks4a://', 'socks5://', 'socks5h://'))):
                continue
            candidates = TOKEN.findall(value)
            if not any(parse_proxy(token, protocol, allow_private) for token in candidates):
                scheme = value.partition('://')[0].strip().lower() + '://' if '://' in value else ''
                candidates = [scheme + address for address in ADDRESS.findall(value)]
        for token in candidates:
            proxy = parse_proxy(token, protocol, allow_private)
            if proxy is None:
                continue
            expanded = [proxy]
            if protocol == 'auto' and '://' not in token:
                expanded = [replace(proxy, protocol=p) for p in ('http', 'socks4', 'socks5')]
            for p in expanded:
                if not candidate_matches(p, proxy_type):
                    continue
                found[p] = None
                if len(found) >= limit:
                    return list(found)
    return list(found)


# ---- Transport ----

MAX_HEADERS = 32768
MAX_BODY = 131072

class ProbeError(Exception):
    pass

async def read_headers(reader: asyncio.StreamReader) -> tuple[int, dict[str, str]]:
    try:
        block = await reader.readuntil(b'\r\n\r\n')
    except (asyncio.LimitOverrunError, asyncio.IncompleteReadError) as exc:
        raise ProbeError('invalid_http_headers') from exc
    return decode_headers(block)

def decode_headers(block: bytes) -> tuple[int, dict[str, str]]:
    """Validate one bounded header block for both stream and callback transports."""
    if len(block) > MAX_HEADERS:
        raise ProbeError('headers_too_large')
    lines = block.decode('iso-8859-1').split('\r\n')
    status = lines[0].split(' ', 2)
    if len(status) < 2 or status[0] not in ('HTTP/1.0', 'HTTP/1.1') or (not status[1].isdigit()):
        raise ProbeError('invalid_http_status')
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        if ':' not in line:
            raise ProbeError('invalid_http_header')
        name, value = line.split(':', 1)
        name = name.strip().lower()
        if name in headers:
            if name in ('content-length', 'transfer-encoding'):
                raise ProbeError('ambiguous_framing')
            headers[name] += ',' + value.strip()
        else:
            headers[name] = value.strip()
    return (int(status[1]), headers)

async def read_body(reader: asyncio.StreamReader, headers: dict[str, str]) -> bytes:
    if headers.get('content-encoding', 'identity').lower() not in ('', 'identity'):
        raise ProbeError('unexpected_content_encoding')
    if 'transfer-encoding' in headers and 'content-length' in headers:
        raise ProbeError('ambiguous_framing')
    if 'transfer-encoding' in headers:
        if headers['transfer-encoding'].lower() != 'chunked':
            raise ProbeError('unsupported_transfer_encoding')
        chunks = bytearray()
        count = 0
        while True:
            line = await reader.readline()
            if not line or len(line) > 256:
                raise ProbeError('invalid_chunk')
            try:
                size = int(line.split(b';', 1)[0].strip(), 16)
            except ValueError as exc:
                raise ProbeError('invalid_chunk') from exc
            if size < 0 or len(chunks) + size > MAX_BODY:
                raise ProbeError('body_too_large')
            if not size:
                trailer_bytes = 0
                while True:
                    trailer = await reader.readline()
                    trailer_bytes += len(trailer)
                    if trailer_bytes > MAX_HEADERS or not trailer:
                        raise ProbeError('invalid_trailers')
                    if trailer == b'\r\n':
                        return bytes(chunks)
            chunks.extend(await reader.readexactly(size))
            if await reader.readexactly(2) != b'\r\n':
                raise ProbeError('invalid_chunk')
            count += 1
            if count > 4096:
                raise ProbeError('too_many_chunks')
    if 'content-length' in headers:
        try:
            size = int(headers['content-length'])
        except ValueError as exc:
            raise ProbeError('invalid_content_length') from exc
        if not 0 <= size <= MAX_BODY:
            raise ProbeError('body_too_large')
        return await reader.readexactly(size)
    chunks = bytearray()
    while True:
        part = await reader.read(min(16384, MAX_BODY + 1 - len(chunks)))
        if not part:
            return bytes(chunks)
        chunks.extend(part)
        if len(chunks) > MAX_BODY:
            raise ProbeError('body_too_large')

def validate_judge(url: str, allow_http: bool=False) -> None:
    u = urlsplit(url)
    if u.scheme not in (('https', 'http') if allow_http else ('https',)) or not u.hostname or u.username or u.password or u.fragment:
        raise ValueError('Judge must be an HTTPS echo URL without credentials or fragment; use --allow-http-judge explicitly for HTTP.')
    if any((ord(c) < 33 for c in url)):
        raise ValueError('Invalid judge URL')
    try:
        if u.port is not None and (not 1 <= u.port <= 65535):
            raise ValueError('Invalid judge port')
    except ValueError as exc:
        raise ValueError('Invalid judge port') from exc

def _authority(host: str, port: int) -> str:
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'

async def _tunnel(reader, writer, proxy: Proxy, host: str, port: int, use_tls: bool):
    target = _authority(host, port)
    if proxy.protocol in ('http', 'https'):
        if not use_tls:
            return
        auth = ''
        if proxy.username or proxy.password:
            raw = f'{proxy.username}:{proxy.password}'.encode()
            auth = 'Proxy-Authorization: Basic ' + base64.b64encode(raw).decode() + '\r\n'
        writer.write(f'CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n'.encode())
        await writer.drain()
        status, _ = await read_headers(reader)
        interim = 0
        while 100 <= status < 200:
            interim += 1
            if interim > 4:
                raise ProbeError('too_many_interim_responses')
            status, _ = await read_headers(reader)
        if not 200 <= status < 300:
            raise ProbeError(f'connect_status_{status}')
    elif proxy.protocol == 'socks5':
        authenticated = bool(proxy.username or proxy.password)
        writer.write(b'\x05\x01' + (b'\x02' if authenticated else b'\x00'))
        await writer.drain()
        reply = await reader.readexactly(2)
        if reply != (b'\x05\x02' if authenticated else b'\x05\x00'):
            raise ProbeError('socks5_auth_method_rejected')
        if authenticated:
            user, password = (proxy.username.encode(), proxy.password.encode())
            if not 1 <= len(user) <= 255 or not 1 <= len(password) <= 255:
                raise ProbeError('socks5_auth_length')
            writer.write(b'\x01' + bytes([len(user)]) + user + bytes([len(password)]) + password)
            await writer.drain()
            if await reader.readexactly(2) != b'\x01\x00':
                raise ProbeError('socks5_auth_failed')
        try:
            ip = ipaddress.ip_address(host)
            address = (b'\x01' if ip.version == 4 else b'\x04') + ip.packed
        except ValueError:
            domain = host.encode('idna')
            if not 1 <= len(domain) <= 255:
                raise ProbeError('target_hostname_too_long')
            address = b'\x03' + bytes([len(domain)]) + domain
        writer.write(b'\x05\x01\x00' + address + struct.pack('!H', port))
        await writer.drain()
        head = await reader.readexactly(4)
        if head[:3] != b'\x05\x00\x00':
            raise ProbeError(f'socks5_connect_rejected_{head[1]}')
        if head[3] == 1:
            await reader.readexactly(6)
        elif head[3] == 4:
            await reader.readexactly(18)
        elif head[3] == 3:
            length = (await reader.readexactly(1))[0]
            if not length:
                raise ProbeError('socks5_empty_bound_hostname')
            await reader.readexactly(length + 2)
        else:
            raise ProbeError('socks5_bad_address_type')
    elif proxy.protocol == 'socks4':
        if proxy.password:
            raise ProbeError('socks4_password_not_supported')
        user = proxy.username.encode()
        if b'\x00' in user or len(user) > 255:
            raise ProbeError('socks4_bad_userid')
        suffix = b''
        try:
            ip = ipaddress.ip_address(host)
            if ip.version != 4:
                raise ProbeError('socks4_ipv6_not_supported')
            address = ip.packed
        except ValueError:
            address = b'\x00\x00\x00\x01'
            suffix = host.encode('idna') + b'\x00'
        writer.write(b'\x04\x01' + struct.pack('!H', port) + address + user + b'\x00' + suffix)
        await writer.drain()
        reply = await reader.readexactly(8)
        if reply[:2] != b'\x00Z':
            raise ProbeError('socks4_connect_rejected')
    else:
        raise ProbeError('unsupported_proxy_protocol')


# ---- Selection ----

PROXY_TYPES = ('all', 'http', 'https', 'socks4', 'socks5')

def normalize_type(proxy_type: str) -> str:
    proxy_type = str(proxy_type).strip().lower()
    if proxy_type not in PROXY_TYPES:
        raise ValueError('proxy_type must be all, http, https, socks4, or socks5')
    return proxy_type

def candidate_matches(proxy, proxy_type: str) -> bool:
    if proxy_type == 'all':
        return True
    if proxy_type == 'https':
        return proxy.protocol in ('http', 'https')
    return proxy.protocol == proxy_type


# ---- Fast transport ----

@lru_cache(maxsize=64)
def tunnel_bytes(protocol, target):
    host, port = target
    if protocol == 'http':
        authority = _authority(host, port)
        return f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode('ascii')
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if protocol == 'socks4':
        if address and address.version != 4:
            raise ProbeError('socks4_ipv6_not_supported')
        packed = address.packed if address else b'\x00\x00\x00\x01'
        suffix = b'' if address else host.encode('idna') + b'\x00'
        return b'\x04\x01' + struct.pack('!H', port) + packed + b'\x00' + suffix
    if protocol == 'socks5':
        if address:
            packed = (b'\x01' if address.version == 4 else b'\x04') + address.packed
        else:
            name = host.encode('idna')
            if not 1 <= len(name) <= 255:
                raise ProbeError('target_hostname_too_long')
            packed = b'\x03' + bytes([len(name)]) + name
        return b'\x05\x01\x00' + packed + struct.pack('!H', port)
    raise ProbeError('unsupported_proxy_protocol')

class TunnelProtocol(asyncio.Protocol):
    """A small state machine: a future completes only on a full success reply."""

    def __init__(self, protocol, target, loop):
        self.kind = protocol
        self.request = tunnel_bytes(protocol, target)
        self.future = loop.create_future()
        self.transport = None
        self.buffer = bytearray()
        self.state = 'method' if protocol == 'socks5' else protocol
        self.interim = 0

    def connection_made(self, transport):
        self.transport = transport
        transport.write(b'\x05\x01\x00' if self.kind == 'socks5' else self.request)

    def connection_lost(self, exc):
        if not self.future.done():
            self.future.set_exception(exc or ProbeError('proxy_closed'))

    def _finish(self, error=None):
        if not self.future.done():
            if error:
                self.future.set_exception(error)
            else:
                self.future.set_result(None)
        self.buffer.clear()
        if self.transport:
            self.transport.pause_reading()

    def data_received(self, data):
        if self.future.done():
            return
        cap = MAX_HEADERS + 1 if self.kind == 'http' else 512
        self.buffer.extend(data[:max(0, cap - len(self.buffer))])
        try:
            while True:
                if self.state == 'http':
                    end = self.buffer.find(b'\r\n\r\n')
                    if end < 0:
                        if len(self.buffer) >= cap:
                            raise ProbeError('headers_too_large')
                        return
                    status, _ = decode_headers(bytes(self.buffer[:end + 4]))
                    del self.buffer[:end + 4]
                    if 100 <= status < 200:
                        self.interim += 1
                        if self.interim > 4:
                            raise ProbeError('too_many_interim_responses')
                        continue
                    if not 200 <= status < 300:
                        raise ProbeError(f'connect_status_{status}')
                    self._finish()
                    return
                if self.state == 'socks4':
                    if len(self.buffer) < 8:
                        return
                    if self.buffer[:2] != b'\x00Z':
                        raise ProbeError('socks4_connect_rejected')
                    self._finish()
                    return
                if self.state == 'method':
                    if len(self.buffer) < 2:
                        return
                    if self.buffer[:2] != b'\x05\x00':
                        raise ProbeError('socks5_auth_method_rejected')
                    del self.buffer[:2]
                    self.state = 'socks5'
                    self.transport.write(self.request)
                if self.state == 'socks5':
                    if len(self.buffer) < 4:
                        return
                    if self.buffer[:3] != b'\x05\x00\x00':
                        raise ProbeError(f'socks5_connect_rejected_{self.buffer[1]}')
                    kind = self.buffer[3]
                    if kind == 1:
                        needed = 10
                    elif kind == 4:
                        needed = 22
                    elif kind == 3:
                        if len(self.buffer) < 5:
                            return
                        if not self.buffer[4]:
                            raise ProbeError('socks5_empty_bound_hostname')
                        needed = 7 + self.buffer[4]
                    else:
                        raise ProbeError('socks5_bad_address_type')
                    if len(self.buffer) < needed:
                        return
                    self._finish()
                    return
        except (ProbeError, ValueError) as exc:
            self._finish(exc)


# ---- Response transport ----

# Small pages with a known body: a proxy only passes if the real page comes back.
CHECK_PAGES = {
    'http://www.msftconnecttest.com/connecttest.txt': b'Microsoft Connect Test',
    'http://detectportal.firefox.com/success.txt': b'success',
    'http://captive.apple.com/hotspot-detect.html': b'<HTML><HEAD><TITLE>Success</TITLE>',
    'https://captive.apple.com/hotspot-detect.html': b'<HTML><HEAD><TITLE>Success</TITLE>',
    'https://detectportal.firefox.com/success.txt': b'success',
    'https://www.cloudflare.com/cdn-cgi/trace': b'fl=',
    'https://1.1.1.1/cdn-cgi/trace': b'fl=',
}
DEFAULT_RESPONSE_URLS = {scheme: tuple(u for u in CHECK_PAGES if u.startswith(scheme + ':')) for scheme in ('http', 'https')}
STATUS_LINE = re.compile(b'HTTP/1\\.[01] ([0-9]{3})(?: [\\x09\\x20-\\x7e\\x80-\\xff]*)?\\r\\n\\Z')
MAX_STATUS_LINE = 4096

@dataclass(frozen=True, slots=True)
class ResponseTarget:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    socks4_host: str | None = None
    expect: bytes | None = None

@lru_cache(maxsize=64)
def response_target(url: str) -> ResponseTarget:
    if not isinstance(url, str) or not url or any((ord(c) <= 32 or ord(c) == 127 for c in url)):
        raise ValueError('Check URL must be an HTTP(S) URL without whitespace')
    u = urlsplit(url)
    if u.scheme not in ('http', 'https') or not u.hostname or u.username is not None or (u.password is not None) or u.fragment:
        raise ValueError('Check URL must be HTTP(S), without credentials or fragment')
    try:
        port = u.port or (443 if u.scheme == 'https' else 80)
        if u.port == 0:
            raise ValueError()
        host = u.hostname.encode('idna').decode('ascii')
        if len(host) > 253:
            raise ValueError()
    except (ValueError, UnicodeError) as exc:
        raise ValueError('Invalid check URL host or port') from exc
    path = quote(u.path or '/', safe="/%:@!$&'()*+,;=-._~")
    query = quote(u.query, safe="/%?:@!$&'()*+,;=-._~")
    path = urlunsplit(('', '', path, query, ''))
    normalized = urlunsplit((u.scheme, _authority(host, port), path, '', ''))
    return ResponseTarget(normalized, u.scheme, host, port, path)

def response_targets(urls=None, scheme='http', expect=None):
    if scheme not in DEFAULT_RESPONSE_URLS:
        raise ValueError('response_scheme must be http or https')
    if isinstance(urls, str):
        urls = [urls]
    built_in = urls is None
    targets = list(dict.fromkeys(replace(response_target(u), expect=CHECK_PAGES[u] if built_in else expect.encode() if expect else None)
                                 for u in (DEFAULT_RESPONSE_URLS[scheme] if built_in else urls)))
    # Test each type on the kind of page it is meant to load.
    targets = [t for t in targets if t.scheme == scheme] or targets
    if not targets:
        raise ValueError('At least one check URL is required')
    if scheme == 'https' and any((t.scheme != 'https' for t in targets)):
        raise ValueError('Checking https proxies needs an https:// check URL')
    return targets

async def resolve_targets(targets):
    """Resolve once per judge, not once per proxy; retain original Host/SNI."""

    async def resolve(target):
        try:
            async with asyncio.timeout(5):
                addresses = await asyncio.get_running_loop().getaddrinfo(target.host, target.port, family=socket.AF_INET, type=socket.SOCK_STREAM)
            if addresses:
                return replace(target, socks4_host=addresses[0][4][0])
        except (OSError, TimeoutError):
            pass
        return target
    return list(await asyncio.gather(*(resolve(target) for target in targets)))

@lru_cache(maxsize=128)
def response_request(target, absolute=False):
    path = target.url if absolute else target.path
    return f'GET {path} HTTP/1.1\r\nHost: {_authority(target.host, target.port)}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n'.encode('ascii')

class HTTP200Protocol(asyncio.Protocol):
    """One socket, bounded parser buffers and optional MemoryBIO target TLS."""

    def __init__(self, proxy_kind, target, loop, ssl_context):
        self.kind, self.target = (proxy_kind, target)
        self.context = ssl_context
        self.future = loop.create_future()
        self.transport = None
        self.buffer = bytearray()
        self.incoming = self.outgoing = self.tls = None
        self.tls_ready = False
        self.phase = 'proxy_connect'
        self.state = 'new'
        self.interim = 0

    def connection_made(self, transport):
        self.transport = transport
        self.phase = 'proxy_handshake'
        if self.kind in ('direct', 'http', 'https'):
            if self.kind != 'direct' and self.target.scheme == 'https':
                self.state = 'connect'
                transport.write(tunnel_bytes('http', (self.target.host, self.target.port)))
            else:
                self._ready()
        elif self.kind == 'socks5':
            self.state = 'method'
            transport.write(b'\x05\x01\x00')
        elif self.kind == 'socks4':
            self.state = 'socks4'
            transport.write(tunnel_bytes('socks4', (self.target.socks4_host or self.target.host, self.target.port)))
        else:
            self._finish(ProbeError('unsupported_proxy_protocol'))

    def connection_lost(self, exc):
        if not self.future.done():
            self._finish(exc or ProbeError('proxy_closed'))

    def _finish(self, error=None):
        if not self.future.done():
            if error is not None:
                self.future.set_exception(error)
            else:
                self.future.set_result(200)
        self.buffer.clear()
        if self.transport is not None:
            self.transport.abort()

    def _flush_tls(self):
        while self.outgoing.pending:
            self.transport.write(self.outgoing.read())

    def _ready(self, leftover=b''):
        self.buffer.clear()
        if self.target.scheme == 'https':
            self.state, self.phase = ('tls', 'target_tls')
            self.incoming, self.outgoing = (ssl.MemoryBIO(), ssl.MemoryBIO())
            self.tls = self.context.wrap_bio(self.incoming, self.outgoing, server_side=False, server_hostname=self.target.host)
            if leftover:
                self.incoming.write(leftover)
            self._drive_tls()
        else:
            self.state, self.phase = ('response', 'http_response')
            self.transport.write(response_request(self.target, self.kind in ('http', 'https')))
            if leftover:
                self._http_data(leftover)

    def _drive_tls(self):
        try:
            if not self.tls_ready:
                self.tls.do_handshake()
                self.tls_ready = True
                self.phase = 'http_response'
                self.tls.write(response_request(self.target))
            while not self.future.done():
                data = self.tls.read(16384)
                if not data:
                    raise ProbeError('proxy_closed')
                self._http_data(data)
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
            pass
        finally:
            if not self.future.done():
                self._flush_tls()

    def _http_data(self, data):
        self.buffer.extend(data[:max(0, MAX_HEADERS + 1 - len(self.buffer))])
        while not self.future.done():
            end = self.buffer.find(b'\r\n')
            if end < 0:
                if len(self.buffer) > MAX_STATUS_LINE:
                    raise ProbeError('http_status_line_too_large')
                return
            if end + 2 > MAX_STATUS_LINE:
                raise ProbeError('http_status_line_too_large')
            match = STATUS_LINE.fullmatch(bytes(self.buffer[:end + 2]))
            if match is None:
                raise ProbeError('invalid_http_status')
            status = int(match[1])
            if 100 <= status < 200 and status != 101:
                header_end = self.buffer.find(b'\r\n\r\n')
                if header_end < 0:
                    if len(self.buffer) > MAX_HEADERS:
                        raise ProbeError('headers_too_large')
                    return
                self.interim += 1
                if self.interim > 4:
                    raise ProbeError('too_many_interim_responses')
                del self.buffer[:header_end + 4]
                continue
            if status != 200:
                raise ProbeError(f'http_status_{status}')
            if self.target.expect is None or self._body_matches():
                self._finish()
            return

    def _body_matches(self):
        """True on a match, False if more data is needed; raises on a different page."""
        end = self.buffer.find(b'\r\n\r\n')
        if end < 0:
            if len(self.buffer) > MAX_HEADERS:
                raise ProbeError('headers_too_large')
            return False
        _, headers = decode_headers(bytes(self.buffer[:end + 4]))
        body = bytes(self.buffer[end + 4:end + 4 + 4096])
        if 'chunked' in headers.get('transfer-encoding', '').lower():
            size, line, body = body.partition(b'\r\n')
            if not line:
                if len(size) > 256:
                    raise ProbeError('invalid_chunk')
                return False
        expect = self.target.expect
        if body[:len(expect)] == expect:
            return True
        if expect.startswith(body) and headers.get('content-length', '') != str(len(body)):
            return False
        raise ProbeError('wrong_page')

    def data_received(self, data):
        if self.future.done():
            return
        try:
            if self.state == 'tls':
                self.incoming.write(data)
                self._drive_tls()
                return
            if self.state == 'response':
                self._http_data(data)
                return
            self.buffer.extend(data[:max(0, MAX_HEADERS + 1 - len(self.buffer))])
            while True:
                if self.state == 'connect':
                    end = self.buffer.find(b'\r\n\r\n')
                    if end < 0:
                        if len(self.buffer) > MAX_HEADERS:
                            raise ProbeError('headers_too_large')
                        return
                    status, _ = decode_headers(bytes(self.buffer[:end + 4]))
                    del self.buffer[:end + 4]
                    if 100 <= status < 200 and status != 101:
                        self.interim += 1
                        if self.interim > 4:
                            raise ProbeError('too_many_interim_responses')
                        continue
                    if not 200 <= status < 300:
                        raise ProbeError(f'connect_status_{status}')
                    self.interim = 0
                    self._ready(bytes(self.buffer))
                    return
                if self.state == 'method':
                    if len(self.buffer) < 2:
                        return
                    if self.buffer[:2] != b'\x05\x00':
                        raise ProbeError('socks5_auth_method_rejected')
                    del self.buffer[:2]
                    self.state = 'socks5'
                    self.transport.write(tunnel_bytes('socks5', (self.target.host, self.target.port)))
                if self.state == 'socks4':
                    if len(self.buffer) < 8:
                        return
                    if self.buffer[:2] != b'\x00Z':
                        raise ProbeError('socks4_connect_rejected')
                    self._ready(bytes(self.buffer[8:]))
                    return
                if self.state == 'socks5':
                    if len(self.buffer) < 4:
                        return
                    if self.buffer[:3] != b'\x05\x00\x00':
                        raise ProbeError(f'socks5_connect_rejected_{self.buffer[1]}')
                    atyp = self.buffer[3]
                    if atyp == 1:
                        needed = 10
                    elif atyp == 4:
                        needed = 22
                    elif atyp == 3:
                        if len(self.buffer) < 5:
                            return
                        if not self.buffer[4]:
                            raise ProbeError('socks5_empty_bound_hostname')
                        needed = 7 + self.buffer[4]
                    else:
                        raise ProbeError('socks5_bad_address_type')
                    if len(self.buffer) < needed:
                        return
                    self._ready(bytes(self.buffer[needed:]))
                    return
                return
        except (ProbeError, OSError, ValueError) as exc:
            self._finish(exc)

async def probe_response(proxy, target, *, timeout, ssl_context, connect_timeout=None):
    """Only the final website HTTP status 200 passes; no body is consumed."""
    started = time.monotonic()
    protocol = transport = writer = None
    connected, phase, engine = (False, 'proxy_connect', 'callback')
    error = os_errno = None
    status, http_status = ('http_200', None)
    limit = min(timeout, connect_timeout) if connect_timeout is not None else timeout
    try:
        async with asyncio.timeout(timeout):
            if proxy is not None and (proxy.username or proxy.password):
                import base64
                engine = 'streams'
                async with asyncio.timeout(limit):
                    reader, writer = await asyncio.open_connection(proxy.host, proxy.port, limit=MAX_HEADERS)
                connected = True
                if proxy.protocol == 'https':
                    phase = 'proxy_tls'
                    await writer.start_tls(ssl_context, server_hostname=proxy.host)
                phase = 'proxy_handshake'
                tunnel_host = target.socks4_host or target.host if proxy.protocol == 'socks4' else target.host
                await _tunnel(reader, writer, proxy, tunnel_host, target.port, target.scheme == 'https')
                if target.scheme == 'https':
                    phase = 'target_tls'
                    await writer.start_tls(ssl_context, server_hostname=target.host)
                phase = 'http_response'
                absolute = proxy.protocol in ('http', 'https') and target.scheme == 'http'
                request = response_request(target, absolute)
                if absolute:
                    auth = base64.b64encode(f'{proxy.username}:{proxy.password}'.encode())
                    request = request[:-2] + b'Proxy-Authorization: Basic ' + auth + b'\r\n\r\n'
                writer.write(request)
                await writer.drain()
                protocol = HTTP200Protocol('direct', target, asyncio.get_running_loop(), ssl_context)
                protocol.phase = phase
                while not protocol.future.done():
                    data = await reader.read(4096)
                    if not data:
                        raise ProbeError('proxy_closed')
                    protocol._http_data(data)
                await protocol.future
            else:
                loop = asyncio.get_running_loop()
                kind = proxy.protocol if proxy is not None else 'direct'
                protocol = HTTP200Protocol(kind, target, loop, ssl_context)
                host, port = (proxy.host, proxy.port) if proxy is not None else (target.socks4_host or target.host, target.port)
                outer_tls = proxy is not None and proxy.protocol == 'https'
                async with asyncio.timeout(limit):
                    transport, _ = await loop.create_connection(lambda: protocol, host, port, ssl=ssl_context if outer_tls else None, server_hostname=host if outer_tls else None)
                connected = True
                await protocol.future
            http_status = 200
    except TimeoutError:
        connected = connected or bool(protocol is not None and protocol.transport is not None)
        status = 'inconclusive'
        error = 'deadline_exceeded' if connected else 'connect_deadline_exceeded'
    except OSError as exc:
        os_errno = exc.errno
        local = exc.errno in {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM, errno.EADDRNOTAVAIL}
        uncertain = local or exc.errno in {errno.ETIMEDOUT, errno.ENETUNREACH, errno.EHOSTUNREACH}
        status = 'inconclusive' if uncertain else 'failed'
        error = 'local_resource_limit' if local else type(exc).__name__
    except (ProbeError, ValueError, asyncio.IncompleteReadError) as exc:
        status, error = ('failed', str(exc) if isinstance(exc, ProbeError) else type(exc).__name__)
        if error.startswith('http_status_') and error[12:].isdigit():
            http_status = int(error[12:])
    finally:
        if protocol is not None:
            if protocol.transport is not None:
                transport = protocol.transport
            phase = protocol.phase
            connected = connected or protocol.transport is not None
            if not protocol.future.done():
                protocol.future.cancel()
            elif not protocol.future.cancelled():
                protocol.future.exception()
        if transport is not None:
            transport.abort()
        if writer is not None:
            writer.close()
            writer.transport.abort()
    ok = status == 'http_200'
    return dict(proxy=proxy.uri() if proxy else 'direct', endpoint=proxy.endpoint if proxy else '', protocol=proxy.protocol if proxy else 'direct', ok=ok, status=status, validation_level='page_loaded', engine=engine, phase=phase, tcp_connected=connected, os_errno=os_errno, http_status=http_status, latency_ms=round((time.monotonic() - started) * 1000, 3), target=target.url, checked_at=time.time(), errors=[error] if error else [], tls_used=target.scheme == 'https', tls_verified=target.scheme == 'https' and ssl_context.verify_mode == ssl.CERT_REQUIRED, body_checked=target.expect is not None, exit_ips=[], anonymity='not_checked', cached=False, successes=int(ok), attempts=1, score=100 if ok else 0)


# ---- Judges: prove the exit IP and catch proxies that leak yours ----

# Plain HTTP judges echo the headers a proxy adds, so a leaked address shows up.
# HTTPS judges only see the exit address, but the certificate proves who answered.
# Every judge is tested directly first and unhealthy ones are left out.
HTTP_JUDGES = ('http://httpbin.org/get', 'http://azenv.net/', 'http://httpbingo.org/get',
               'http://www.proxy-listen.de/azenv.php', 'http://mojeip.net.pl/asdfa/azenv.php')
HTTPS_JUDGES = ('https://checkip.amazonaws.com/', 'https://www.cloudflare.com/cdn-cgi/trace',
                'https://api.ipify.org/', 'https://icanhazip.com/', 'https://httpbin.org/get')
DEFAULT_JUDGES = HTTP_JUDGES + HTTPS_JUDGES
IP_TOKEN = re.compile(r'(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w:]|\.\d)')
PRIMARY_IP = re.compile(r'(?:"(?:origin|ip)"\s*:\s*"|REMOTE_ADDR\s*=\s*|^ip=)([0-9A-Fa-f:.]+)', re.M)


def _ips(text):
    found = []
    for token in IP_TOKEN.findall(text):
        try:
            found.append(str(ipaddress.ip_address(token)))
        except ValueError:
            pass
    return list(dict.fromkeys(found))


def _primary_ip(text):
    match = PRIMARY_IP.search(text)
    if match:
        try:
            return str(ipaddress.ip_address(match[1]))
        except ValueError:
            pass
    return next(iter(_ips(text)), None)


class RateLimiter:
    def __init__(self, rate):
        self.interval = 1 / rate if rate else 0
        self.next_time = 0.0

    async def wait(self):
        if self.interval:
            now = time.monotonic()
            slot = max(now, self.next_time)
            self.next_time = slot + self.interval
            await asyncio.sleep(slot - now)


async def judge_probe(proxy, judge, *, timeout, ssl_context):
    """Fetch one judge page. proxy=None is the only direct path."""
    started = time.monotonic()
    nonce = uuid.uuid4().hex
    u = urlsplit(judge.url)
    query = urlencode(parse_qsl(u.query, keep_blank_values=True) + [('pf_nonce', nonce)])
    path = f'{u.path or "/"}?{query}'
    tls, writer = judge.scheme == 'https', None
    result = dict(ok=False, judge=judge.url, error=None, text='', nonce=False, judge_fault=False)
    try:
        async with asyncio.timeout(timeout):
            if proxy is None:
                # Candidates are IPv4, so learn the IPv4 address a proxy would leak.
                host = judge.socks4_host or judge.host
                reader, writer = await asyncio.open_connection(
                    host, judge.port, limit=MAX_HEADERS, ssl=ssl_context if tls else None,
                    server_hostname=judge.host if tls else None)
            else:
                outer = proxy.protocol == 'https'
                reader, writer = await asyncio.open_connection(
                    proxy.host, proxy.port, limit=MAX_HEADERS, ssl=ssl_context if outer else None,
                    server_hostname=proxy.host if outer else None)
                host = (judge.socks4_host or judge.host) if proxy.protocol == 'socks4' else judge.host
                await _tunnel(reader, writer, proxy, host, judge.port, tls)
                if tls:
                    await writer.start_tls(ssl_context, server_hostname=judge.host)
            authority, auth = _authority(judge.host, judge.port), ''
            if proxy is not None and proxy.protocol in ('http', 'https') and not tls:
                path = f'http://{authority}{path}'
                if proxy.username or proxy.password:
                    token = base64.b64encode(f'{proxy.username}:{proxy.password}'.encode()).decode()
                    auth = f'Proxy-Authorization: Basic {token}\r\n'
            writer.write((f'GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {USER_AGENT}\r\n'
                          f'Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n{auth}\r\n').encode('ascii'))
            await writer.drain()
            status, headers = await read_headers(reader)
            if status != 200:
                result['judge_fault'] = status == 429 or status >= 500
                raise ProbeError(f'judge_status_{status}')
            text = (await read_body(reader, headers)).decode('utf-8', 'replace')
            result.update(ok=True, text=text, nonce=nonce in text)
    except Exception as exc:
        if isinstance(exc, ProbeError):
            result['error'] = str(exc)
        elif isinstance(exc, TimeoutError):
            result['error'], result['judge_fault'] = 'judge_timeout', True
        elif isinstance(exc, ssl.SSLCertVerificationError):
            result['error'] = 'tls_certificate_rejected'
        else:
            result['error'] = type(exc).__name__
    finally:
        if writer is not None:
            writer.transport.abort()
    result['latency_ms'] = round((time.monotonic() - started) * 1000, 3)
    return result


class JudgePanel:
    def __init__(self, urls=None, *, timeout=8.0, checks=1, quorum=None, rate=20.0, ssl_context=None):
        quorum = checks if quorum is None else quorum
        if checks < 1 or not 1 <= quorum <= checks:
            raise ValueError('Require 1 <= quorum <= checks')
        self.urls = list(dict.fromkeys(urls or DEFAULT_JUDGES))
        self.timeout, self.checks, self.quorum = timeout, checks, quorum
        self.limiter = RateLimiter(rate)
        self.context = ssl_context or ssl.create_default_context()
        self.my_ips, self.pools, self.turn = set(), {'http': [], 'https': []}, 0

    async def prepare(self, kinds):
        judges = await resolve_targets([response_target(u) for u in self.urls])
        rows = await asyncio.gather(*(judge_probe(None, j, timeout=self.timeout, ssl_context=self.context) for j in judges))
        self.pools = {'http': [], 'https': []}
        for judge, row in zip(judges, rows):
            address = _primary_ip(row['text']) if row['ok'] else None
            if address and (judge.scheme == 'https' or row['nonce']):
                self.my_ips.add(address)
                self.pools[judge.scheme].append(judge)
        missing = [kind for kind in kinds if not self.pool(kind)]
        if missing:
            raise RuntimeError(f'No working judge site for {", ".join(missing)}. Check your connection, add --judge URL, or use --mode supersonic.')

    def pool(self, kind):
        if kind == 'http':
            return self.pools['http']
        if kind == 'https':
            return self.pools['https']
        return self.pools['https'] or self.pools['http']

    async def verify(self, kind, proxy):
        """Return (passed, error, exit_ips)."""
        pool, wins, exits, error = self.pool(kind), 0, [], None
        for index in range(self.checks):
            for _ in range(min(3, len(pool))):  # a judge's own outage is not the proxy's fault
                self.turn += 1
                judge = pool[self.turn % len(pool)]
                await self.limiter.wait()
                row = await judge_probe(proxy, judge, timeout=self.timeout, ssl_context=self.context)
                if not row['judge_fault']:
                    break
            error = row['error']
            if row['ok']:
                seen = _ips(row['text'])
                if self.my_ips.intersection(seen):
                    return False, 'leaks_your_ip', []
                if judge.scheme == 'http' and not row['nonce']:
                    error = 'judge_page_altered'
                elif not seen:
                    error = 'judge_page_has_no_ip'
                else:
                    wins += 1
                    exits.append(_primary_ip(row['text']))
            if wins >= self.quorum:
                return True, None, sorted(set(exits))
            if wins + self.checks - index - 1 < self.quorum:
                break
        return False, error or 'judge_failed', []


# ---- Self-tuning concurrency ----

DEFAULT_TUNNEL_TARGETS = ('httpbin.org:443', 'postman-echo.com:443', '1.1.1.1:443', '8.8.8.8:443')
TRANSIENT_ERRORS = frozenset({'proxy_closed', 'ConnectionResetError', 'ConnectionAbortedError', 'BrokenPipeError', 'IncompleteReadError', 'invalid_http_headers', 'connect_status_429', 'connect_status_500', 'connect_status_502', 'connect_status_503', 'connect_status_504', 'http_status_429', 'http_status_500', 'http_status_502', 'http_status_503', 'http_status_504', 'socks4_connect_rejected', 'socks5_connect_rejected_3', 'socks5_connect_rejected_4', 'socks5_connect_rejected_5'})
LOCAL_ERRNOS = frozenset({errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM, errno.EADDRNOTAVAIL})


def _is_mobile():
    import sys
    return 'ANDROID_ROOT' in os.environ or 'ANDROID_DATA' in os.environ or 'com.termux' in sys.prefix


def _raise_fd_limit(want):
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        need = want + 256 if hard == resource.RLIM_INFINITY else min(want + 256, hard)
        if soft != resource.RLIM_INFINITY and need > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (need, hard))
            return True
    except (ImportError, OSError, ValueError):
        pass
    return False


def socket_budget(requested):
    """Leave headroom against the descriptors this process may really open."""
    try:
        import resource
        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft != resource.RLIM_INFINITY:
            try:
                opened = len(os.listdir('/proc/self/fd'))
            except OSError:
                opened = 64
            requested = min(requested, max(1, soft - opened - max(128, soft // 10)))
    except (ImportError, AttributeError, OSError, ValueError):
        pass
    try:
        import selectors
        selector = getattr(asyncio.get_running_loop(), '_selector', None)
        if isinstance(selector, selectors.SelectSelector):
            requested = min(requested, 384 if os.name == 'nt' else 512)
    except RuntimeError:
        pass
    return requested


def _available_memory():
    """Memory programs can really use, counting cache the system would give back."""
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            if line.startswith('MemAvailable:'):
                free = int(line.split()[1]) * 1024
                break
        else:
            return 0
        limit = Path('/sys/fs/cgroup/memory.max')
        if limit.exists() and limit.read_text().strip() != 'max':
            used = int(Path('/sys/fs/cgroup/memory.current').read_text())
            free = min(free, max(0, int(limit.read_text()) - used))
        return free
    except (OSError, ValueError, IndexError):
        return 0


def auto_tuning(concurrency=None):
    mobile = _is_mobile()
    raised = _raise_fd_limit(4096 if mobile else 8192)
    free = _available_memory()
    memory = max(64, free // (128 * 1024)) if free else 8192
    ceiling = socket_budget(min(2048 if mobile else 8192, memory))
    if concurrency is not None:
        ceiling = min(ceiling, concurrency)
    return dict(start=min(64 if mobile else 256, ceiling), ceiling=ceiling, mobile=mobile,
                threshold=min(512 if mobile else 2048, ceiling), process_fd_limit_raised=raised)


class Governor:
    """Find the most connections this link can carry.

    It opens a small test connection to a known-good site twice a second.
    While those stay quick the limit climbs fast up to a threshold, then slowly.
    If they slow down or fail, the limit is cut. Dead proxies in the list are
    normal, so a rise in timeouts only counts when the test connection has also
    slowed down. Two total failures in a row mean the connection itself is gone:
    checking pauses until it returns.
    """
    TICK = 0.5

    def __init__(self, tuning, canaries, ct_min=2.0, ct_max=4.0):
        self.limit, self.ceiling = tuning['start'], tuning['ceiling']
        self.floor = min(16, self.ceiling)
        self.threshold = tuning['threshold']
        self.canaries, self.ct_min, self.ct_max = list(canaries), ct_min, max(ct_min, ct_max)
        self.active, self.hungry = 0, True
        self.wake = asyncio.Event()
        self.rtt = self.base_rtt = self.share = None
        self.recent = deque(maxlen=120)
        self.done = self.timeouts = self.local_errors = self.failures = self.hold = 0
        self.offline, self.last_ok = False, 0.0
        self.reason, self.events = 'start', Counter()

    def connect_timeout(self):
        """At least 2 s, which leaves room for one lost packet to be resent."""
        return self.ct_max if self.rtt is None else min(self.ct_max, max(self.ct_min, 0.8 + 8 * self.rtt))

    def note(self, connect_timed_out):
        self.done += 1
        self.timeouts += connect_timed_out

    async def _dial(self, address):
        started, writer = time.monotonic(), None
        try:
            async with asyncio.timeout(2):
                _, writer = await asyncio.open_connection(*address)
            return time.monotonic() - started
        except (OSError, TimeoutError):
            return None
        finally:
            if writer is not None:
                writer.transport.abort()

    async def sample(self):
        rtt = None
        for address in self.canaries[:3]:
            rtt = await self._dial(address)
            if rtt is not None:
                break
            self.canaries.append(self.canaries.pop(0))
        if rtt is None:
            self.failures += 1
            if self.base_rtt is not None and self.failures >= 2 and not self.offline:
                self.offline = True
                self.events['offline'] += 1
            return False
        self.failures, self.last_ok = 0, time.monotonic()
        if self.offline:
            self.offline, self.rtt = False, None
            self.recent.clear()
        self.recent.append(rtt)
        self.base_rtt = min(self.recent)
        self.rtt = rtt if self.rtt is None else 0.7 * self.rtt + 0.3 * rtt
        return True

    def cut(self, reason):
        self.limit = self.threshold = max(self.floor, int(self.limit * 0.6))
        self.hold, self.reason = 4, reason
        self.events[reason] += 1

    async def run(self):
        while True:
            before = time.monotonic()
            await asyncio.sleep(self.TICK)
            lag = time.monotonic() - before - self.TICK
            alive = await self.sample()
            share, spike = None, False
            if self.done >= 30:
                share = self.timeouts / self.done
                spike = self.share is not None and share > self.share + 0.25
                self.share = share if self.share is None else 0.8 * self.share + 0.2 * share
                self.done = self.timeouts = 0
            local, self.local_errors = self.local_errors, 0
            slow = self.rtt is not None and self.rtt > max(3 * self.base_rtt, self.base_rtt + 0.15)
            strained = self.rtt is not None and self.rtt > 1.5 * self.base_rtt + 0.02
            if self.hold and not local:
                self.hold -= 1
            elif local:
                self.cut('socket_limit')
            elif not alive and self.base_rtt is not None:
                self.cut('link_lost')
            elif slow:
                self.cut('link_slow')
            elif spike and strained:
                self.cut('timeouts')
            elif lag > 0.25:
                self.cut('cpu_busy')
            elif self.hungry and self.limit < self.ceiling and self.active >= 0.9 * self.limit:
                factor = 1.5 if self.limit < self.threshold else 1.12
                self.limit = min(self.ceiling, max(self.limit + 8, int(self.limit * factor)))
                self.reason = 'growing'
            self.wake.set()


# ---- Tunnel-only probe ----

async def probe_tunnel(proxy: Proxy, target: tuple[str, int], *, timeout: float, ssl_context: ssl.SSLContext, connect_timeout: float | None=None) -> dict:
    started = time.monotonic()
    writer = transport = protocol = None
    phase, engine = ('proxy_connect', 'callback')
    status, error = ('tunnel_open', None)
    os_errno = None
    connected = False
    connect_limit = min(timeout, connect_timeout) if connect_timeout is not None else timeout
    try:
        async with asyncio.timeout(timeout):
            if proxy.username or proxy.password or proxy.protocol == 'https':
                engine = 'streams'
                outer_tls = proxy.protocol == 'https'
                async with asyncio.timeout(connect_limit):
                    reader, writer = await asyncio.open_connection(proxy.host, proxy.port, limit=MAX_HEADERS)
                connected = True
                if outer_tls:
                    phase = 'proxy_tls'
                    await writer.start_tls(ssl_context, server_hostname=proxy.host)
                phase = 'proxy_handshake'
                await _tunnel(reader, writer, proxy, target[0], target[1], True)
            else:
                loop = asyncio.get_running_loop()
                protocol = TunnelProtocol(proxy.protocol, target, loop)
                async with asyncio.timeout(connect_limit):
                    transport, _ = await loop.create_connection(lambda: protocol, proxy.host, proxy.port)
                connected = True
                phase = 'proxy_handshake'
                await protocol.future
    except TimeoutError:
        connected = connected or bool(protocol is not None and protocol.transport is not None)
        status = 'inconclusive'
        error = 'deadline_exceeded' if connected else 'connect_deadline_exceeded'
    except OSError as exc:
        os_errno = exc.errno
        local = exc.errno in {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM, errno.EADDRNOTAVAIL}
        uncertain = local or exc.errno in {errno.ETIMEDOUT, errno.ENETUNREACH, errno.EHOSTUNREACH}
        status, error = ('inconclusive' if uncertain else 'failed', 'local_resource_limit' if local else type(exc).__name__)
    except (ProbeError, asyncio.IncompleteReadError, ValueError) as exc:
        status, error = ('failed', str(exc) if isinstance(exc, ProbeError) else type(exc).__name__)
    finally:
        if protocol is not None:
            if protocol.transport is not None:
                transport = protocol.transport
            if not protocol.future.done():
                protocol.future.cancel()
            elif not protocol.future.cancelled():
                protocol.future.exception()
        if transport is not None:
            transport.abort()
        if writer is not None:
            writer.close()
            writer.transport.abort()
    ok = status == 'tunnel_open'
    if protocol is not None and protocol.transport is not None:
        connected = True
        phase = 'proxy_handshake'
    return dict(proxy=proxy.uri(), endpoint=proxy.endpoint, protocol=proxy.protocol, ok=ok, status=status, validation_level='proxy_reported_tunnel', engine=engine, phase=phase, tcp_connected=connected, os_errno=os_errno, latency_ms=round((time.monotonic() - started) * 1000, 3), target=f'[{target[0]}]:{target[1]}' if ':' in target[0] else f'{target[0]}:{target[1]}', checked_at=time.time(), errors=[error] if error else [], tls_verified=False, exit_ips=[], anonymity='not_checked', cached=False, successes=int(ok), attempts=1, score=100 if ok else 0)


# ---- Checking engine ----

async def _callback(callback, *values):
    if callback is not None:
        result = callback(*values)
        if inspect.isawaitable(result):
            await result


def _number(name, value, *, minimum=0, integer=False):
    if isinstance(value, bool) or (integer and not isinstance(value, int)):
        raise ValueError(f"{name} must be {'an integer' if integer else 'a number'}")
    if not isinstance(value, (int, float)) or not math.isfinite(value) or value < minimum:
        raise ValueError(f'{name} must be finite and >= {minimum}')


def tunnel_target(value):
    try:
        u = urlsplit('//' + value)
        if any(ord(c) <= 32 for c in value) or not u.hostname or not u.port or u.username or u.password or u.path or u.query or u.fragment:
            raise ValueError()
        return u.hostname.encode('idna').decode('ascii'), u.port
    except (ValueError, TypeError) as exc:
        raise ValueError('Target must be HOST:PORT or [IPv6]:PORT') from exc


class _Endpoint:
    __slots__ = ('name', 'jobs', 'source', 'tries')

    def __init__(self, name, source):
        self.name, self.jobs, self.source, self.tries = name, [], source, 0


class Engine:
    """One scheduler for every type.

    Each IP:PORT is dialled once: if the host is dead, the other types for the
    same endpoint are skipped instead of waiting for the same timeout again.
    """
    READY_MAX = 8192

    def __init__(self, kinds, *, method='response', target=None, check_urls=None, expect=None, timeout=10.0,
                 connect_timeout=None, concurrency=None, rate=0, count=0, panel=None, ssl_context=None,
                 on_proxy=None, on_result=None, on_progress=None):
        for name, value, low, integer in (('timeout', timeout, 0.001, False), ('rate', rate, 0, False), ('count', count, 0, True)):
            _number(name, value, minimum=low, integer=integer)
        if connect_timeout is not None:
            _number('connect_timeout', connect_timeout, minimum=0.001)
        if concurrency is not None:
            _number('concurrency', concurrency, minimum=1, integer=True)
        if method not in ('response', 'tunnel'):
            raise ValueError('method must be response or tunnel')
        self.kinds, self.method, self.target = tuple(kinds), method, target
        self.timeout, self.fixed_ct, self.rate, self.count = timeout, connect_timeout, rate, count
        self.concurrency, self.panel = concurrency, panel
        self.on_proxy, self.on_result, self.on_progress = on_proxy, on_result, on_progress
        self.context = ssl_context or ssl.create_default_context()
        self.targets = {}
        if method == 'tunnel':
            addresses = [tunnel_target(target)] if target else [tunnel_target(t) for t in DEFAULT_TUNNEL_TARGETS]
            self.targets = {kind: addresses for kind in self.kinds}
        else:
            if target:
                raise ValueError('target needs method="tunnel"; use check_urls for page checks')
            for kind in self.kinds:
                self.targets[kind] = response_targets(check_urls, 'https' if kind == 'https' else 'http', expect)
        self.ready, self.live, self.dead = deque(), {}, set()
        self.room, self.source_done, self.stop = asyncio.Event(), False, asyncio.Event()
        self.results = {kind: {} for kind in self.kinds}
        self.judging = asyncio.Queue()
        self.source_stats = {}
        self.errors, self.turn, self.network_ok = Counter(), 0, True
        self.stats = dict(queued=0, checked=0, passed=0, dead_skipped=0, peak_active=0, judged=0,
                          leaks_dropped=0, requeued=0, local_resource_errors=0)
        self.gov = None

    # -- feeding --

    async def add(self, kinds, proxy, source=None):
        while len(self.ready) >= self.READY_MAX:
            self.room.clear()
            await self.room.wait()
        name = proxy.endpoint
        self.stats['queued'] += len(kinds)
        if name in self.dead:
            self._skip_dead(len(kinds), source)
            return
        endpoint = self.live.get(name)
        if endpoint is None:
            endpoint = self.live[name] = _Endpoint(name, source)
            self.ready.append(endpoint)
            self.gov.wake.set()
        endpoint.jobs.extend((kind, proxy) for kind in kinds)

    def finish(self):
        self.source_done = True
        self.gov.wake.set()

    def _skip_dead(self, amount, source):
        self.stats['checked'] += amount
        self.stats['dead_skipped'] += amount
        self._tally(source, amount, 0)

    def _tally(self, source, checked, passed):
        if source is not None:
            row = self.source_stats.setdefault(source, [0, 0])
            row[0] += checked
            row[1] += passed

    def full(self, kind):
        return bool(self.count) and len(self.results[kind]) >= self.count

    # -- probing --

    async def _fast(self, kind, proxy, started):
        self.turn += 1
        targets, row = self.targets[kind], None
        for attempt in range(2):
            target = targets[(self.turn + attempt) % len(targets)]
            limit = self.fixed_ct if self.fixed_ct is not None else self.gov.connect_timeout()
            probe = probe_response if self.method == 'response' else probe_tunnel
            row = await probe(proxy, target, timeout=self.timeout, ssl_context=self.context, connect_timeout=limit)
            row['attempts'] = attempt + 1
            slow_site = 'deadline_exceeded' in row['errors'] and row['phase'] == 'http_response' and len(targets) > 1
            if row['ok'] or not row['tcp_connected'] or not (slow_site or TRANSIENT_ERRORS.intersection(row['errors'])):
                break
            await asyncio.sleep(0.3)
        return row

    async def _work(self, endpoint):
        index = 0
        while index < len(endpoint.jobs):  # jobs can grow while this runs
            kind, proxy = endpoint.jobs[index]
            if self.full(kind):
                index += 1
                continue
            started = time.monotonic()
            row = await self._fast(kind, proxy, started)
            local = 'local_resource_limit' in row['errors']
            timed_out = row['status'] == 'inconclusive' and not row['tcp_connected'] and not local
            lost_link = timed_out and self.gov.base_rtt is not None and (self.gov.offline or self.gov.last_ok < started)
            if (local or lost_link) and endpoint.tries < 5:
                # Our side failed, not the proxy: put it back.
                endpoint.jobs = endpoint.jobs[index:]
                endpoint.tries += 1
                self.gov.local_errors += local
                self.stats['local_resource_errors'] += local
                self.stats['requeued'] += 1
                self.ready.append(endpoint)
                return
            index += 1
            self.gov.note(timed_out)
            self.stats['checked'] += 1
            row['selected_type'] = kind
            if row['ok'] and self.panel is not None:
                self.judging.put_nowait((kind, proxy, row, endpoint.source))
            else:
                await self._settle(kind, proxy, row, endpoint.source)
            if not row['tcp_connected']:
                self.dead.add(endpoint.name)
                self._skip_dead(len(endpoint.jobs) - index, endpoint.source)
                break
        self.live.pop(endpoint.name, None)

    async def _settle(self, kind, proxy, row, source):
        self.errors.update(row['errors'])
        good = row['ok'] and not self.full(kind) and proxy.endpoint not in self.results[kind]
        self._tally(source, 1, int(good))
        await _callback(self.on_result, row)
        if good:
            self.results[kind][proxy.endpoint] = row['latency_ms']
            self.stats['passed'] += 1
            await _callback(self.on_proxy, kind, proxy.endpoint)
            if self.count and all(self.full(k) for k in self.kinds):
                self.stop.set()
                self.gov.wake.set()

    async def _judge_worker(self):
        while True:
            kind, proxy, row, source = await self.judging.get()
            try:
                if not self.full(kind):
                    passed, error, exits = await self.panel.verify(kind, proxy)
                    self.stats['judged'] += 1
                    self.stats['leaks_dropped'] += error == 'leaks_your_ip'
                    row.update(ok=passed, exit_ips=exits, validation_level='judge_verified')
                    if not passed:
                        row.update(status='failed', errors=[error])
                    await self._settle(kind, proxy, row, source)
            finally:
                self.judging.task_done()

    # -- running --

    async def prepare(self):
        """Test the pages directly, so a broken page never fails good proxies."""
        await _callback(self.on_progress, '[setup] testing check pages' + (' and judge sites' if self.panel else ''))
        if self.method == 'response':
            unique = list(dict.fromkeys(t for group in self.targets.values() for t in group))
            resolved = dict(zip(unique, await resolve_targets(unique)))
            rows = await asyncio.gather(*(probe_response(None, t, timeout=min(6, self.timeout), ssl_context=self.context) for t in resolved.values()))
            healthy = {old for (old, _), row in zip(resolved.items(), rows) if row['ok']}
            self.network_ok = bool(healthy)
            for kind, group in self.targets.items():
                usable = [resolved[t] for t in group if t in healthy]
                if not usable:
                    await _callback(self.on_progress, f'[setup] warning: no {kind} check page loaded without a proxy; trying them anyway')
                self.targets[kind] = usable or [resolved[t] for t in group]
            canaries = [(t.socks4_host or t.host, t.port) for group in self.targets.values() for t in group]
        else:
            canaries = [address for group in self.targets.values() for address in group]
        canaries = list(dict.fromkeys(canaries + [('1.1.1.1', 443), ('8.8.8.8', 443)]))
        tuning = auto_tuning(self.concurrency)
        self.gov = Governor(tuning, canaries, ct_min=min(2.0, self.timeout), ct_max=min(4.0, self.timeout))
        self.stats.update(mobile=tuning['mobile'], ceiling=tuning['ceiling'], process_fd_limit_raised=tuning['process_fd_limit_raised'])
        for _ in range(3):
            await self.gov.sample()
        self.gov.offline, self.gov.failures = False, 0
        if self.panel is not None:
            await self.panel.prepare(self.kinds)

    def progress_line(self, started):
        s, gov = self.stats, self.gov
        speed = s['checked'] / max(time.monotonic() - started, 0.001)
        found = ' '.join(f'{kind}:{len(self.results[kind])}' for kind in self.kinds)
        line = f"[check] {found} | {s['checked']}/{s['queued']} checked, {speed:.0f}/s | {gov.active}/{gov.limit} open"
        if self.panel is not None:
            line += f' | {self.judging.qsize()} awaiting judge'
        if gov.offline:
            line += ' | connection lost, paused'
        elif self.source_done and speed:
            left = int((s['queued'] - s['checked']) / speed)
            line += f' | about {left // 60}m{left % 60:02d}s left'
        return line

    async def run(self, feed):
        """feed(engine) is a coroutine function that calls engine.add()."""
        if self.gov is None:
            await self.prepare()
        gov, tasks, started = self.gov, set(), time.monotonic()
        next_start = next_progress = 0.0
        failure = []

        async def producer():
            try:
                await feed(self)
            except Exception as exc:
                failure.append(exc)
            finally:
                self.finish()

        def done(task):
            tasks.discard(task)
            gov.active -= 1
            gov.wake.set()
            if not task.cancelled() and task.exception() is not None:
                failure.append(task.exception())

        helpers = [asyncio.create_task(gov.run()), asyncio.create_task(producer())]
        judges = [asyncio.create_task(self._judge_worker()) for _ in range(64 if self.panel else 0)]
        try:
            while not self.stop.is_set() and not failure:
                now, admitted = time.monotonic(), 0
                gov.hungry = bool(self.ready)
                while self.ready and gov.active < gov.limit and not gov.offline and admitted < 256:
                    if self.rate:
                        if now < next_start:
                            break
                        next_start = max(next_start, now - 0.1) + 1 / self.rate
                    task = asyncio.create_task(self._work(self.ready.popleft()))
                    tasks.add(task)
                    gov.active += 1
                    admitted += 1
                    task.add_done_callback(done)
                self.stats['peak_active'] = max(self.stats['peak_active'], gov.active)
                if len(self.ready) < self.READY_MAX // 2:
                    self.room.set()
                if now >= next_progress:
                    await _callback(self.on_progress, self.progress_line(started))
                    next_progress = now + 1
                if self.source_done and not self.ready and not gov.active and not self.judging._unfinished_tasks:
                    break
                for task in judges:
                    if task.done():
                        failure.append(task.exception() or RuntimeError('judge worker stopped'))
                if admitted == 256:
                    await asyncio.sleep(0)
                    continue
                gov.wake.clear()
                delay = 0.25
                if self.rate and self.ready and gov.active < gov.limit:
                    delay = min(delay, max(0.001, next_start - time.monotonic()))
                try:
                    async with asyncio.timeout(delay):
                        await gov.wake.wait()
                except TimeoutError:
                    pass
        finally:
            everything = [*helpers, *judges, *tasks]
            for task in everything:
                task.cancel()
            await asyncio.gather(*everything, return_exceptions=True)
        if failure:
            raise failure[0]
        seconds = time.monotonic() - started
        await _callback(self.on_progress, self.progress_line(started))
        self.stats.update(seconds=seconds, checks_per_second=self.stats['checked'] / max(seconds, 1e-6), errors=dict(self.errors),
                          governor=dict(final_limit=gov.limit, ceiling=gov.ceiling, reason=gov.reason, base_rtt_ms=round((gov.base_rtt or 0) * 1000), events=dict(gov.events)))
        return self.stats

    async def recheck(self):
        """Test every pass once more and drop the ones that already died."""
        slots = asyncio.Semaphore(max(16, min(256, self.gov.limit)))
        dropped = 0

        async def again(kind, name):
            nonlocal dropped
            async with slots:
                row = await self._fast(kind, parse_proxy(name, 'http' if kind == 'https' else kind, True), 0)
            if row['ok']:
                self.results[kind][name] = (self.results[kind][name] + row['latency_ms']) / 2
            else:
                del self.results[kind][name]
                dropped += 1
        await _callback(self.on_progress, '[recheck] testing every pass a second time')
        await asyncio.gather(*(again(kind, name) for kind in self.kinds for name in list(self.results[kind])))
        await _callback(self.on_progress, f'[recheck] dropped {dropped} that stopped working')

    def ordered(self, kind):
        """Fastest first."""
        return sorted(self.results[kind], key=self.results[kind].get)


async def check_supersonic(proxies, *, target=None, concurrency=None, timeout=10.0, rate=0, count=0, on_result=None, on_proxy=None,
                           on_progress=None, ssl_context=None, method='response', check_urls=None, expect=None,
                           response_scheme='http', connect_timeout=None, **_ignored):
    """Check Proxy objects (iterable or async iterable) and return statistics."""
    def kind_of(proxy):
        if not isinstance(proxy, Proxy):
            raise ValueError('check_supersonic expects Proxy objects; use parse_proxy for strings')
        family = proxy.protocol in ('http', 'https')
        return ('https' if response_scheme == 'https' else 'http') if family else proxy.protocol
    kinds = ('https' if response_scheme == 'https' else 'http', 'socks4', 'socks5')
    receive = (lambda kind, endpoint: on_proxy(endpoint)) if on_proxy else None
    engine = Engine(kinds, method=method, target=target, check_urls=check_urls, expect=expect, timeout=timeout,
                    connect_timeout=connect_timeout, concurrency=concurrency, rate=rate, ssl_context=ssl_context,
                    on_proxy=receive, on_result=on_result, on_progress=on_progress)

    async def feed(engine):
        if hasattr(proxies, '__aiter__'):
            async for proxy in proxies:
                await engine.add([kind_of(proxy)], proxy)
        else:
            for proxy in proxies:
                await engine.add([kind_of(proxy)], proxy)
    if count:
        _number('count', count, integer=True)
        found = set()
        inner = engine.on_proxy

        async def limited(kind, endpoint):
            found.add(endpoint)
            await _callback(inner, kind, endpoint)
            if len(found) >= count:
                engine.stop.set()
                engine.gov.wake.set()
        engine.on_proxy = limited
    return await engine.run(feed)


# ---- Collecting candidates ----

class _SourceRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urlsplit(newurl)
        if u.scheme not in ('https', 'http') or not u.hostname or u.username or u.password or (urlsplit(req.full_url).scheme == 'https' and u.scheme != 'https'):
            raise ValueError('Unsafe source redirect')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _download_source(url, timeout, max_bytes):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _SourceRedirect())
    request = urllib.request.Request(url, headers={'User-Agent': USER_AGENT, 'Accept-Encoding': 'gzip'})
    for attempt in range(2):
        try:
            with opener.open(request, timeout=timeout) as response:
                body = response.read(max_bytes + 1)
                if response.headers.get('Content-Encoding', '').lower() == 'gzip':
                    with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
                        body = stream.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise ValueError('source_too_large')
            return body.decode('utf-8-sig', errors='replace')
        except urllib.error.HTTPError as exc:
            if attempt or exc.code < 500:
                raise
        except (urllib.error.URLError, OSError, EOFError):
            if attempt:
                raise
        time.sleep(0.5)


async def _in_thread(function, *args):
    """Like asyncio.to_thread, but never holds up Ctrl+C or exit."""
    loop = asyncio.get_running_loop()
    future = loop.create_future()

    def deliver(value, error):
        if not future.done():
            future.set_exception(error) if error else future.set_result(value)

    def work():
        value = error = None
        try:
            value = function(*args)
        except Exception as exc:
            error = exc
        try:
            loop.call_soon_threadsafe(deliver, value, error)
        except RuntimeError:
            pass
    threading.Thread(target=work, daemon=True).start()
    return await future


class History:
    """Remembers last run's working proxies and which lists were worth reading."""

    def __init__(self, path):
        self.path, self.good, self.sources = Path(path), {}, {}
        try:
            data = json.loads(self.path.read_text(encoding='utf-8'))
            self.good = {k: [str(x) for x in v] for k, v in data['good'].items()}
            self.sources = {str(k): [int(n) for n in v][:3] for k, v in data['sources'].items() if len(v) == 3}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            pass

    def rank(self, row):
        checked, passed, failures = self.sources.get(row['url'], (0, 0, 0))
        return failures >= 3, -(passed + 2) / (checked + 100)

    def record(self, results, engine, fetched):
        for kind, names in results.items():
            if names:
                self.good[kind] = names[:5000]
        for url, worked in fetched.items():
            row = self.sources.setdefault(url, [0, 0, 0])
            row[2] = 0 if worked else row[2] + 1
        for url, (checked, passed) in engine.source_stats.items():
            row = self.sources.setdefault(url, [0, 0, 0])
            # Halve the past so a list that goes stale loses its place.
            row[0], row[1] = row[0] // 2 + checked, row[1] // 2 + passed
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            _replace_file(self.path, json.dumps(dict(good=self.good, sources=self.sources)))
        except OSError:
            pass


def _replace_file(path, text):
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(text, encoding='utf-8')
    os.replace(temporary, path)


class Collector:
    """Download every list once and hand each candidate to the types it fits."""

    def __init__(self, kinds, rows, input_files=(), *, max_candidates=250000, max_source_bytes=12000000, source_timeout=12.0,
                 fetch_concurrency=8, allow_private=False, ipv4_only=True, seed=None, history=None, quick=False, on_progress=None):
        self.quick, self.postponed = quick, deque()
        self.kinds, self.inputs, self.history = tuple(kinds), [Path(p) for p in input_files], history
        self.max, self.max_bytes, self.timeout, self.workers = max_candidates, max_source_bytes, source_timeout, fetch_concurrency
        self.allow_private, self.ipv4_only = allow_private, ipv4_only
        self.random, self.on_progress = random.Random(seed), on_progress
        # An "https" list means HTTP proxies that support CONNECT.
        self.routes = {'http': [k for k in self.kinds if k in ('http', 'https')], 'socks4': [k for k in self.kinds if k == 'socks4'],
                       'socks5': [k for k in self.kinds if k == 'socks5']}
        self.groups = {}
        for row in rows:
            if row['protocol'] == 'auto' or self.routes['http' if row['protocol'] == 'https' else row['protocol']]:
                self.groups.setdefault(row['url'], []).append(row)
        self.seen, self.counts, self.fetched = set(), Counter(), {}

    def _parse(self, text, row):
        parsed, found = extract(text, row['protocol'], row['format'], allow_private=self.allow_private, limit=self.max * 3), {}
        for proxy in parsed:
            if proxy.username or proxy.password or (self.ipv4_only and ':' in proxy.host):
                continue
            if proxy.protocol == 'https':
                proxy = replace(proxy, protocol='http')
            if self.routes[proxy.protocol]:
                found[proxy] = None
        found = list(found)
        self.random.shuffle(found)
        return found

    async def _publish(self, text, row, sink, postpone=False):
        parsed = await _in_thread(self._parse, text, row)
        if postpone and len(parsed) > DUMP_SIZE:
            # Giant dumps are mostly dead: read them after every smaller list, or not at all with quick.
            if not self.quick:
                self.postponed.append((await _in_thread(zlib.compress, text.encode(), 1), row))
            return
        for proxy in parsed:
            key = (proxy.protocol, proxy.endpoint)
            if key in self.seen:
                continue
            kinds = [k for k in self.routes[proxy.protocol] if self.counts[k] < self.max]
            if kinds:
                self.seen.add(key)
                self.counts.update(kinds)
                await sink(kinds, proxy, row.get('url'))

    async def feed(self, sink):
        if self.history is not None:
            for kind in self.kinds:
                old = '\n'.join(self.history.good.get(kind, ()))
                await self._publish(old, dict(protocol='http' if kind == 'https' else kind, format='text'), sink)
        for path in self.inputs:
            if path.stat().st_size > self.max_bytes:
                raise ValueError(f'Input is larger than --source-max-mb: {path}')
            text = await _in_thread(lambda p=path: p.read_text(encoding='utf-8-sig', errors='replace'))
            await self._publish(text, dict(protocol='auto', format='auto'), sink)
        rank = self.history.rank if self.history is not None else lambda row: 0
        jobs = deque(sorted(self.groups.values(), key=lambda group: rank(group[0])))

        async def worker():
            while jobs and any(self.counts[k] < self.max for k in self.kinds):
                group = jobs.popleft()
                url, error = group[0]['url'], None
                try:
                    text = await _in_thread(_download_source, url, self.timeout, self.max_bytes)
                    self.fetched[url] = True
                    for row in group:
                        await self._publish(text, row, sink, postpone=True)
                except (urllib.error.URLError, OSError, ValueError, EOFError) as exc:
                    self.fetched[url] = False
                    error = f'HTTP {exc.code}' if isinstance(exc, urllib.error.HTTPError) else type(exc).__name__
                if error:
                    await _callback(self.on_progress, f'[source] {urlsplit(url).hostname} skipped: {error} ({url})')
        async with asyncio.TaskGroup() as group:
            for _ in range(min(self.workers, len(jobs))):
                group.create_task(worker())
        while self.postponed and any(self.counts[k] < self.max for k in self.kinds):
            packed, row = self.postponed.popleft()
            await self._publish(zlib.decompress(packed).decode(), row, sink)
        worked = sum(self.fetched.values())
        await _callback(self.on_progress, f'[sources] {worked}/{len(self.groups)} lists loaded; {len(self.seen)} different candidates')


# ---- Public API ----

def _registry(sources, expanded):
    rows = []
    for row in source_catalog(expanded) if sources is None else sources:
        if not isinstance(row, dict):
            raise ValueError('Each source must be a dictionary')
        u = urlsplit(row.get('url', ''))
        if u.scheme not in ('https', 'http') or not u.hostname or u.username or u.password:
            raise ValueError('Invalid source URL')
        row = dict(row, protocol=row.get('protocol', 'auto'), format=row.get('format', 'auto'))
        if row['protocol'] not in ('auto', *PROTOCOLS):
            raise ValueError('Invalid source protocol')
        if row['format'] not in ('auto', 'text', 'csv', 'csv_rows', 'json', 'html', 'web_html'):
            raise ValueError('Invalid source format')
        rows.append(row)
    return rows


async def get_many_async(types, *, count=0, check=True, sources=None, expanded=False, quick=False, input_files=(), concurrency=None,
                         fetch_concurrency=8, timeout=8.0, source_timeout=12.0, max_candidates=250000, max_source_bytes=12000000,
                         rate=20.0, checks=1, quorum=None, judges=None, allow_private=False, ipv4_only=True, seed=None,
                         on_progress=None, on_proxy=None, on_result=None, ssl_context=None, supersonic=False, supersonic_method='response',
                         target=None, check_urls=None, expect=None, tunnel_timeout=10.0, tunnel_rate=0, connect_timeout=None,
                         recheck=False, history=None):
    """Collect and check several types in one pass. Returns {type: [IP:PORT, ...]}, fastest first.

    supersonic=False (verified) runs the fast check on everything, then sends the
    survivors through a judge site that confirms the exit IP and drops any proxy
    exposing your own. supersonic=True stops after the fast check.
    on_proxy(type, endpoint) fires as soon as each proxy passes.
    """
    kinds = []
    for kind in [types] if isinstance(types, str) else types:
        kinds.extend(PROTOCOLS if normalize_type(kind) == 'all' else [normalize_type(kind)])
    kinds = list(dict.fromkeys(kinds))
    if not kinds:
        raise ValueError('Select at least one proxy type')
    for name, value, low, integer in (('count', count, 0, True), ('max_candidates', max_candidates, 1, True), ('fetch_concurrency', fetch_concurrency, 1, True),
                                      ('max_source_bytes', max_source_bytes, 1, True), ('checks', checks, 1, True), ('timeout', timeout, 0.001, False),
                                      ('source_timeout', source_timeout, 0.001, False), ('rate', rate, 0, False)):
        _number(name, value, minimum=low, integer=integer)
    if supersonic and not check:
        raise ValueError('supersonic and check=False are mutually exclusive')
    memory = History(history) if history and check else None
    collector = Collector(kinds, _registry(sources, expanded), input_files, max_candidates=max_candidates, max_source_bytes=max_source_bytes,
                          source_timeout=source_timeout, fetch_concurrency=fetch_concurrency, allow_private=allow_private, ipv4_only=ipv4_only,
                          seed=seed, history=memory, quick=quick, on_progress=on_progress)
    if not check:
        found = {kind: {} for kind in kinds}

        async def keep(names, proxy, source):
            for kind in names:
                if (not count or len(found[kind]) < count) and proxy.endpoint not in found[kind]:
                    found[kind][proxy.endpoint] = None
                    await _callback(on_proxy, kind, proxy.endpoint)
        await collector.feed(keep)
        return {kind: list(names) for kind, names in found.items()}
    panel = None if supersonic else JudgePanel(judges, timeout=timeout, checks=checks, quorum=quorum, rate=rate, ssl_context=ssl_context)
    engine = Engine(kinds, method=supersonic_method if supersonic else 'response', target=target, check_urls=check_urls, expect=expect,
                    timeout=tunnel_timeout, connect_timeout=connect_timeout, concurrency=concurrency, rate=tunnel_rate, count=count,
                    panel=panel, ssl_context=ssl_context, on_proxy=on_proxy, on_result=on_result, on_progress=on_progress)
    await engine.run(lambda e: collector.feed(e.add))
    if not collector.seen:
        raise RuntimeError('No candidates were found. Check your connection or your input file.')
    if not engine.network_ok and not engine.stats['passed']:
        raise RuntimeError('No check page loaded, with or without a proxy. Check your connection, or sign in to the Wi-Fi network if it has a login page.')
    if recheck:
        await engine.recheck()
    results = {kind: engine.ordered(kind) for kind in kinds}
    if memory is not None:
        memory.record(results, engine, collector.fetched)
    s = engine.stats
    await _callback(on_progress, f"[done] {s['checked']} checks in {s['seconds']:.0f}s ({s['checks_per_second']:.0f}/s); {s['dead_skipped']} skipped as already dead; "
                    f"up to {s['peak_active']} open at once" + (f"; {s['leaks_dropped']} dropped for exposing your IP" if panel else ''))
    return results


async def get_proxies_async(proxy_type='socks5', *, on_proxy=None, **options):
    """Return IP:PORT strings for one type, or for "all" combined; fastest first within each type."""
    seen = set()

    async def receive(kind, endpoint):
        if endpoint not in seen:
            seen.add(endpoint)
            await _callback(on_proxy, endpoint)
    for old in ('fast_window', 'slow_slots', 'allow_http_judge'):  # accepted from 1.4, no longer needed
        options.pop(old, None)
    results = await get_many_async(proxy_type, on_proxy=receive, **options)
    return list(dict.fromkeys(name for names in results.values() for name in names))


def get_proxies(proxy_type='socks5', **options):
    """Synchronous wrapper. Use get_proxies_async inside a running event loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(get_proxies_async(proxy_type, **options))
    raise RuntimeError('An event loop is running; await get_proxies_async(...) instead')


# ---- Built-in proxy lists ----
# protocol(s)  format  credit  address
# Every list here had changed within 5 hours when this table was made (26 December 2026).
# A list with more candidates than DUMP_SIZE is treated as a giant dump and read last.

DUMP_SIZE = 20000

SOURCE_TABLE = """
auto auto proxy-radar-com/free-proxy-list https://raw.githubusercontent.com/proxy-radar-com/free-proxy-list/main/all.txt
auto auto stormsia/proxy-list https://raw.githubusercontent.com/stormsia/proxy-list/main/data/proxies.json
auto auto zloi-user/hideip.me https://raw.githubusercontent.com/zloi-user/hideip.me/main/connect.txt
http auto web:proxynest.live https://proxynest.live/api/export?format=txt&protocol=http
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/CA/all.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/CN/all.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/AU/all.txt
auto auto xyzs996/free-proxy-health-list https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/all.txt
auto auto Tianndev/free-proxy https://raw.githubusercontent.com/Tianndev/free-proxy/main/proxy/all.txt
http auto web:api.proxora.io https://api.proxora.io/api/tools/free-proxies?format=txt&per_page=500&protocol=http
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/ES/all.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/BR/all.txt
auto auto FusionProxies/free-proxy-list https://raw.githubusercontent.com/FusionProxies/free-proxy-list/main/proxies/all.txt
auto auto proxygenerator1/ProxyGenerator https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/ALL/ALL.txt
auto auto zevtyardt/proxy-list https://raw.githubusercontent.com/zevtyardt/proxy-list/main/output/all-7.json
http auto web:freeproxyhub.com https://freeproxyhub.com/api/v1/proxies?protocol=http&format=txt&download=1
auto auto bond2bill/free-proxies https://raw.githubusercontent.com/bond2bill/free-proxies/main/proxies.json
auto text Ian-Lusule/Proxies-GUI https://raw.githubusercontent.com/Ian-Lusule/Proxies-GUI/main/assets/tested_proxies.json
auto auto cmahmud/proxies https://raw.githubusercontent.com/cmahmud/proxies/main/alive/all.txt
http auto Cheagjihvg/simple-proxylist https://raw.githubusercontent.com/Cheagjihvg/simple-proxylist/main/http.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/DE/all.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/CH/all.txt
auto auto stormsia/proxy-list https://raw.githubusercontent.com/stormsia/proxy-list/main/working_proxies.txt
auto auto xyzs996/free-proxy-health-list https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/all/data.json
auto auto MrMarble/proxy-list https://raw.githubusercontent.com/MrMarble/proxy-list/main/all.csv
auto auto gproxynet/free-proxy-list https://raw.githubusercontent.com/gproxynet/free-proxy-list/main/all.txt
http auto nzx0q/UvlProxy-List https://raw.githubusercontent.com/nzx0q/UvlProxy-List/main/http.txt
auto auto mauricegift/free-proxies https://raw.githubusercontent.com/mauricegift/free-proxies/master/files/proxies.json
auto auto Zafiks/Proxy https://raw.githubusercontent.com/Zafiks/Proxy/main/output/all.txt
socks5 auto Cheagjihvg/simple-proxylist https://raw.githubusercontent.com/Cheagjihvg/simple-proxylist/main/socks5.txt
auto auto web:us-proxy.org http://us-proxy.org
auto auto BrenoFariasdaSilva/Proxy-List-Generator https://raw.githubusercontent.com/BrenoFariasdaSilva/Proxy-List-Generator/main/Proxies_List/us_proxy_proxies.txt
http auto mehdi-hexing/HTTP-PROXY https://raw.githubusercontent.com/mehdi-hexing/HTTP-PROXY/main/proxies/protocol/http/all.csv
http auto solproxy/sol-free-proxy-list https://raw.githubusercontent.com/solproxy/sol-free-proxy-list/main/http.txt
auto auto web:freeproxy.world https://www.freeproxy.world/?country=ID&page=1
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/Israel.txt
auto auto web:hproxy.com https://hproxy.com/api/proxy-list?format=json&limit=10000
auto auto cook369/proxy-collect https://raw.githubusercontent.com/cook369/proxy-collect/dist/dist/proxy_cache.json
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/BD/all.txt
auto auto 0Pwny/proxy-checker https://raw.githubusercontent.com/0Pwny/proxy-checker/main/proxies/alive_proxies.json
http auto SoliSpirit/SolVPN https://raw.githubusercontent.com/SoliSpirit/SolVPN/main/ProxyList/Countries/http/Unknown.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/FI/all.txt
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/Canada.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/CO/all.txt
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/Russia.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/AR/all.txt
http auto SoliSpirit/SolVPN https://raw.githubusercontent.com/SoliSpirit/SolVPN/main/ProxyList/Countries/http/Vietnam.txt
socks4 auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/socks4/Iran.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/CY/all.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/EC/all.txt
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/India/proxies.txt
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/China.txt
auto auto web:fineproxy.org http://fineproxy.org/eng/fresh-proxies/
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/France.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/CL/all.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/CZ/all.txt
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/Japan/proxies.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/DO/all.txt
auto auto web:89ip.cn https://www.89ip.cn/tqdl.html?api=1&num=999&port=&address=&isp=
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/EE/all.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/AE/all.txt
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/Mexico.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/BG/all.txt
auto auto xiaxiamu876-prog/FreeProxyHub https://raw.githubusercontent.com/xiaxiamu876-prog/FreeProxyHub/main/data/proxies.json
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/AT/all.txt
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/Iran/proxies.txt
http auto SoliSpirit/SolVPN https://raw.githubusercontent.com/SoliSpirit/SolVPN/main/ProxyList/Countries/http/Germany.txt
socks4 auto Cheagjihvg/simple-proxylist https://raw.githubusercontent.com/Cheagjihvg/simple-proxylist/main/socks4.txt
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/Sweden.txt
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/Peru.txt
http auto SoliSpirit/SolVPN https://raw.githubusercontent.com/SoliSpirit/SolVPN/main/ProxyList/Countries/http/Ukraine.txt
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/Egypt/proxies.txt
auto auto web:proxyelite.info https://proxyelite.info/free-proxy-list/
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/AL/all.txt
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/Italy/proxies.txt
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/Poland.txt
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/India.txt
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/Brazil.txt
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/Kenya/proxies.txt
auto auto web:proxylister.com https://proxylister.com/api/v1/proxies/export?format=csv&limit=1000
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/Taiwan.txt
auto auto web:api.89ip.cn https://api.89ip.cn/tqdl.html?api=1&num=200&port=&address=&isp=
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/Spain/proxies.txt
auto auto trio666/proxy-checker https://raw.githubusercontent.com/trio666/proxy-checker/main/all.txt
auto auto Denisyoya/Proxy-List-Gamt https://raw.githubusercontent.com/Denisyoya/Proxy-List-Gamt/main/results/raw/json/all.json
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/Iraq/proxies.txt
http auto mzyui/proxy-list https://raw.githubusercontent.com/mzyui/proxy-list/main/output/by-country/of-http.txt
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/Libya.txt
http auto SoliSpirit/SolVPN https://raw.githubusercontent.com/SoliSpirit/SolVPN/main/ProxyList/Countries/http/Ireland.txt
auto auto Jametkudasigan/proxy-globe https://raw.githubusercontent.com/Jametkudasigan/proxy-globe/main/data/proxies.json
auto auto nikita29a/FreeProxyList https://raw.githubusercontent.com/nikita29a/FreeProxyList/main/mirror/1.txt
auto auto aradava/proxy-atlas https://raw.githubusercontent.com/aradava/proxy-atlas/main/results/countries/BW/all.txt
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/Nepal/proxies.txt
http auto SoliSpirit/SolVPN https://raw.githubusercontent.com/SoliSpirit/SolVPN/main/ProxyList/Countries/http/Hungary.txt
auto auto web:proxyrotator.com https://www.proxyrotator.com/free-proxy-list
http auto SoliSpirit/SolVPN https://raw.githubusercontent.com/SoliSpirit/SolVPN/main/ProxyList/Countries/http/Nigeria.txt
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/Ghana/proxies.txt
auto auto Denisyoya/Proxy-List-Gamt https://raw.githubusercontent.com/Denisyoya/Proxy-List-Gamt/main/results/json/all.json
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/Peru/proxies.txt
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/Qatar/proxies.txt
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/Japan.txt
auto auto Vadim287/free-proxy https://raw.githubusercontent.com/Vadim287/free-proxy/main/world/Syria/proxies.txt
http auto handeveloper1/DailyProxy---Auto-Update-List https://raw.githubusercontent.com/handeveloper1/DailyProxy---Auto-Update-List/main/Proxy-TuanMinPay/http.txt
auto auto vmheaven/VMHeaven.io-Free-Proxy-List https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/allproxy.txt
auto auto Ch4120N/Ch4120N-Proxy-List https://raw.githubusercontent.com/Ch4120N/Ch4120N-Proxy-List/master/proxies/all.txt
auto auto web:hide.mn https://hide.mn/en/proxy-list/
auto auto web:proxy-daily.com https://proxy-daily.com/api/serverside/proxies?draw=1&start=0&length=100
auto auto CharlesPikachu/freeproxy https://raw.githubusercontent.com/CharlesPikachu/freeproxy/master/proxies.json
http auto SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/Countries/http/Egypt.txt
auto auto web:thefreeproxylist.com https://thefreeproxylist.com/api/proxy-list?format=txt&recent=true
auto auto web:proxy.monster https://proxy.monster/free-proxy-list/data/all.json
http auto web:zeeproxy.com https://zeeproxy.com/api/proxies.php?protocol=http&format=txt
socks5 auto web:proxybros.com https://proxybros.com/api/free-proxies/export?protocol=socks5&format=txt
auto auto web:roundproxies.com https://roundproxies.com/free-proxy-list/
auto auto web:topfreeproxylist.com https://topfreeproxylist.com/en/
socks5 web_html web:socks5proxies.com https://www.socks5proxies.com/socks5-proxy-list/
http web_html web:socks5proxies.com https://www.socks5proxies.com/http-proxy-list/
auto auto web:kuaidaili.com https://www.kuaidaili.com/free/inha/
auto auto web:kuaidaili.com https://www.kuaidaili.com/free/fps/
http text ProxyScraper/ProxyScraper https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/http.txt
socks4 text ProxyScraper/ProxyScraper https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/socks4.txt
socks5 text ProxyScraper/ProxyScraper https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/socks5.txt
http text ALIILAPRO/Proxy https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt
socks4 text ALIILAPRO/Proxy https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/socks4.txt
socks5 text ALIILAPRO/Proxy https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/socks5.txt
http text sunny9577/proxy-scraper https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/http_proxies.txt
socks4 text sunny9577/proxy-scraper https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/socks4_proxies.txt
socks5 text sunny9577/proxy-scraper https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/socks5_proxies.txt
http text claude89757/free_https_proxies https://raw.githubusercontent.com/claude89757/free_https_proxies/main/https_proxies.txt
http text claude89757/free_https_proxies https://raw.githubusercontent.com/claude89757/free_https_proxies/main/isz_https_proxies.txt
http text hproxy-com/free-proxy-list https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/http.txt
http text hproxy-com/free-proxy-list https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/https.txt
socks4 text hproxy-com/free-proxy-list https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/socks4.txt
socks5 text hproxy-com/free-proxy-list https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/socks5.txt
http text vmheaven/VMHeaven.io-Free-Proxy-List https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/http.txt
http text vmheaven/VMHeaven.io-Free-Proxy-List https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/https.txt
socks4 text vmheaven/VMHeaven.io-Free-Proxy-List https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/socks4.txt
socks5 text vmheaven/VMHeaven.io-Free-Proxy-List https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/socks5.txt
http text xyzs996/free-proxy-health-list https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/http.txt
http text xyzs996/free-proxy-health-list https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/https.txt
socks4 text xyzs996/free-proxy-health-list https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/socks4.txt
socks5 text xyzs996/free-proxy-health-list https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/socks5.txt
http text 6yyn/free-proxy-list https://raw.githubusercontent.com/6yyn/free-proxy-list/main/http.txt
http text proxmint/free-proxy-list https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/http.txt
http text proxmint/free-proxy-list https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/https.txt
socks4 text proxmint/free-proxy-list https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/socks4.txt
socks5 text proxmint/free-proxy-list https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/socks5.txt
http text roosterkid/openproxylist https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt
socks4 text roosterkid/openproxylist https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS4_RAW.txt
socks5 text roosterkid/openproxylist https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt
http text VPSLabCloud/VPSLab-Free-Proxy-List https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_all.txt
socks4 text VPSLabCloud/VPSLab-Free-Proxy-List https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/socks4_all.txt
socks5 text VPSLabCloud/VPSLab-Free-Proxy-List https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/socks5_all.txt
http text SevenworksDev/proxy-list https://raw.githubusercontent.com/SevenworksDev/proxy-list/main/proxies/http.txt
http text SevenworksDev/proxy-list https://raw.githubusercontent.com/SevenworksDev/proxy-list/main/proxies/https.txt
socks4 text SevenworksDev/proxy-list https://raw.githubusercontent.com/SevenworksDev/proxy-list/main/proxies/socks4.txt
socks5 text SevenworksDev/proxy-list https://raw.githubusercontent.com/SevenworksDev/proxy-list/main/proxies/socks5.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/https/data.txt
socks4 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt
socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt
http text ProxyScrape/free-proxy-list https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/http/data.txt
http text ProxyScrape/free-proxy-list https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/https/data.txt
socks4 text ProxyScrape/free-proxy-list https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/socks4/data.txt
socks5 text ProxyScrape/free-proxy-list https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/socks5/data.txt
http text iplocate/free-proxy-list https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/http.txt
http text iplocate/free-proxy-list https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/https.txt
socks4 text iplocate/free-proxy-list https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/socks4.txt
socks5 text iplocate/free-proxy-list https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/socks5.txt
http text Argh94/Proxy-List https://raw.githubusercontent.com/Argh94/Proxy-List/main/HTTP.txt
http text dpangestuw/Free-Proxy https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/http_proxies.txt
socks4 text dpangestuw/Free-Proxy https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/socks4_proxies.txt
socks5 text dpangestuw/Free-Proxy https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/socks5_proxies.txt
http text SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/http.txt
http text SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/https.txt
socks4 text SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/socks4.txt
socks5 text SoliSpirit/proxy-list https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/socks5.txt
http text maximilianfeix/proxy-scraper https://raw.githubusercontent.com/maximilianfeix/proxy-scraper/proxy-list/http.txt
http text maximilianfeix/proxy-scraper https://raw.githubusercontent.com/maximilianfeix/proxy-scraper/proxy-list/https.txt
socks4 text maximilianfeix/proxy-scraper https://raw.githubusercontent.com/maximilianfeix/proxy-scraper/proxy-list/socks4.txt
socks5 text maximilianfeix/proxy-scraper https://raw.githubusercontent.com/maximilianfeix/proxy-scraper/proxy-list/socks5.txt
http text theriturajps/proxy-list https://raw.githubusercontent.com/theriturajps/proxy-list/main/proxies.txt
http text Mohammedcha/ProxRipper https://raw.githubusercontent.com/Mohammedcha/ProxRipper/main/full_proxies/http.txt
http text Mohammedcha/ProxRipper https://raw.githubusercontent.com/Mohammedcha/ProxRipper/main/full_proxies/https.txt
socks4 text Mohammedcha/ProxRipper https://raw.githubusercontent.com/Mohammedcha/ProxRipper/main/full_proxies/socks4.txt
socks5 text Mohammedcha/ProxRipper https://raw.githubusercontent.com/Mohammedcha/ProxRipper/main/full_proxies/socks5.txt
auto csv_rows afr0700/ProxyList https://raw.githubusercontent.com/afr0700/ProxyList/main/ProxyList.txt
http text proxy-free/free-proxy-list https://raw.githubusercontent.com/proxy-free/free-proxy-list/main/http.txt
socks4 text proxy-free/free-proxy-list https://raw.githubusercontent.com/proxy-free/free-proxy-list/main/socks4.txt
socks5 text proxy-free/free-proxy-list https://raw.githubusercontent.com/proxy-free/free-proxy-list/main/socks5.txt
http text komutan234/Proxy-List-Free https://raw.githubusercontent.com/komutan234/Proxy-List-Free/main/proxies/http.txt
socks4 text komutan234/Proxy-List-Free https://raw.githubusercontent.com/komutan234/Proxy-List-Free/main/proxies/socks4.txt
socks5 text komutan234/Proxy-List-Free https://raw.githubusercontent.com/komutan234/Proxy-List-Free/main/proxies/socks5.txt
auto text Bes-js/public-proxy-list https://raw.githubusercontent.com/Bes-js/public-proxy-list/main/proxies.txt
http text litportnet/free-proxy-list https://raw.githubusercontent.com/litportnet/free-proxy-list/live/proxies/http.txt
http text litportnet/free-proxy-list https://raw.githubusercontent.com/litportnet/free-proxy-list/live/proxies/https.txt
socks4 text litportnet/free-proxy-list https://raw.githubusercontent.com/litportnet/free-proxy-list/live/proxies/socks4.txt
socks5 text litportnet/free-proxy-list https://raw.githubusercontent.com/litportnet/free-proxy-list/live/proxies/socks5.txt
http text z3a4/free-proxy-list https://raw.githubusercontent.com/z3a4/free-proxy-list/main/proxies/unchecked/http-proxies.txt
http text z3a4/free-proxy-list https://raw.githubusercontent.com/z3a4/free-proxy-list/main/proxies/unchecked/https-proxies.txt
socks4 text z3a4/free-proxy-list https://raw.githubusercontent.com/z3a4/free-proxy-list/main/proxies/unchecked/socks4-proxies.txt
socks5 text z3a4/free-proxy-list https://raw.githubusercontent.com/z3a4/free-proxy-list/main/proxies/unchecked/socks5-proxies.txt
http text trio666/proxy-checker https://raw.githubusercontent.com/trio666/proxy-checker/main/http.txt
http text trio666/proxy-checker https://raw.githubusercontent.com/trio666/proxy-checker/main/https.txt
socks4 text trio666/proxy-checker https://raw.githubusercontent.com/trio666/proxy-checker/main/socks4.txt
socks5 text trio666/proxy-checker https://raw.githubusercontent.com/trio666/proxy-checker/main/socks5.txt
socks4 text monosans/proxy-list https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt
socks5 text monosans/proxy-list https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt
auto text monosans/proxy-list https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt
auto auto Skillter/ProxyGather https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt
socks5 auto Skillter/ProxyGather https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5.txt
socks4 auto Skillter/ProxyGather https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS4.txt
http auto Skillter/ProxyGather https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt
auto auto gfpcom/free-proxy-list https://raw.githubusercontent.com/gitrecon1455/fresh-proxy-list/main/proxylist.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/mmpx12/proxy-list/master/proxies.txt
auto auto gfpcom/free-proxy-list https://raw.githubusercontent.com/SevenworksDev/proxy-list/main/proxies/unknown.txt
auto auto gfpcom/free-proxy-list https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/proxies.txt
auto auto gfpcom/free-proxy-list https://raw.githubusercontent.com/themiralay/Proxy-List-World/master/data.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Tsprnay/Proxy-lists/master/proxies/http.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/TuanMinPay/live-proxy/master/http.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Vann-Dev/proxy-list/main/proxies/http.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/zevtyardt/proxy-list/main/http.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/dinoz0rg/proxy-list/main/scraped_proxies/http.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/fyvri/fresh-proxy-list/archive/storage/classic/http.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Anonym0usWork1221/Free-Proxies/main/proxy_files/http_proxies.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/berkay-digital/Proxy-Scraper/main/proxies.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/XigmaDev/proxy/main/proxies.txt
auto auto gfpcom/free-proxy-list https://raw.githubusercontent.com/parserpp/ip_ports/main/proxyinfo.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/http.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/fyvri/fresh-proxy-list/archive/storage/classic/https.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/Unstable/http.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/Unstable/https.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/Stable/http.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/Stable/https.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_ssl.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_nossl.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_elite.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_anonymous.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_transparent.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_ssl_elite.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_ssl_anonymous.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/stormsia/proxy-list/main/http.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/hienhoceo-dpsmedia/nekobox-proxy-list/main/dist/debug/http-us.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Tsprnay/Proxy-lists/master/proxies/https.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Vann-Dev/proxy-list/main/proxies/https.txt
http auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/https.txt
socks4,socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt
socks4 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Tsprnay/Proxy-lists/master/proxies/socks4.txt
socks4 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/TuanMinPay/live-proxy/master/socks4.txt
socks4 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Vann-Dev/proxy-list/main/proxies/socks4.txt
socks4 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/zevtyardt/proxy-list/main/socks4.txt
socks4 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/dinoz0rg/proxy-list/main/scraped_proxies/socks4.txt
socks4 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/fyvri/fresh-proxy-list/archive/storage/classic/socks4.txt
socks4 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Anonym0usWork1221/Free-Proxies/main/proxy_files/socks4_proxies.txt
socks4 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/socks4.txt
socks4 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/Stable/socks4.txt
socks4 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/Unstable/socks4.txt
socks4 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/stormsia/proxy-list/main/socks4.txt
socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Tsprnay/Proxy-lists/master/proxies/socks5.txt
socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/TuanMinPay/live-proxy/master/socks5.txt
socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Vann-Dev/proxy-list/main/proxies/socks5.txt
socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/zevtyardt/proxy-list/main/socks5.txt
socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/dinoz0rg/proxy-list/main/scraped_proxies/socks5.txt
socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/fyvri/fresh-proxy-list/archive/storage/classic/socks5.txt
socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Anonym0usWork1221/Free-Proxies/main/proxy_files/socks5_proxies.txt
socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/socks5.txt
socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/Stable/socks5.txt
socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/Unstable/socks5.txt
socks5 auto gfpcom/free-proxy-list https://raw.githubusercontent.com/stormsia/proxy-list/main/socks5.txt
socks4 auto SevenworksDev/proxy-list https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks4.txt
socks5 auto SevenworksDev/proxy-list https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks5.txt
http auto Ch4120N/Ch4120N-Proxy-List https://raw.githubusercontent.com/Ch4120N/Ch4120N-Proxy-List/master/proxies/http.txt
socks4 auto Ch4120N/Ch4120N-Proxy-List https://raw.githubusercontent.com/Ch4120N/Ch4120N-Proxy-List/master/proxies/socks4.txt
socks5 auto Ch4120N/Ch4120N-Proxy-List https://raw.githubusercontent.com/Ch4120N/Ch4120N-Proxy-List/master/proxies/socks5.txt
http auto zloi-user/hideip.me https://raw.githubusercontent.com/zloi-user/hideip.me/main/http.txt
http auto zloi-user/hideip.me https://raw.githubusercontent.com/zloi-user/hideip.me/main/https.txt
http auto gfpcom/free-proxy-list.wiki https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/http.txt
http auto gfpcom/free-proxy-list.wiki https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/https.txt
socks4 auto gfpcom/free-proxy-list.wiki https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/socks4.txt
socks5 auto gfpcom/free-proxy-list.wiki https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/socks5.txt
http auto gfpcom/free-proxy-list.wiki https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/naive%2Bhttps.txt
http auto vmheaven/VMHeaven.io-Free-Proxy-List https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/verified/http.txt
http auto vmheaven/VMHeaven.io-Free-Proxy-List https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/verified/https.txt
socks4 auto vmheaven/VMHeaven.io-Free-Proxy-List https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/verified/socks4.txt
socks5 auto vmheaven/VMHeaven.io-Free-Proxy-List https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/verified/socks5.txt
http auto Argh94/Proxy-List https://raw.githubusercontent.com/Argh94/Proxy-List/main/HTTPS.txt
http auto monosans/proxy-list https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt
http auto mmpx12/proxy-list https://raw.githubusercontent.com/mmpx12/proxy-list/master/http.txt
http auto zevtyardt/proxy-list https://raw.githubusercontent.com/zevtyardt/proxy-list/main/working/http.txt
socks4 auto zevtyardt/proxy-list https://raw.githubusercontent.com/zevtyardt/proxy-list/main/working/socks4.txt
socks5 auto zevtyardt/proxy-list https://raw.githubusercontent.com/zevtyardt/proxy-list/main/working/socks5.txt
http auto dinoz0rg/proxy-list https://raw.githubusercontent.com/dinoz0rg/proxy-list/main/checked_proxies/http.txt
socks4 auto dinoz0rg/proxy-list https://raw.githubusercontent.com/dinoz0rg/proxy-list/main/checked_proxies/socks4.txt
socks5 auto dinoz0rg/proxy-list https://raw.githubusercontent.com/dinoz0rg/proxy-list/main/checked_proxies/socks5.txt
http auto handeveloper1/Proxy https://raw.githubusercontent.com/handeveloper1/Proxy/main/Proxy-mzyui/http.txt
http auto Thordata/awesome-free-proxy-list https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/links/http.txt
socks5 auto Thordata/awesome-free-proxy-list https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/links/socks5.txt
socks5 auto meid1101981-boop/SOCKS5 https://raw.githubusercontent.com/meid1101981-boop/SOCKS5/main/all.txt
http auto anutmagang/Free-HighQuality-Proxy-Socks https://raw.githubusercontent.com/anutmagang/Free-HighQuality-Proxy-Socks/main/results/http.txt
auto auto qolbudr/proxy-checker https://raw.githubusercontent.com/qolbudr/proxy-checker/main/proxies.txt
auto auto MisterOrangeGreen/proxy-list https://raw.githubusercontent.com/MisterOrangeGreen/proxy-list/main/all_proxies.txt
socks5 auto koo14/proxy-list https://raw.githubusercontent.com/koo14/proxy-list/main/proxies/CN-SOCKS5.txt
socks5 auto koo14/proxy-list https://raw.githubusercontent.com/koo14/proxy-list/main/proxies/HK-SOCKS5.txt
socks5 auto koo14/proxy-list https://raw.githubusercontent.com/koo14/proxy-list/main/proxies/JP-SOCKS5.txt
socks5 auto koo14/proxy-list https://raw.githubusercontent.com/koo14/proxy-list/main/proxies/SG-SOCKS5.txt
socks5 auto koo14/proxy-list https://raw.githubusercontent.com/koo14/proxy-list/main/proxies/US-SOCKS5.txt
http auto TomRiddleJunior/ProxyMan-free-proxy-list https://raw.githubusercontent.com/TomRiddleJunior/ProxyMan-free-proxy-list/main/protocols/http.txt
socks4 auto TomRiddleJunior/ProxyMan-free-proxy-list https://raw.githubusercontent.com/TomRiddleJunior/ProxyMan-free-proxy-list/main/protocols/socks4.txt
socks5 auto TomRiddleJunior/ProxyMan-free-proxy-list https://raw.githubusercontent.com/TomRiddleJunior/ProxyMan-free-proxy-list/main/protocols/socks5.txt
socks5 auto meid1981101-ui/SOCKS5-OB2 https://raw.githubusercontent.com/meid1981101-ui/SOCKS5-OB2/main/all.txt
auto auto Pxys-io/DailyProxyList https://raw.githubusercontent.com/Pxys-io/DailyProxyList/master/working_proxies.txt
auto auto Jamshed-Dev/public-proxy-list https://raw.githubusercontent.com/Jamshed-Dev/public-proxy-list/main/proxies/ALL.txt
http auto krokmazagaga/http-proxy-list https://raw.githubusercontent.com/krokmazagaga/http-proxy-list/main/http.txt
socks4 auto meid1981101-ui/SOCKS4-OB https://raw.githubusercontent.com/meid1981101-ui/SOCKS4-OB/main/all.txt
http auto proxy-monster/free-proxy-list https://raw.githubusercontent.com/proxy-monster/free-proxy-list/main/protocols/http.txt
http auto proxy-monster/free-proxy-list https://raw.githubusercontent.com/proxy-monster/free-proxy-list/main/protocols/https.txt
socks4 auto proxy-monster/free-proxy-list https://raw.githubusercontent.com/proxy-monster/free-proxy-list/main/protocols/socks4.txt
socks5 auto proxy-monster/free-proxy-list https://raw.githubusercontent.com/proxy-monster/free-proxy-list/main/protocols/socks5.txt
http auto lalifeier/proxy-scraper https://raw.githubusercontent.com/lalifeier/proxy-scraper/main/proxies/raw/http.txt
http auto lalifeier/proxy-scraper https://raw.githubusercontent.com/lalifeier/proxy-scraper/main/proxies/raw/https.txt
socks4 auto lalifeier/proxy-scraper https://raw.githubusercontent.com/lalifeier/proxy-scraper/main/proxies/raw/socks4.txt
socks5 auto lalifeier/proxy-scraper https://raw.githubusercontent.com/lalifeier/proxy-scraper/main/proxies/raw/socks5.txt
auto auto Xnuvers007/free-proxy https://raw.githubusercontent.com/Xnuvers007/free-proxy/main/proxy.txt
auto auto Xnuvers007/free-proxy https://raw.githubusercontent.com/Xnuvers007/free-proxy/main/proxy_scheme.txt
http auto SoraaaID/proxy-scraper https://raw.githubusercontent.com/SoraaaID/proxy-scraper/main/http.txt
socks4 auto SoraaaID/proxy-scraper https://raw.githubusercontent.com/SoraaaID/proxy-scraper/main/socks4.txt
socks5 auto SoraaaID/proxy-scraper https://raw.githubusercontent.com/SoraaaID/proxy-scraper/main/socks5.txt
http auto Tianndev/free-proxy https://raw.githubusercontent.com/Tianndev/free-proxy/main/proxy/http.txt
http auto Tianndev/free-proxy https://raw.githubusercontent.com/Tianndev/free-proxy/main/proxy/https.txt
socks5 auto Tianndev/free-proxy https://raw.githubusercontent.com/Tianndev/free-proxy/main/proxy/socks5.txt
socks4 auto Tianndev/free-proxy https://raw.githubusercontent.com/Tianndev/free-proxy/main/proxy/socks4.txt
auto auto Kotlas23412/proxy-checker https://raw.githubusercontent.com/Kotlas23412/proxy-checker/main/proxies.txt
socks4 auto meid1981101-ui/SOCKS4 https://raw.githubusercontent.com/meid1981101-ui/SOCKS4/main/all.txt
socks4 auto meid1981101-ui/SOCKS4-OB2 https://raw.githubusercontent.com/meid1981101-ui/SOCKS4-OB2/main/all.txt
http auto Ian-Lusule/Proxies https://raw.githubusercontent.com/Ian-Lusule/Proxies/main/proxies/http.txt
socks4 auto Ian-Lusule/Proxies https://raw.githubusercontent.com/Ian-Lusule/Proxies/main/proxies/socks4.txt
socks5 auto Ian-Lusule/Proxies https://raw.githubusercontent.com/Ian-Lusule/Proxies/main/proxies/socks5.txt
http auto nguyenduytan/NDT-Proxy-Scraper https://raw.githubusercontent.com/nguyenduytan/NDT-Proxy-Scraper/main/http.txt
socks4 auto nguyenduytan/NDT-Proxy-Scraper https://raw.githubusercontent.com/nguyenduytan/NDT-Proxy-Scraper/main/socks4.txt
socks5 auto nguyenduytan/NDT-Proxy-Scraper https://raw.githubusercontent.com/nguyenduytan/NDT-Proxy-Scraper/main/socks5.txt
socks5 auto MixCoatl-44/Proxy-Scanner https://raw.githubusercontent.com/MixCoatl-44/Proxy-Scanner/main/socks5_raw.txt
socks5 auto HankNovic/ProxyOK https://raw.githubusercontent.com/HankNovic/ProxyOK/main/clients/uri/socks5.txt
http auto noctiro/getproxy https://raw.githubusercontent.com/noctiro/getproxy/main/file/http.txt
http auto noctiro/getproxy https://raw.githubusercontent.com/noctiro/getproxy/main/file/https.txt
socks4 auto noctiro/getproxy https://raw.githubusercontent.com/noctiro/getproxy/main/file/socks4.txt
socks5 auto noctiro/getproxy https://raw.githubusercontent.com/noctiro/getproxy/main/file/socks5.txt
socks4 auto meid1101981-boop/SOCKS4 https://raw.githubusercontent.com/meid1101981-boop/SOCKS4/main/all.txt
socks4 auto meid1981101-ui/SOCKS4-2 https://raw.githubusercontent.com/meid1981101-ui/SOCKS4-2/main/all.txt
http auto youngztommy9725-tech/osmiproxy https://raw.githubusercontent.com/youngztommy9725-tech/osmiproxy/main/feeds/http.txt
socks4 auto youngztommy9725-tech/osmiproxy https://raw.githubusercontent.com/youngztommy9725-tech/osmiproxy/main/feeds/socks4.txt
socks5 auto youngztommy9725-tech/osmiproxy https://raw.githubusercontent.com/youngztommy9725-tech/osmiproxy/main/feeds/socks5.txt
http auto ShipHappensBro/Proxy-list https://raw.githubusercontent.com/ShipHappensBro/Proxy-list/main/http.txt
socks4 auto ShipHappensBro/Proxy-list https://raw.githubusercontent.com/ShipHappensBro/Proxy-list/main/socks4.txt
socks5 auto ShipHappensBro/Proxy-list https://raw.githubusercontent.com/ShipHappensBro/Proxy-list/main/socks5.txt
http auto ProxyHatCom/free-proxy-list https://raw.githubusercontent.com/ProxyHatCom/free-proxy-list/main/proxies/http.txt
http auto ProxyHatCom/free-proxy-list https://raw.githubusercontent.com/ProxyHatCom/free-proxy-list/main/proxies/https.txt
socks4 auto ProxyHatCom/free-proxy-list https://raw.githubusercontent.com/ProxyHatCom/free-proxy-list/main/proxies/socks4.txt
socks5 auto ProxyHatCom/free-proxy-list https://raw.githubusercontent.com/ProxyHatCom/free-proxy-list/main/proxies/socks5.txt
http auto Firmfox/Proxify https://raw.githubusercontent.com/Firmfox/Proxify/main/proxy/http.txt
http auto Firmfox/Proxify https://raw.githubusercontent.com/Firmfox/Proxify/main/proxy/https.txt
socks4 auto Firmfox/Proxify https://raw.githubusercontent.com/Firmfox/Proxify/main/proxy/socks4.txt
socks5 auto Firmfox/Proxify https://raw.githubusercontent.com/Firmfox/Proxify/main/proxy/socks5.txt
http auto akbarali123A/proxy_scraper https://raw.githubusercontent.com/akbarali123A/proxy_scraper/main/http_proxies.txt
http auto akbarali123A/proxy_scraper https://raw.githubusercontent.com/akbarali123A/proxy_scraper/main/https_proxies.txt
socks4 auto akbarali123A/proxy_scraper https://raw.githubusercontent.com/akbarali123A/proxy_scraper/main/socks4_proxies.txt
socks5 auto akbarali123A/proxy_scraper https://raw.githubusercontent.com/akbarali123A/proxy_scraper/main/socks5_proxies.txt
socks4 auto meid1981101-ui/SOCKS4-3 https://raw.githubusercontent.com/meid1981101-ui/SOCKS4-3/main/all.txt
http auto proxyproinsight/omeganexus-fresh-proxy-feed https://raw.githubusercontent.com/proxyproinsight/omeganexus-fresh-proxy-feed/main/lists/http.txt
socks5 auto proxyproinsight/omeganexus-fresh-proxy-feed https://raw.githubusercontent.com/proxyproinsight/omeganexus-fresh-proxy-feed/main/lists/socks5.txt
socks5 auto meid1981101-ui/SOCKS5-2 https://raw.githubusercontent.com/meid1981101-ui/SOCKS5-2/main/all.txt
auto auto watchttvv/free-proxy-list https://raw.githubusercontent.com/watchttvv/free-proxy-list/main/proxy.txt
http auto FusionProxies/free-proxy-list https://raw.githubusercontent.com/FusionProxies/free-proxy-list/main/proxies/http.txt
socks4 auto FusionProxies/free-proxy-list https://raw.githubusercontent.com/FusionProxies/free-proxy-list/main/proxies/socks4.txt
socks5 auto FusionProxies/free-proxy-list https://raw.githubusercontent.com/FusionProxies/free-proxy-list/main/proxies/socks5.txt
http auto Access-At/proxy-list https://raw.githubusercontent.com/Access-At/proxy-list/main/http.txt
socks4 auto Access-At/proxy-list https://raw.githubusercontent.com/Access-At/proxy-list/main/socks4.txt
socks5 auto Access-At/proxy-list https://raw.githubusercontent.com/Access-At/proxy-list/main/socks5.txt
auto auto notfaj/ester https://raw.githubusercontent.com/notfaj/ester/master/proxies.txt
http auto cmahmud/proxies https://raw.githubusercontent.com/cmahmud/proxies/main/alive/http.txt
http auto cmahmud/proxies https://raw.githubusercontent.com/cmahmud/proxies/main/alive/https.txt
socks4 auto cmahmud/proxies https://raw.githubusercontent.com/cmahmud/proxies/main/alive/socks4.txt
socks5 auto cmahmud/proxies https://raw.githubusercontent.com/cmahmud/proxies/main/alive/socks5.txt
socks5 auto kort0881/telegram-proxy-collector https://raw.githubusercontent.com/kort0881/telegram-proxy-collector/main/socks5.txt
socks5 auto meid1981101-ui/SOCKS5-3 https://raw.githubusercontent.com/meid1981101-ui/SOCKS5-3/main/all.txt
http auto ShadowwwGod/free-proxy-list https://raw.githubusercontent.com/ShadowwwGod/free-proxy-list/main/proxies/http.txt
http auto ShadowwwGod/free-proxy-list https://raw.githubusercontent.com/ShadowwwGod/free-proxy-list/main/proxies/https.txt
socks4 auto ShadowwwGod/free-proxy-list https://raw.githubusercontent.com/ShadowwwGod/free-proxy-list/main/proxies/socks4.txt
socks5 auto ShadowwwGod/free-proxy-list https://raw.githubusercontent.com/ShadowwwGod/free-proxy-list/main/proxies/socks5.txt
auto auto notthinks/proxy-lists https://raw.githubusercontent.com/notthinks/proxy-lists/main/alive.txt
auto auto itsanwar/proxy-scraper-ak https://raw.githubusercontent.com/itsanwar/proxy-scraper-ak/main/sproxies/ALL.txt
auto auto iddono13/proxy-list https://raw.githubusercontent.com/iddono13/proxy-list/main/live.txt
auto auto iddono13/proxy-list https://raw.githubusercontent.com/iddono13/proxy-list/main/proxies.txt
http auto bond2bill/free-proxies https://raw.githubusercontent.com/bond2bill/free-proxies/main/http.txt
http auto bond2bill/free-proxies https://raw.githubusercontent.com/bond2bill/free-proxies/main/https.txt
socks4 auto bond2bill/free-proxies https://raw.githubusercontent.com/bond2bill/free-proxies/main/socks4.txt
socks5 auto bond2bill/free-proxies https://raw.githubusercontent.com/bond2bill/free-proxies/main/socks5.txt
http auto Denisyoya/Proxy-List-Gamt https://raw.githubusercontent.com/Denisyoya/Proxy-List-Gamt/main/results/txt/http.txt
http auto Denisyoya/Proxy-List-Gamt https://raw.githubusercontent.com/Denisyoya/Proxy-List-Gamt/main/results/txt/https.txt
socks4 auto Denisyoya/Proxy-List-Gamt https://raw.githubusercontent.com/Denisyoya/Proxy-List-Gamt/main/results/txt/socks4.txt
socks5 auto Denisyoya/Proxy-List-Gamt https://raw.githubusercontent.com/Denisyoya/Proxy-List-Gamt/main/results/txt/socks5.txt
http auto Denisyoya/Proxy-List-Gamt https://raw.githubusercontent.com/Denisyoya/Proxy-List-Gamt/main/results/raw/txt/http.txt
socks4 auto Denisyoya/Proxy-List-Gamt https://raw.githubusercontent.com/Denisyoya/Proxy-List-Gamt/main/results/raw/txt/socks4.txt
http auto MrMarble/proxy-list https://raw.githubusercontent.com/MrMarble/proxy-list/main/http.txt
http auto MrMarble/proxy-list https://raw.githubusercontent.com/MrMarble/proxy-list/main/https.txt
socks4 auto MrMarble/proxy-list https://raw.githubusercontent.com/MrMarble/proxy-list/main/socks4.txt
socks5 auto MrMarble/proxy-list https://raw.githubusercontent.com/MrMarble/proxy-list/main/socks5.txt
socks5 auto amlakdot/Socks5 https://raw.githubusercontent.com/amlakdot/Socks5/main/all_proxies.txt
auto auto MAHDI-143/proxy-checker https://raw.githubusercontent.com/MAHDI-143/proxy-checker/main/proxies.txt
http auto RioMMO/ProxyFree https://raw.githubusercontent.com/RioMMO/ProxyFree/main/HTTP.txt
socks5 auto RioMMO/ProxyFree https://raw.githubusercontent.com/RioMMO/ProxyFree/main/SOCKS5.txt
socks4 auto RioMMO/ProxyFree https://raw.githubusercontent.com/RioMMO/ProxyFree/main/SOCKS4.txt
http auto itsanwar/proxy-scraper https://raw.githubusercontent.com/itsanwar/proxy-scraper/main/http.txt
socks5 auto itsanwar/proxy-scraper https://raw.githubusercontent.com/itsanwar/proxy-scraper/main/socks5.txt
http auto MohammadKobirShah/ProxyScraper-Pro https://raw.githubusercontent.com/MohammadKobirShah/ProxyScraper-Pro/main/proxies/live_http.txt
socks5 auto meid1981101-ui/SOCKS5-OB https://raw.githubusercontent.com/meid1981101-ui/SOCKS5-OB/main/all.txt
http auto withmez/socks5-collector https://raw.githubusercontent.com/withmez/socks5-collector/main/http.txt
socks5 auto withmez/socks5-collector https://raw.githubusercontent.com/withmez/socks5-collector/main/socks5.txt
socks5 auto runoneall/free-socks5-proxy-api https://raw.githubusercontent.com/runoneall/free-socks5-proxy-api/main/data/raw.txt
http auto proxy-radar-com/free-proxy-list https://raw.githubusercontent.com/proxy-radar-com/free-proxy-list/main/http.txt
http auto proxy-radar-com/free-proxy-list https://raw.githubusercontent.com/proxy-radar-com/free-proxy-list/main/https.txt
socks4 auto proxy-radar-com/free-proxy-list https://raw.githubusercontent.com/proxy-radar-com/free-proxy-list/main/socks4.txt
socks5 auto proxy-radar-com/free-proxy-list https://raw.githubusercontent.com/proxy-radar-com/free-proxy-list/main/socks5.txt
http auto gproxynet/free-proxy-list https://raw.githubusercontent.com/gproxynet/free-proxy-list/main/http.txt
socks4 auto gproxynet/free-proxy-list https://raw.githubusercontent.com/gproxynet/free-proxy-list/main/socks4.txt
socks5 auto gproxynet/free-proxy-list https://raw.githubusercontent.com/gproxynet/free-proxy-list/main/socks5.txt
auto auto 0Pwny/proxy-checker https://raw.githubusercontent.com/0Pwny/proxy-checker/main/proxies/alive_proxies.txt
socks5 auto meid1981101-ui/SOCKS5 https://raw.githubusercontent.com/meid1981101-ui/SOCKS5/main/all.txt
http auto Argh94/ProxyProwler https://raw.githubusercontent.com/Argh94/ProxyProwler/main/proxy_output/HTTPS.txt
socks4 auto Argh94/ProxyProwler https://raw.githubusercontent.com/Argh94/ProxyProwler/main/proxy_output/SOCKS4.txt
socks5 auto Argh94/ProxyProwler https://raw.githubusercontent.com/Argh94/ProxyProwler/main/proxy_output/SOCKS5.txt
http html jundymek/free-proxy https://www.sslproxies.org/
http html jundymek/free-proxy https://www.us-proxy.org/
http html jundymek/free-proxy https://free-proxy-list.net/uk-proxy.html
http html jundymek/free-proxy https://free-proxy-list.net/
auto json web:ChillyProxy https://chillyproxy.com/api/tools/free-proxies/details?protocol=all&country=ALL&limit=100
auto web_html web:FreeProxyWorld https://www.freeproxy.world/
auto json web:Proxiware https://papi.proxiware.com/proxies?page=1&country=&protocol=&anonymity=&speed=
auto json web:ProxyLister https://proxylister.com/api/v1/proxies?limit=500&page=1&sort=-last_checked_at
socks5 json web:SCDN https://proxy.scdn.io/api/get_proxy.php?protocol=socks5&count=20&page=1
auto web_html web:ProxyMania https://proxymania.su/free-proxy
auto web_html web:ProxyListOrg https://proxy-list.org/english/index.php
auto auto Skillter/ProxyGather https://www.socks-proxy.net/
auto auto Skillter/ProxyGather https://www.google-proxy.net/
auto auto Skillter/ProxyGather https://free-proxy-list.net/anonymous-proxy.html
auto auto Skillter/ProxyGather https://cyber-gateway.net/get-proxy/free-proxy/24-free-http-proxy
auto web_html web:FreeProxyWorld https://www.freeproxy.world/?page=2
auto web_html web:FreeProxyWorld https://www.freeproxy.world/?page=3
auto json web:Proxiware https://papi.proxiware.com/proxies?page=2&country=&protocol=&anonymity=&speed=
auto json web:Proxiware https://papi.proxiware.com/proxies?page=3&country=&protocol=&anonymity=&speed=
auto json web:ProxyLister https://proxylister.com/api/v1/proxies?limit=500&page=2&sort=-last_checked_at
auto json web:ProxyLister https://proxylister.com/api/v1/proxies?limit=500&page=3&sort=-last_checked_at
http json web:SCDN https://proxy.scdn.io/api/get_proxy.php?protocol=http&count=20&page=1
socks4 json web:SCDN https://proxy.scdn.io/api/get_proxy.php?protocol=socks4&count=20&page=1
auto text web:FreeProxyList https://free-proxy-list.net/api/free-proxy-list-protocol.txt
auto text web:ProxyWing https://proxywing.com/api/free-proxy-list?format=txt&proxy_format=protocolipport
auto json web:Litport https://litport.net/api/free-proxy
auto json web:GeoNode https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc
auto json web:GeoNode https://proxylist.geonode.com/api/proxy-list?limit=500&page=2&sort_by=lastChecked&sort_type=desc
auto json web:GeoNode https://proxylist.geonode.com/api/proxy-list?limit=500&page=3&sort_by=lastChecked&sort_type=desc
auto json web:GeoNode https://proxylist.geonode.com/api/proxy-list?limit=500&page=4&sort_by=lastChecked&sort_type=desc
auto json web:GeoNode https://proxylist.geonode.com/api/proxy-list?limit=500&page=5&sort_by=lastChecked&sort_type=desc
auto json web:GeoNode https://proxylist.geonode.com/api/proxy-list?limit=500&page=6&sort_by=lastChecked&sort_type=desc
auto json web:GeoNode https://proxylist.geonode.com/api/proxy-list?limit=500&page=7&sort_by=lastChecked&sort_type=desc
auto json web:GeoNode https://proxylist.geonode.com/api/proxy-list?limit=500&page=8&sort_by=lastChecked&sort_type=desc
auto json web:GeoNode https://proxylist.geonode.com/api/proxy-list?limit=500&page=9&sort_by=lastChecked&sort_type=desc
auto json web:GeoNode https://proxylist.geonode.com/api/proxy-list?limit=500&page=10&sort_by=lastChecked&sort_type=desc
auto json web:GeoNode https://proxylist.geonode.com/api/proxy-list?limit=500&page=11&sort_by=lastChecked&sort_type=desc
auto json web:GeoNode https://proxylist.geonode.com/api/proxy-list?limit=500&page=12&sort_by=lastChecked&sort_type=desc
http text web:openproxylist.xyz https://openproxylist.xyz/http.txt
socks4 text web:openproxylist.xyz https://openproxylist.xyz/socks4.txt
socks5 text web:openproxylist.xyz https://openproxylist.xyz/socks5.txt
http text web:proxyspace.pro https://proxyspace.pro/http.txt
socks4 text web:proxyspace.pro https://proxyspace.pro/socks4.txt
socks5 text web:proxyspace.pro https://proxyspace.pro/socks5.txt
http text web:spys.me https://spys.me/proxy.txt
"""


def source_catalog(expanded=False):
    rows = []
    for line in SOURCE_TABLE.split('\n'):
        if line:
            protocols, fmt, credit, url = line.split(' ', 3)
            rows.extend(dict(url=url, protocol=p, format=fmt, repository=credit) for p in protocols.split(','))
    return rows


# ---- Command line ----

def _parse_types(groups):
    choices = {'1': 'http', '2': 'https', '3': 'socks4', '4': 'socks5', '5': 'all'}
    selected = []
    for token in re.split(r'[,\s]+', ' '.join(value for group in groups for value in group).strip().lower()):
        token = choices.get(token, token)
        if token and token not in PROXY_TYPES:
            raise ValueError(f'Invalid proxy type: {token}; choose http, https, socks4, socks5 or all')
        selected.extend(PROTOCOLS if token == 'all' else [token] if token else [])
    if not selected:
        raise ValueError('Select at least one proxy type')
    return list(dict.fromkeys(selected))


def _parser():
    import argparse
    p = argparse.ArgumentParser(description='ProxyForge: collect and check proxies, and save plain IP:PORT files, fastest first.')
    add = p.add_argument
    add('--type', '--types', action='append', nargs='+', metavar='TYPE', help='http https socks4 socks5 or all; spaces, commas or repeated flags')
    add('--count', type=int, default=0, help='Stop each type after this many working proxies (default: check everything)')
    outputs = p.add_mutually_exclusive_group()
    outputs.add_argument('-o', '--output', type=Path, help='Output filename for a single type (default: proxies.txt)')
    outputs.add_argument('--output-dir', type=Path, help='Output folder; several types are saved as TYPE_proxies.txt')
    modes = p.add_mutually_exclusive_group()
    modes.add_argument('--mode', choices=('verified', 'supersonic', 'tunnel'), help='verified (default): fast check, then a judge site drops proxies exposing your IP; supersonic: fast check only; tunnel: only ask the proxy to connect')
    modes.add_argument('--supersonic', action='store_true', help='Same as --mode supersonic')
    modes.add_argument('--scrape-only', action='store_true', help='Save candidates without checking them')
    add('--quick', action='store_true', help='Skip the giant dump lists and use only the smaller, fresher ones')
    add('--recheck', action='store_true', help='Test every working proxy again at the end and drop any that died')
    add('--expanded', action='store_true', help=argparse.SUPPRESS)  # every list is built in now
    add('--input', type=Path, action='append', default=[], help='Also check proxies from this file; repeatable')
    add('--sources-file', type=Path, help='JSON source list that replaces the built-in ones')
    add('--no-default-sources', action='store_true', help='Use only --input files')
    add('--check-url', action='append', help='Page to load through each proxy instead of the built-in ones; repeatable')
    add('--expect', help='Text the --check-url page must start with')
    add('--target', help='HOST:PORT for --mode tunnel')
    add('--concurrency', type=int, help='Most connections open at once (default: automatic)')
    add('--connect-timeout', type=float, help='Seconds to wait for a proxy to pick up (default: 2 to 4, from your connection)')
    add('--tunnel-timeout', type=float, default=10, help='Seconds a proxy gets to finish the fast check (default: 10)')
    add('--tunnel-rate', type=float, default=0, help='Most new checks per second; 0 means no limit')
    add('--judge', action='append', help='Judge site for verified mode; repeatable')
    add('--timeout', type=float, default=8, help='Seconds allowed for the judge step (default: 8)')
    add('--rate', type=float, default=20, help='Most judge requests per second (default: 20)')
    add('--checks', type=int, default=1, help='Judge checks per proxy')
    add('--quorum', type=int, help='Judge checks that must pass (default: all)')
    add('--fetch-concurrency', type=int, default=8)
    add('--source-timeout', type=float, default=12)
    add('--source-max-mb', type=float, default=12)
    add('--max-candidates', type=int, default=250000, help='Most candidates per type')
    add('--allow-private', action='store_true', help='Allow private and local addresses')
    add('--ipv6', action='store_true', help='Also include [IPv6]:PORT')
    add('--results-jsonl', type=Path, help='Write full details of every check to this file')
    add('--save-unresolved', action='store_true', help='Also save timed-out endpoints to *_inconclusive.txt')
    add('--no-history', action='store_true', help='Do not remember working proxies and good lists between runs')
    add('--quiet', action='store_true', help='Hide progress')
    add('--allow-http-judge', action='store_true', help=argparse.SUPPRESS)
    add('--fast-window', type=float, help=argparse.SUPPRESS)
    add('--slow-slots', type=int, help=argparse.SUPPRESS)
    add('--version', action='version', version=f'ProxyForge {VERSION}')
    return p


class _Screen:
    """Progress on stderr, IP:PORT on stdout, without the two colliding."""

    def __init__(self, quiet):
        import sys
        self.out, self.err, self.quiet = sys.stdout, sys.stderr, quiet
        self.live, self.shown, self.last = sys.stderr.isatty(), False, 0.0

    def _clear(self):
        if self.shown:
            print('\r\033[K', end='', file=self.err, flush=True)
            self.shown = False

    def progress(self, message):
        if self.quiet:
            return
        if message.startswith('[check]'):
            if self.live:
                import shutil
                self._clear()
                print(message[:shutil.get_terminal_size().columns - 1], end='', file=self.err, flush=True)
                self.shown = True
            elif time.monotonic() - self.last >= 5:
                self.last = time.monotonic()
                print(message, file=self.err, flush=True)
            return
        self._clear()
        print(message, file=self.err, flush=True)

    def proxy(self, endpoint):
        self._clear()
        print(endpoint, file=self.out, flush=True)


class _Output:
    """Saves each proxy the moment it passes, then rewrites the file fastest first."""

    def __init__(self, path):
        self.path, self.stream, self.passed = path, None, {}

    def add(self, endpoint):
        if self.stream is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.stream = self.path.open('w', encoding='utf-8', buffering=1)
        self.stream.write(endpoint + '\n')
        self.passed[endpoint] = self.passed.get(endpoint)

    def close(self, final=None):
        if self.stream is not None:
            self.stream.close()
        names = final
        if names is None:  # stopped early: sort what was found
            names = sorted(self.passed, key=lambda name: self.passed[name] or math.inf)
            if not names:
                return names
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _replace_file(self.path, ''.join(name + '\n' for name in names))
        return names


def main(argv=None):
    import sys
    p = _parser()
    args = p.parse_args(argv)
    mode = args.mode or ('supersonic' if args.supersonic else 'verified')
    if args.type is None and args.supersonic:
        args.type = [['all']]
    if args.type is None:
        if not sys.stdin.isatty():
            p.error('Use --type http|https|socks4|socks5|all when there is no keyboard')
        print('ProxyForge\n1) HTTP\n2) HTTPS\n3) SOCKS4\n4) SOCKS5\n5) All', file=sys.stderr)
        print('Pick types, e.g. 1,4 [5]: ', end='', file=sys.stderr, flush=True)
        args.type = [[sys.stdin.readline().strip() or '5']]
        if args.mode is None and not args.scrape_only:
            print('1) Verified: drops proxies that expose your IP\n2) Supersonic: fastest\nPick a mode [1]: ', end='', file=sys.stderr, flush=True)
            choice = sys.stdin.readline().strip().lower() or '1'
            if choice not in ('1', '2', 'verified', 'supersonic'):
                p.error('Choose 1 or 2')
            mode = 'supersonic' if choice in ('2', 'supersonic') else 'verified'
    try:
        kinds = _parse_types(args.type)
        _number('--source-max-mb', args.source_max_mb, minimum=0.001)
    except ValueError as exc:
        p.error(str(exc))
    if len(kinds) > 1 and args.output:
        p.error('--output is for one type; use --output-dir for several')
    if args.target and mode != 'tunnel':
        p.error('--target needs --mode tunnel; use --check-url for page checks')
    if args.expect and not args.check_url:
        p.error('--expect needs --check-url')
    folder = args.output_dir or Path.cwd()
    paths = {kind: args.output or folder / ('proxies.txt' if len(kinds) == 1 else f'{kind}_proxies.txt') for kind in kinds}
    taken = {path.resolve() for path in paths.values()}
    if args.sources_file and args.sources_file.resolve() in taken:
        p.error('The output file must differ from --sources-file')
    if args.results_jsonl and args.results_jsonl.resolve() in taken | {x.resolve() for x in args.input + [args.sources_file or Path(__file__)]}:
        p.error('--results-jsonl must differ from the other files')
    screen = _Screen(args.quiet)
    files, printed, unresolved = {kind: _Output(path) for kind, path in paths.items()}, set(), {kind: {} for kind in kinds}
    details, results, code = None, None, 1

    def received(kind, endpoint):
        files[kind].add(endpoint)
        if endpoint not in printed:
            printed.add(endpoint)
            screen.proxy(endpoint)

    def result(row):
        kind = row['selected_type']
        if row['ok']:
            files[kind].passed[row['endpoint']] = row['latency_ms']
        elif args.save_unresolved and row['status'] == 'inconclusive':
            unresolved[kind][row['endpoint']] = None
        if details:
            details.write(json.dumps(row) + '\n')

    if threading.current_thread() is threading.main_thread():
        # Treat a polite kill (schedulers, CI) like Ctrl+C so the lists are still finished off.
        import signal
        signal.signal(signal.SIGTERM, lambda *_: signal.raise_signal(signal.SIGINT))
    home = Path(os.environ.get('PROXYFORGE_HOME') or Path.home() / '.proxyforge')
    try:
        sources = [] if args.no_default_sources else None
        if args.sources_file:
            sources = json.loads(args.sources_file.read_text(encoding='utf-8'))
        inputs = []
        if args.input:
            # Read inputs up front: an output file may have the same name.
            import tempfile
            keep = tempfile.TemporaryDirectory(prefix='proxyforge-')
            for index, path in enumerate(args.input):
                if path.stat().st_size > args.source_max_mb * 1e6:
                    raise ValueError(f'Input is larger than --source-max-mb: {path}')
                inputs.append(Path(keep.name) / f'{index}.txt')
                inputs[-1].write_bytes(path.read_bytes())
        if args.results_jsonl:
            args.results_jsonl.parent.mkdir(parents=True, exist_ok=True)
            details = args.results_jsonl.open('w', encoding='utf-8')
        results = asyncio.run(get_many_async(
            kinds, count=args.count, check=not args.scrape_only, sources=sources, expanded=args.expanded, quick=args.quick, input_files=inputs,
            concurrency=args.concurrency, fetch_concurrency=args.fetch_concurrency, timeout=args.timeout, source_timeout=args.source_timeout,
            max_candidates=args.max_candidates, max_source_bytes=int(args.source_max_mb * 1e6), rate=args.rate, checks=args.checks, quorum=args.quorum,
            judges=args.judge, allow_private=args.allow_private, ipv4_only=not args.ipv6, on_progress=screen.progress, on_proxy=received, on_result=result,
            supersonic=mode != 'verified' and not args.scrape_only, supersonic_method='tunnel' if mode == 'tunnel' else 'response', target=args.target,
            check_urls=args.check_url, expect=args.expect, tunnel_timeout=args.tunnel_timeout, tunnel_rate=args.tunnel_rate,
            connect_timeout=args.connect_timeout, recheck=args.recheck,
            history=None if args.no_history or args.no_default_sources else home / 'history.json'))
        code = 0 if any(results.values()) else 2
    except KeyboardInterrupt:
        screen.progress('[stopped] keeping everything found so far')
        code = 130
    except (ValueError, RuntimeError, OSError) as exc:
        screen._clear()
        print(f'ProxyForge: {exc}', file=sys.stderr)
    finally:
        if details:
            details.close()
        for kind, file in files.items():
            saved = file.close(results[kind] if results is not None else None)
            if saved or results is not None:
                screen.progress(f'[saved] {len(saved)} {kind} in {file.path}')
            if args.save_unresolved and unresolved[kind]:
                _replace_file(file.path.with_name(file.path.stem + '_inconclusive.txt'), ''.join(name + '\n' for name in unresolved[kind]))
    return code


if __name__ == '__main__':
    raise SystemExit(main())
