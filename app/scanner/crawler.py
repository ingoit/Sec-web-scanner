"""In-scope web crawler (spider). Discovers pages, links, forms and endpoints,
strictly within the target domain (subdomains optional)."""
import re
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlsplit, parse_qsl, urlencode

from .http_client import ScopedClient, normalize_url
from .scope import ScopeViolation
from .. import config

LINK_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
INPUT_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
ATTR_RE = re.compile(r"""(\w+)\s*=\s*["']([^"']*)["']""")


@dataclass
class Page:
    url: str
    status: int
    title: str = ""
    forms: list = field(default_factory=list)
    links: list = field(default_factory=list)


@dataclass
class Form:
    action: str
    method: str
    inputs: list  # list of (name, type)


def _is_crawlable(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return not path.endswith((
        ".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".css", ".js",
        ".pdf", ".zip", ".tar", ".gz", ".mp4", ".mp3", ".woff", ".woff2", ".ttf",
    ))


def _extract_forms(html: str, base_url: str) -> list:
    forms = []
    for match in FORM_RE.finditer(html):
        tag = match.group(0)
        attrs = dict(ATTR_RE.findall(tag))
        action = urljoin(base_url, attrs.get("action") or base_url)
        method = (attrs.get("method") or "get").upper()
        inputs = []
        for im in INPUT_RE.finditer(html[match.end():]):
            iattrs = dict(ATTR_RE.findall(im.group(0)))
            name = iattrs.get("name")
            if name:
                inputs.append((name, (iattrs.get("type") or "text").lower()))
            if im.group(0).lower().startswith("</form"):
                break
        forms.append(Form(action=action, method=method, inputs=inputs))
    return forms


async def crawl(client: ScopedClient, scope, start_url: str,
                max_pages: int = None, max_depth: int = None) -> list:
    max_pages = max_pages or config.MAX_PAGES
    max_depth = max_depth or config.MAX_DEPTH
    seen = set()
    pages = []
    queue = deque([(normalize_url(urldefrag(start_url)[0]), 0)])

    while queue and len(pages) < max_pages:
        url, depth = queue.popleft()
        if url in seen or depth > max_depth:
            continue
        seen.add(url)
        try:
            resp = await client.get(url)
        except ScopeViolation:
            continue
        except Exception:
            continue
        ctype = resp.headers.get("content-type", "")
        page = Page(url=url, status=resp.status_code)
        if "text/html" in ctype:
            html = resp.text
            title_m = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
            page.title = (title_m.group(1).strip() if title_m else "")
            page.forms = _extract_forms(html, url)
            for raw in LINK_RE.findall(html):
                link = urldefrag(urljoin(url, raw))[0]
                if not _is_crawlable(link):
                    continue
                try:
                    client.scope.check_url(link)
                except ScopeViolation:
                    continue
                page.links.append(normalize_url(link))
                if link not in seen and depth + 1 <= max_depth:
                    queue.append((normalize_url(link), depth + 1))
        pages.append(page)
    return pages


def extract_params(url: str) -> list:
    return [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]


def with_param(url: str, param: str, value: str) -> str:
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param]
    query.append((param, value))
    return parts._replace(query=urlencode(query)).geturl()
