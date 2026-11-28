"""Discovery: bounded crawling and standard-library HTML extraction."""

from __future__ import annotations

from aurora.discovery.crawler import CrawlResult, Page, crawl, decode_body, is_html
from aurora.discovery.html import Form, FormField, HtmlDocument, parse_html

__all__ = [
    "CrawlResult",
    "Form",
    "FormField",
    "HtmlDocument",
    "Page",
    "crawl",
    "decode_body",
    "is_html",
    "parse_html",
]
