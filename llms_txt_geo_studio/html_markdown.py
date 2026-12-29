"""Component 2: Zero-Dependency HTML-to-Clean-Markdown, JSON-LD Schema.org & RAG Chunk Extractor.

Completed with human-assisted bugfixes over SENTINEL's stdlib html.parser attempt (`attempt-0002`).
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import Any

_SKIP_TAGS = frozenset({"script", "style", "noscript", "nav", "footer", "svg"})
_HEADING_TAGS = {"h1": 1, "h2": 2, "h3": 3}


def _collect_schema_types(obj: Any, out: set[str]) -> None:
    if isinstance(obj, dict):
        raw_t = obj.get("@type")
        if isinstance(raw_t, str) and raw_t.strip():
            out.add(raw_t.strip())
        elif isinstance(raw_t, list):
            for item in raw_t:
                if isinstance(item, str) and item.strip():
                    out.add(item.strip())
        for v in obj.values():
            if isinstance(v, (dict, list)):
                _collect_schema_types(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_schema_types(item, out)


class _CleanMarkdownParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self.meta_description: str = ""
        self.canonical_url: str = ""
        self.json_ld_blocks: list[str] = []
        self.headings: list[dict[str, Any]] = []
        self.blocks: list[str] = []

        self._in_title = False
        self._in_json_ld = False
        self._json_ld_buf: list[str] = []
        self._skip_depth = 0
        self._heading_level: int | None = None
        self._heading_buf: list[str] = []
        self._text_buf: list[str] = []
        self._in_li = False

    def _flush_text(self) -> None:
        text = re.sub(r"\s+", " ", "".join(self._text_buf)).strip()
        self._text_buf.clear()
        if text:
            prefix = "- " if self._in_li else ""
            self.blocks.append(f"{prefix}{text}")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if t == "title":
            self._in_title = True
            return
        if t == "meta" and attr_map.get("name", "").lower() == "description":
            if not self.meta_description and attr_map.get("content", "").strip():
                self.meta_description = attr_map["content"].strip()
            return
        if t == "link" and "canonical" in attr_map.get("rel", "").lower().split():
            if not self.canonical_url and attr_map.get("href", "").strip():
                self.canonical_url = attr_map["href"].strip()
            return
        if t == "script":
            if "ld+json" in attr_map.get("type", "").lower():
                self._in_json_ld = True
                self._json_ld_buf.clear()
            self._skip_depth += 1
            return
        if t in _SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return

        if t in _HEADING_TAGS:
            self._flush_text()
            self._heading_level = _HEADING_TAGS[t]
            self._heading_buf.clear()
        elif t in ("p", "div", "section", "article", "br", "tr"):
            self._flush_text()
        elif t == "li":
            self._flush_text()
            self._in_li = True

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
            return
        if t == "script":
            if self._in_json_ld:
                self.json_ld_blocks.append("".join(self._json_ld_buf))
                self._json_ld_buf.clear()
                self._in_json_ld = False
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if t in _SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return

        if t in _HEADING_TAGS and self._heading_level == _HEADING_TAGS[t]:
            htext = re.sub(r"\s+", " ", "".join(self._heading_buf)).strip()
            self._heading_buf.clear()
            if htext:
                self.headings.append({"level": self._heading_level, "text": htext})
                self.blocks.append(f"{'#' * self._heading_level} {htext}")
            self._heading_level = None
        elif t == "li":
            self._flush_text()
            self._in_li = False
        elif t in ("p", "div", "section", "article", "ul", "ol"):
            self._flush_text()

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
            return
        if self._in_json_ld:
            self._json_ld_buf.append(data)
            return
        if self._skip_depth > 0:
            return
        if self._heading_level is not None:
            self._heading_buf.append(data)
        else:
            self._text_buf.append(data)


def _chunk_markdown(markdown: str, chunk_size: int, overlap: int) -> list[dict[str, Any]]:
    text = markdown.strip()
    if not text:
        return []
    size = max(32, int(chunk_size))
    ov = max(0, min(int(overlap), size - 1))
    step = max(1, size - ov)
    chunks: list[dict[str, Any]] = []
    start = 0
    idx = 0
    n = len(text)
    while start < n:
        end = min(n, start + size)
        piece = text[start:end].strip()
        if piece:
            chunks.append({
                "chunk_index": idx,
                "text": piece,
                "char_count": len(piece),
                "approx_tokens": max(1, len(piece) // 4),
            })
            idx += 1
        if end >= n:
            break
        start += step
    return chunks


def extract_page_markdown(
    html_text: str,
    *,
    url: str = "",
    chunk_size_chars: int = 800,
    chunk_overlap_chars: int = 100,
) -> dict[str, Any]:
    """Extract clean Markdown, metadata, Schema.org JSON-LD types, and RAG chunks from HTML using Python stdlib."""
    parser = _CleanMarkdownParser()
    parser.feed(html_text or "")
    parser._flush_text()

    schema_types: set[str] = set()
    for raw_json in parser.json_ld_blocks:
        try:
            parsed = json.loads(raw_json)
            _collect_schema_types(parsed, schema_types)
        except Exception:
            continue

    markdown = "\n\n".join(parser.blocks)
    markdown = re.sub(r"\n{3,}", "\n\n", markdown).strip()
    words = re.findall(r"\b\w+\b", markdown)
    title = re.sub(r"\s+", " ", "".join(parser.title_parts)).strip()

    return {
        "url": url,
        "title": title,
        "meta_description": parser.meta_description,
        "canonical_url": parser.canonical_url or url,
        "headings": parser.headings,
        "schema_org_types": sorted(schema_types),
        "markdown": markdown,
        "word_count": len(words),
        "rag_chunks": _chunk_markdown(markdown, chunk_size_chars, chunk_overlap_chars),
    }
