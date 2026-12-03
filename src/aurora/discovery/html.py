"""HTML extraction for discovery, using only the standard library.

``html.parser`` is used instead of BeautifulSoup because the extractor only
needs three things — links, forms and comments — and because the scanner must
keep running on a bare interpreter (``python3 run.py scan``), where no
third-party parser exists.

The parser is deliberately forgiving: malformed markup is common in the wild and
a discovery pass that raises on it would stop before it found anything. Anything
that cannot be attributed to a tag is simply dropped.
"""

from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser

__all__ = ["Form", "FormField", "HtmlDocument", "parse_html"]

#: A form is treated as CSRF-protected when it carries a hidden field named like
#: one of these. Name heuristics are all a GET-only scanner can use: the token
#: is only a guess until a POST is replayed with it, which this phase does not do.
_CSRF_NAMES = frozenset(
    {
        "csrf",
        "csrf_token",
        "csrftoken",
        "csrfmiddlewaretoken",
        "_csrf",
        "_csrf_token",
        "_token",
        "authenticity_token",
        "__requestverificationtoken",
        "xsrf",
        "xsrf_token",
    }
)


@dataclass(frozen=True, slots=True)
class FormField:
    """One ``<input>`` belonging to a form."""

    name: str
    type: str = "text"
    value: str = ""


@dataclass(frozen=True, slots=True)
class Form:
    """A discovered form. ``action`` is the raw attribute, possibly empty."""

    action: str
    method: str
    fields: tuple[FormField, ...]

    @property
    def has_password(self) -> bool:
        return any(field.type == "password" for field in self.fields)

    @property
    def csrf_field(self) -> FormField | None:
        for field in self.fields:
            if field.type != "hidden":
                continue
            name = field.name.strip().lower()
            if name in _CSRF_NAMES or name.endswith(("token", "_token")):
                return field
        return None

    @property
    def text_fields(self) -> tuple[FormField, ...]:
        wanted = {"text", "search", "email", "url", "tel", "number"}
        return tuple(field for field in self.fields if field.type in wanted and field.name)


@dataclass(frozen=True, slots=True)
class HtmlDocument:
    """What discovery keeps from one HTML response."""

    title: str = ""
    links: tuple[str, ...] = ()
    forms: tuple[Form, ...] = ()
    comments: tuple[str, ...] = ()
    scripts: tuple[str, ...] = ()
    inline_scripts: tuple[str, ...] = ()

    @property
    def directory_listing(self) -> bool:
        return self.title.strip().lower().startswith("index of ")


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._title: list[str] = []
        self._in_title = 0
        self._links: list[str] = []
        self._forms: list[Form] = []
        self._comments: list[str] = []
        self._current: dict[str, object] | None = None
        self._fields: list[FormField] = []
        self._scripts: list[str] = []
        self._inline_scripts: list[str] = []
        self._in_script = 0
        self._script_text: list[str] = []

    # -- forms ---------------------------------------------------------
    def _close_form(self) -> None:
        if self._current is None:
            return
        self._forms.append(
            Form(
                action=str(self._current.get("action", "")),
                method=str(self._current.get("method", "get")),
                fields=tuple(self._fields),
            )
        )
        self._current = None
        self._fields = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {name.lower(): (value or "") for name, value in attrs}
        if tag == "title":
            self._in_title += 1
            return
        if tag == "a":
            href = attributes.get("href", "").strip()
            if href:
                self._links.append(href)
            return
        if tag == "iframe":
            src = attributes.get("src", "").strip()
            if src:
                self._links.append(src)
            return
        if tag == "script":
            src = attributes.get("src", "").strip()
            if src:
                self._scripts.append(src)
            else:
                self._in_script += 1
                self._script_text = []
            return
        if tag == "form":
            self._close_form()
            self._current = {
                "action": attributes.get("action", "").strip(),
                "method": (attributes.get("method", "get") or "get").strip().lower(),
            }
            return
        if tag == "input" and self._current is not None:
            name = attributes.get("name", "").strip()
            field_type = (attributes.get("type", "text") or "text").strip().lower()
            if name:
                self._fields.append(
                    FormField(name=name, type=field_type, value=attributes.get("value", ""))
                )

    def handle_endtag(self, tag: str) -> None:
        if tag == "title" and self._in_title:
            self._in_title -= 1
        elif tag == "script" and self._in_script:
            self._in_script -= 1
            text = "".join(self._script_text).strip()
            if text:
                self._inline_scripts.append(text)
            self._script_text = []
        elif tag == "form":
            self._close_form()

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title.append(data)
        elif self._in_script:
            self._script_text.append(data)

    def handle_comment(self, data: str) -> None:
        text = data.strip()
        if text:
            self._comments.append(text)

    def finish(self) -> HtmlDocument:
        self._close_form()
        return HtmlDocument(
            title=" ".join("".join(self._title).split()),
            links=tuple(dict.fromkeys(self._links)),
            forms=tuple(self._forms),
            comments=tuple(self._comments),
            scripts=tuple(dict.fromkeys(self._scripts)),
            inline_scripts=tuple(self._inline_scripts),
        )


def parse_html(text: str) -> HtmlDocument:
    """Parse *text*, never raising on malformed markup."""

    collector = _Collector()
    try:
        collector.feed(text)
        collector.close()
    except Exception:  # pragma: no cover - HTMLParser is very tolerant
        pass
    return collector.finish()
