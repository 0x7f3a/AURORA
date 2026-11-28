"""HTML extraction used by discovery."""

from __future__ import annotations

from aurora.discovery.html import parse_html


def test_title_links_forms_and_comments_are_extracted():
    document = parse_html(
        """
        <html><head><title> Lab  App </title></head>
        <body>
        <!-- TODO: remove debug endpoint -->
        <a href="/search?q=1">search</a>
        <a href="/search?q=1">duplicate</a>
        <a href="mailto:ops@lab.test">mail</a>
        <iframe src="/frame"></iframe>
        <form action="/login" method="POST">
          <input type="text" name="username">
          <input type="password" name="password" value="">
          <input type="hidden" name="csrf_token" value="abc">
          <input type="submit" value="go">
        </form>
        </body></html>
        """
    )
    assert document.title == "Lab App"
    assert document.links.count("/search?q=1") == 1
    assert "mailto:ops@lab.test" in document.links
    assert "/frame" in document.links

    form = document.forms[0]
    assert form.action == "/login"
    assert form.method == "post"
    assert form.has_password
    assert form.csrf_field is not None and form.csrf_field.name == "csrf_token"
    assert [field.name for field in form.text_fields] == ["username"]
    assert document.comments == ("TODO: remove debug endpoint",)


def test_password_form_without_a_token_field_has_no_csrf_field():
    document = parse_html(
        '<form action="/login" method="post">'
        '<input type="password" name="password"></form>'
    )
    form = document.forms[0]
    assert form.has_password
    assert form.csrf_field is None


def test_directory_listing_is_recognised_from_the_title():
    assert parse_html("<title>Index of /backup</title>").directory_listing
    assert not parse_html("<title>Backups</title>").directory_listing


def test_malformed_markup_does_not_raise():
    document = parse_html("<html><body><form><input name=x><<>></body>")
    assert document.forms[0].fields[0].name == "x"


def test_self_closing_input_is_collected():
    document = parse_html('<form action="/x"><input name="q" type="search" /></form>')
    assert document.forms[0].fields[0].type == "search"
