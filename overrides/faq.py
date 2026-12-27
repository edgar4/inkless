import re
from html import unescape


def _text(html):
    return " ".join(unescape(re.sub(r"<[^>]+>", "", html)).replace("¶", "").split())


def on_page_content(html, page, **_):
    if page.file.src_uri == "faq.md":
        page.meta["faq"] = [
            {"@type": "Question", "name": _text(q), "acceptedAnswer": {"@type": "Answer", "text": _text(a)}}
            for q, a in re.findall(r"<h2[^>]*>(.*?)</h2>(.*?)(?=<h2|$)", html, re.S)
        ]
