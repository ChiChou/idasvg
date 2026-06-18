# -*- coding: utf-8 -*-

from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
import os
import re
import tempfile

import ida_kernwin
import ida_lines
import idc


@dataclass(frozen=True)
class Theme:
    background: str = "#b8b8b8"
    node_fill: str = "#242424"
    node_header_fill: str = "#f0f0f0"
    node_stroke: str = "#111111"
    edge: str = "#606060"
    jump_edge: str = "#0066d8"
    true_edge: str = "#00aa00"
    false_edge: str = "#e00000"
    switch_edge: str = "#d09000"
    stack_var: str = "#ff8c00"
    text: str = "#eeeeee"
    colors_by_tag: dict[str, str] | None = None

    def color_for_tag(self, tag: str) -> str:
        if self.colors_by_tag and tag in self.colors_by_tag:
            return self.colors_by_tag[tag]
        return self.text


def bgr_to_css(color: int | None, fallback: str) -> str:
    if color is None or color < 0 or color == 0xFFFFFFFF:
        return fallback
    return "#%02x%02x%02x" % (color & 0xFF, (color >> 8) & 0xFF, (color >> 16) & 0xFF)


def _line_color_map() -> dict[str, str]:
    def tag(name: str) -> str | None:
        return getattr(ida_lines, name, None)

    pairs = {
        "SCOLOR_DEFAULT": "#eeeeee",
        "SCOLOR_INSN": "#eeeeee",
        "SCOLOR_REG": "#66c7c7",
        "SCOLOR_NUMBER": "#ff4f2f",
        "SCOLOR_DNUM": "#ff4f2f",
        "SCOLOR_VOIDOP": "#ff4f2f",
        "SCOLOR_CHAR": "#ff9f2f",
        "SCOLOR_STRING": "#ff9f2f",
        "SCOLOR_DSTR": "#ff9f2f",
        "SCOLOR_DCHAR": "#ff9f2f",
        "SCOLOR_LOCNAME": "#ffd400",
        "SCOLOR_CODNAME": "#ffd400",
        "SCOLOR_DATNAME": "#ffd400",
        "SCOLOR_DNAME": "#ffd400",
        "SCOLOR_DEMNAME": "#ffd400",
        "SCOLOR_IMPNAME": "#ffd400",
        "SCOLOR_UNKNAME": "#ffd400",
        "SCOLOR_SYMBOL": "#eeeeee",
        "SCOLOR_KEYWORD": "#eeeeee",
        "SCOLOR_REGCMT": "#f0b4df",
        "SCOLOR_RPTCMT": "#808080",
        "SCOLOR_AUTOCMT": "#808080",
        "SCOLOR_EXTRA": "#808080",
        "SCOLOR_ERROR": "#ff4040",
    }
    return {tag(name): color for name, color in pairs.items() if tag(name) is not None}


class _HtmlThemeParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.background: str | None = None
        self.text: str | None = None
        self.colors: list[str] = []
        self._in_style = False

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "style":
            self._in_style = True
        attrs_map = dict(attrs)
        style = attrs_map.get("style", "")
        self._read_style(style)

    def handle_endtag(self, tag):
        if tag.lower() == "style":
            self._in_style = False

    def handle_data(self, data):
        if self._in_style:
            self._read_style(data)

    def _read_style(self, style: str) -> None:
        declarations = {}
        chunks = re.split(r"[;{}]", style)
        for chunk in chunks:
            if ":" not in chunk:
                continue
            key, value = chunk.split(":", 1)
            declarations[key.strip().lower()] = value.strip()

        background = declarations.get("background-color") or declarations.get("background")
        if background and self.background is None:
            self.background = background

        color = declarations.get("color")
        if color:
            if self.text is None:
                self.text = color
            if color not in self.colors:
                self.colors.append(color)


def _sample_html_theme(ea: int) -> tuple[str | None, str | None]:
    with tempfile.TemporaryDirectory(prefix="idasvg_") as tmpdir:
        path = os.path.join(tmpdir, "theme.html")
        idc.gen_file(idc.OFILE_ASM, path, ea, ea + 1, idc.GENFLG_GENHTML)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fp:
                data = fp.read()
        except OSError:
            return None, None

    parser = _HtmlThemeParser()
    parser.feed(data)
    return parser.background, parser.text


def load_theme(ea: int | None = None) -> Theme:
    colors_by_tag = _line_color_map()
    text = colors_by_tag.get(getattr(ida_lines, "SCOLOR_DEFAULT", ""), "#eeeeee")
    background = "#b8b8b8"

    if ea is None:
        ea = ida_kernwin.get_screen_ea()
    if ea is not None and ea != idc.BADADDR:
        html_background, html_text = _sample_html_theme(ea)
        background = html_background or background
        text = html_text or text

    return Theme(
        background=background,
        node_fill="#242424",
        node_header_fill="#f0f0f0",
        node_stroke="#111111",
        edge="#606060",
        jump_edge="#0066d8",
        true_edge="#00aa00",
        false_edge="#e00000",
        switch_edge="#d09000",
        stack_var="#ff8c00",
        text=text,
        colors_by_tag=colors_by_tag,
    )
