# -*- coding: utf-8 -*-

from __future__ import annotations

from dataclasses import dataclass
import os
import re
import tempfile

import ida_kernwin
import ida_lines
import ida_bytes
import ida_frame
import ida_idaapi
import ida_name
import ida_typeinf
import idc

from .theme import Theme


@dataclass(frozen=True)
class TextSpan:
    text: str
    color: str


Line = list[TextSpan]
_ADDRESS_PREFIX_RE = re.compile(r"^\s*[0-9A-Fa-f]{8,16}\s+")
_STACK_VAR_RE = re.compile(r"^\s*([A-Za-z_.$?][\w.$?@]*)\s*=\s*(-?(?:0x[0-9A-Fa-f]+|\d+))\s*$")
_STACK_NAME_RE = re.compile(r"^(?:var|arg)_[\w.$?@]+$")


def split_tagged_line(line: str, theme: Theme) -> Line:
    spans: Line = []
    color_stack = [theme.text]
    buf: list[str] = []
    i = 0

    def flush() -> None:
        if buf:
            spans.append(TextSpan("".join(buf), color_stack[-1]))
            buf.clear()

    while i < len(line):
        ch = line[i]
        if ch == ida_lines.COLOR_ON and i + 1 < len(line):
            flush()
            tag = line[i + 1]
            if tag == getattr(ida_lines, "SCOLOR_ADDR", ""):
                i += 2 + getattr(ida_lines, "COLOR_ADDR_SIZE", 0)
                continue
            color_stack.append(theme.color_for_tag(tag))
            i += 2
        elif ch == ida_lines.COLOR_OFF and i + 1 < len(line):
            flush()
            if len(color_stack) > 1:
                color_stack.pop()
            i += 2
        elif ch == ida_lines.COLOR_ESC and i + 1 < len(line):
            buf.append(line[i + 1])
            i += 2
        elif ch == ida_lines.COLOR_ADDR:
            i += 1 + getattr(ida_lines, "COLOR_ADDR_SIZE", 0)
        elif ch == ida_lines.COLOR_INV:
            i += 1
        else:
            buf.append(ch)
            i += 1

    flush()
    return _color_stack_names(spans, theme)


def _color_stack_names(spans: Line, theme: Theme) -> Line:
    result: Line = []
    for span in spans:
        if _STACK_NAME_RE.match(span.text):
            result.append(TextSpan(span.text, theme.stack_var))
        else:
            result.append(span)
    return result


def _var_line(name: str, value: str, theme: Theme) -> Line:
    return [
        TextSpan(name, theme.stack_var),
        TextSpan("= ", theme.text),
        TextSpan(value, theme.color_for_tag(getattr(ida_lines, "SCOLOR_NUMBER", ""))),
    ]


def _format_stack_offset(value: int) -> str:
    if value == 0:
        return "0"
    prefix = "-" if value < 0 else ""
    magnitude = abs(value)
    if magnitude < 10:
        return "%s%d" % (prefix, magnitude)
    return "%s0x%X" % (prefix, magnitude)


def _frame_variable_lines(func, theme: Theme) -> list[Line]:
    try:
        frame_tif = ida_typeinf.tinfo_t()
        if not frame_tif.get_func_frame(func):
            return []
        udt = ida_typeinf.udt_type_data_t()
        if not frame_tif.get_udt_details(udt):
            return []
    except Exception:
        return []

    result: list[Line] = []
    seen: set[str] = set()
    for idx in range(udt.size()):
        member = udt.at(idx)
        name = str(member.name)
        if not name or name in seen or not _STACK_NAME_RE.match(name):
            continue
        if member.is_special_member() or member.is_retaddr() or member.is_savregs():
            continue
        try:
            frame_offset = int(member.offset // 8)
            value = -int(ida_frame.lvar_off(func, frame_offset))
        except Exception:
            continue
        seen.add(name)
        result.append(_var_line(name, _format_stack_offset(value), theme))
    return result


def stack_variable_lines(func, start_ea: int, end_ea: int, theme: Theme) -> list[Line]:
    frame_lines = _frame_variable_lines(func, theme)
    if frame_lines:
        return frame_lines

    result: list[Line] = []
    variables: list[tuple[str, str]] = []
    seen: set[str] = set()

    with tempfile.TemporaryDirectory(prefix="idasvg_vars_") as tmpdir:
        path = os.path.join(tmpdir, "function.asm")
        idc.gen_file(idc.OFILE_ASM, path, start_ea, end_ea, idc.GENFLG_GENHTML)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fp:
                raw_lines = fp.readlines()
        except OSError:
            raw_lines = []

    for raw_line in raw_lines:
        plain = ida_lines.tag_remove(raw_line).rstrip()
        plain = _ADDRESS_PREFIX_RE.sub("", plain)
        match = _STACK_VAR_RE.match(plain)
        if not match:
            continue
        name, value = match.groups()
        if name in seen:
            continue
        seen.add(name)
        variables.append((name, value))
    result.extend(_var_line(name, value, theme) for name, value in variables)
    return result


def block_lines(start_ea: int, end_ea: int, theme: Theme) -> list[Line]:
    result: list[Line] = []

    label = ida_name.get_ea_name(start_ea)
    if label and not label.startswith("sub_"):
        result.append([TextSpan(label, theme.color_for_tag(getattr(ida_lines, "SCOLOR_LOCNAME", "")))])

    ea = start_ea
    while ea < end_ea and ea != ida_idaapi.BADADDR:
        text = ida_lines.generate_disasm_line(ea, ida_lines.GENDSM_FORCE_CODE)
        if text:
            result.append(split_tagged_line(str(text).strip(), theme))
        next_ea = ida_bytes.next_head(ea, end_ea)
        if next_ea == ida_idaapi.BADADDR or next_ea <= ea:
            break
        ea = next_ea

    return result
