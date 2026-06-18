# -*- coding: utf-8 -*-

from __future__ import annotations

import os

import ida_funcs
import ida_idaapi
import ida_kernwin
import ida_name
import idc

from .graph import from_function, from_viewer
from .svg import render_svg
from .theme import load_theme


ACTION_NAME = "idasvg:export_graph_svg"
ACTION_LABEL = "Export graph as SVG..."


def msg(text: str) -> None:
    print("[idasvg] %s" % text)


def _is_bad_ea(ea: int) -> bool:
    return ea in (ida_idaapi.BADADDR, idc.BADADDR)


def _default_svg_name(ea: int) -> str:
    func = ida_funcs.get_func(ea)
    if not func:
        return "ida_graph.svg"
    name = ida_name.get_ea_name(func.start_ea) or ("sub_%x" % func.start_ea)
    return "%s.svg" % "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name)


def _is_function_disasm(widget, ea: int) -> bool:
    if not widget or _is_bad_ea(ea):
        return False
    if ida_kernwin.get_widget_type(widget) != ida_kernwin.BWN_DISASM:
        return False
    return ida_funcs.get_func(ea) is not None


def _activate_graph_view(widget) -> None:
    ida_kernwin.activate_widget(widget, True)
    if ida_kernwin.get_view_renderer_type(widget) != ida_kernwin.TCCRT_GRAPH:
        ida_kernwin.set_view_renderer_type(widget, ida_kernwin.TCCRT_GRAPH)
        ida_kernwin.refresh_idaview_anyway()


def export_function_svg(ea: int, path: str) -> str:
    theme = load_theme(ea)
    graph = from_function(ea, theme)
    svg = render_svg(graph, theme)
    with open(path, "w", encoding="utf-8") as fp:
        fp.write(svg)
    return os.path.abspath(path)


def export_current_graph(widget=None, ea=None) -> None:
    widget = widget or ida_kernwin.get_current_widget()
    ea = ida_kernwin.get_screen_ea() if ea is None else ea
    if not widget or _is_bad_ea(ea):
        ida_kernwin.warning("idasvg: no active disassembly view.")
        return
    if not _is_function_disasm(widget, ea):
        ida_kernwin.warning("idasvg: place the cursor inside a function.")
        return

    path = ida_kernwin.ask_file(True, _default_svg_name(ea), "Export graph as SVG")
    if not path:
        return
    if not path.lower().endswith(".svg"):
        path += ".svg"

    try:
        _activate_graph_view(widget)
        theme = load_theme(ea)
        graph = from_viewer(widget, ea, theme)
        svg = render_svg(graph, theme)
        with open(path, "w", encoding="utf-8") as fp:
            fp.write(svg)
        msg("exported %s" % os.path.abspath(path))
        ida_kernwin.info("idasvg: exported %s" % path)
    except Exception as exc:
        msg("export failed: %s" % exc)
        ida_kernwin.warning("idasvg: export failed:\n%s" % exc)


class ExportSvgAction(ida_kernwin.action_handler_t):
    def activate(self, ctx):
        export_current_graph(ctx.widget, ctx.cur_ea)
        return 1

    def update(self, ctx):
        try:
            if _is_function_disasm(ctx.widget, ctx.cur_ea):
                return ida_kernwin.AST_ENABLE_FOR_WIDGET
        except Exception:
            pass
        return ida_kernwin.AST_DISABLE_FOR_WIDGET


class PopupHooks(ida_kernwin.UI_Hooks):
    def finish_populating_widget_popup(self, widget, popup_handle, ctx=None):
        try:
            ea = ctx.cur_ea if ctx is not None else ida_kernwin.get_screen_ea()
            if _is_function_disasm(widget, ea):
                ida_kernwin.attach_action_to_popup(widget, popup_handle, ACTION_NAME, None)
        except Exception as exc:
            msg("could not attach popup action: %s" % exc)
