# -*- coding: utf-8 -*-

from __future__ import annotations

import ida_idaapi
import ida_kernwin

from .actions import ACTION_LABEL, ACTION_NAME, ExportSvgAction, PopupHooks, export_current_graph, msg


class IdaSvgPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_KEEP
    comment = "Export IDA graph view to SVG"
    help = "Right-click in a function graph and export the current graph layout as SVG."
    wanted_name = "IDA SVG Export"
    wanted_hotkey = ""

    def init(self):
        self._handler = ExportSvgAction()
        ida_kernwin.unregister_action(ACTION_NAME)
        desc = ida_kernwin.action_desc_t(
            ACTION_NAME,
            ACTION_LABEL,
            self._handler,
            None,
            "Export the current graph view as SVG",
            -1,
        )
        if not ida_kernwin.register_action(desc):
            msg("action was already registered or could not be registered")
        self._hooks = PopupHooks()
        self._hooks.hook()
        msg("loaded")
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        export_current_graph()

    def term(self):
        try:
            self._hooks.unhook()
        except Exception:
            pass
        ida_kernwin.unregister_action(ACTION_NAME)
        msg("unloaded")
