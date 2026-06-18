# -*- coding: utf-8 -*-
"""IDA Pro plugin entry point."""

import sys


def PLUGIN_ENTRY():
    for name in list(sys.modules):
        if name == "idasvg_exporter" or name.startswith("idasvg_exporter."):
            del sys.modules[name]

    from idasvg_exporter.ida_plugin import IdaSvgPlugin

    return IdaSvgPlugin()
