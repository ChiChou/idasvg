# -*- coding: utf-8 -*-

from __future__ import annotations

from xml.etree import ElementTree as ET

from .graph import GraphExport, HEADER_HEIGHT
from .theme import Theme


FONT_FAMILY = "Menlo, Consolas, 'DejaVu Sans Mono', monospace"
FONT_SIZE = 12
LINE_HEIGHT = 15
NODE_PAD_X = 10
NODE_PAD_Y = 8
MARGIN = 24


ET.register_namespace("", "http://www.w3.org/2000/svg")
SVG_NS = "http://www.w3.org/2000/svg"
XML_NS = "http://www.w3.org/XML/1998/namespace"


def _tag(name: str) -> str:
    return "{%s}%s" % (SVG_NS, name)


def _xml_text(text: str) -> str:
    return "".join(
        ch
        for ch in text
        if ch in "\t\n\r" or ord(ch) >= 0x20
    )


def render_svg(graph: GraphExport, theme: Theme) -> str:
    if not graph.nodes:
        raise RuntimeError("The graph has no visible nodes to export.")

    min_x = min(node.rect.left for node in graph.nodes) - MARGIN
    min_y = min(node.rect.top for node in graph.nodes) - MARGIN
    max_x = max(node.rect.right for node in graph.nodes) + MARGIN
    max_y = max(node.rect.bottom for node in graph.nodes) + MARGIN
    width = max_x - min_x
    height = max_y - min_y

    def tx(x: int) -> str:
        return str(x - min_x)

    def ty(y: int) -> str:
        return str(y - min_y)

    root = ET.Element(
        _tag("svg"),
        {
            "width": str(width),
            "height": str(height),
            "viewBox": "0 0 %d %d" % (width, height),
        },
    )

    defs = ET.SubElement(root, _tag("defs"))
    marker = ET.SubElement(
        defs,
        _tag("marker"),
        {
            "id": "arrow",
            "markerWidth": "10",
            "markerHeight": "8",
            "refX": "9",
            "refY": "4",
            "orient": "auto",
            "markerUnits": "strokeWidth",
        },
    )
    ET.SubElement(marker, _tag("path"), {"d": "M 0 0 L 10 4 L 0 8 z", "fill": "context-stroke"})

    style = ET.SubElement(defs, _tag("style"))
    style.text = (
        "text { font-family: %s; font-size: %dpx; dominant-baseline: hanging; white-space: pre; }"
        "tspan { white-space: pre; }"
        ".node rect { stroke-width: 1.2; }"
        ".edge { fill: none; stroke-width: 1.4; marker-end: url(#arrow); }"
    ) % (FONT_FAMILY, FONT_SIZE)

    ET.SubElement(root, _tag("rect"), {"width": "100%", "height": "100%", "fill": theme.background})
    title = ET.SubElement(root, _tag("title"))
    title.text = _xml_text(graph.title)

    for edge in graph.edges:
        points = [(x - min_x, y - min_y) for x, y in edge.points]
        if len(points) < 2:
            continue
        d = "M %d %d " % points[0]
        d += " ".join("L %d %d" % point for point in points[1:])
        ET.SubElement(root, _tag("path"), {"class": "edge", "d": d, "stroke": edge.color})

    for node in graph.nodes:
        group = ET.SubElement(root, _tag("g"), {"class": "node", "id": "node_%d" % node.node_id})
        body_height = max(0, node.rect.height - HEADER_HEIGHT)
        ET.SubElement(
            group,
            _tag("rect"),
            {
                "x": tx(node.rect.left),
                "y": ty(node.rect.top + HEADER_HEIGHT),
                "width": str(node.rect.width),
                "height": str(body_height),
                "fill": node.fill,
            },
        )
        ET.SubElement(
            group,
            _tag("rect"),
            {
                "x": tx(node.rect.left),
                "y": ty(node.rect.top),
                "width": str(node.rect.width),
                "height": str(HEADER_HEIGHT),
                "fill": theme.node_header_fill,
            },
        )
        ET.SubElement(
            group,
            _tag("rect"),
            {
                "x": tx(node.rect.left),
                "y": ty(node.rect.top),
                "width": str(node.rect.width),
                "height": str(node.rect.height),
                "rx": "2",
                "fill": "none",
                "stroke": node.stroke,
            },
        )

        text_x = node.rect.left - min_x + NODE_PAD_X
        text_y = node.rect.top - min_y + HEADER_HEIGHT + NODE_PAD_Y
        for line_idx, line in enumerate(node.lines):
            text = ET.SubElement(
                group,
                _tag("text"),
                {
                    "x": str(text_x),
                    "y": str(text_y + line_idx * LINE_HEIGHT),
                    "{%s}space" % XML_NS: "preserve",
                },
            )
            for span in line:
                tspan = ET.SubElement(text, _tag("tspan"), {"fill": span.color, "{%s}space" % XML_NS: "preserve"})
                tspan.text = _xml_text(span.text)

    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode")
