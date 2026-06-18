# -*- coding: utf-8 -*-

from __future__ import annotations

from dataclasses import dataclass

import ida_auto
import ida_bytes
import ida_funcs
import ida_gdl
import ida_graph
import ida_idaapi
import ida_name

from .disasm import Line, TextSpan, block_lines, stack_variable_lines
from .theme import Theme, bgr_to_css


NODE_PAD_Y = 8
LINE_HEIGHT = 15
HEADER_HEIGHT = 24
HEADLESS_NODE_WIDTH = 260
HEADLESS_MIN_NODE_WIDTH = 180
HEADLESS_MAX_NODE_WIDTH = 520
HEADLESS_CHAR_WIDTH = 9
HEADLESS_X_GAP = 96
HEADLESS_Y_GAP = 60


@dataclass(frozen=True)
class Rect:
    left: int
    top: int
    right: int
    bottom: int

    @property
    def width(self) -> int:
        return self.right - self.left

    @property
    def height(self) -> int:
        return self.bottom - self.top


@dataclass(frozen=True)
class Node:
    node_id: int
    rect: Rect
    lines: list[Line]
    fill: str
    stroke: str


@dataclass(frozen=True)
class Edge:
    src: int
    dst: int
    points: list[tuple[int, int]]
    color: str


@dataclass(frozen=True)
class GraphExport:
    title: str
    nodes: list[Node]
    edges: list[Edge]


def _function_blocks(ea: int):
    func = ida_funcs.get_func(ea)
    if not func:
        raise RuntimeError("No function at the current cursor address.")
    flowchart = ida_gdl.FlowChart(func)
    return func, {block.id: block for block in flowchart}


def _visible_nodes(graph) -> list[int]:
    nodes: list[int] = []
    for node in range(graph.size()):
        if graph.exists(node) and graph.is_visible_node(node) and graph.is_displayable_node(node):
            nodes.append(node)
    return nodes


def _rect_from_ida(rect) -> Rect:
    return Rect(int(rect.left), int(rect.top), int(rect.right), int(rect.bottom))


def _node_style(graph_viewer, node: int, theme: Theme) -> tuple[str, str]:
    info = ida_graph.node_info_t()
    if ida_graph.viewer_get_node_info(graph_viewer, info, node):
        fill = bgr_to_css(info.bg_color if info.valid_bg_color() else None, theme.node_fill)
        stroke = bgr_to_css(info.frame_color if info.valid_frame_color() else None, theme.node_stroke)
        return fill, stroke
    return theme.node_fill, theme.node_stroke


def _edge_points(graph, src: int, dst: int) -> list[tuple[int, int]]:
    sr = graph.nrect(src)
    dr = graph.nrect(dst)
    start = ((sr.left + sr.right) // 2, sr.bottom)
    end = ((dr.left + dr.right) // 2, dr.top)

    try:
        edge_info = graph.get_edge(ida_gdl.edge_t(src, dst))
        if edge_info.srcoff >= 0:
            start = (sr.left + int(edge_info.srcoff), sr.bottom)
        if edge_info.dstoff >= 0:
            end = (dr.left + int(edge_info.dstoff), dr.top)
        points = [(int(point.x), int(point.y)) for point in edge_info.layout]
        return _dedupe_points([start] + points + [end])
    except Exception:
        pass

    return [start, end]


def _dedupe_points(points: list[tuple[int, int]]) -> list[tuple[int, int]]:
    deduped: list[tuple[int, int]] = []
    for point in points:
        if not deduped or deduped[-1] != point:
            deduped.append(point)
    return deduped


def _edge_color(graph, src: int, dst: int, theme: Theme) -> str:
    return theme.edge


def _fallthrough_successor_id(block, succ_blocks, succ_ids: list[int]) -> int | None:
    last_ea = ida_bytes.prev_head(block.end_ea, block.start_ea)
    if last_ea == ida_idaapi.BADADDR:
        return None

    fallthrough = ida_bytes.next_head(last_ea, ida_idaapi.BADADDR)
    if fallthrough == ida_idaapi.BADADDR:
        return None

    for succ in succ_blocks:
        if succ.id in succ_ids and succ.start_ea == fallthrough:
            return succ.id
    return None


def _semantic_edge_color(src: int, dst: int, blocks, theme: Theme, succ_blocks=None) -> str:
    if src not in blocks:
        return theme.edge
    block = blocks[src]
    succ_blocks = list(block.succs()) if succ_blocks is None else list(succ_blocks)
    succ_ids = [succ.id for succ in succ_blocks if succ.id in blocks]
    if len(succ_ids) == 1:
        return theme.jump_edge
    if len(succ_ids) == 2:
        fallthrough = _fallthrough_successor_id(block, succ_blocks, succ_ids)
        if fallthrough is not None:
            return theme.false_edge if dst == fallthrough else theme.true_edge
        return theme.false_edge if dst == min(succ_ids) else theme.true_edge
    if len(succ_ids) > 2:
        palette = [theme.jump_edge, theme.true_edge, theme.false_edge, theme.switch_edge]
        return palette[succ_ids.index(dst) % len(palette)] if dst in succ_ids else theme.edge
    return theme.edge


def _block_lines_for_node(func, block, theme: Theme) -> list[Line]:
    lines = block_lines(block.start_ea, block.end_ea, theme)
    if block.start_ea != func.start_ea:
        return lines

    var_lines = stack_variable_lines(func, func.start_ea, func.end_ea, theme)
    if not var_lines:
        return lines
    if lines:
        function_name = ida_name.get_ea_name(func.start_ea)
        first_line = "".join(span.text for span in lines[0])
        if function_name and first_line == function_name:
            return [lines[0], []] + var_lines + [[]] + lines[1:]
        return var_lines + [[]] + lines
    return var_lines + [[]]


def _fallback_node_label(func, node: int, theme: Theme) -> list[Line]:
    text = "%s:%d" % (ida_name.get_ea_name(func.start_ea) or "graph", node)
    return [[TextSpan(text, theme.text)]]


def from_viewer(widget, ea: int, theme: Theme) -> GraphExport:
    graph_viewer = ida_graph.get_graph_viewer(widget)
    if not graph_viewer:
        raise RuntimeError("The current widget is not a graph viewer.")
    graph = ida_graph.get_viewer_graph(graph_viewer)
    if not graph:
        raise RuntimeError("IDA did not expose graph geometry for this viewer.")

    func, blocks = _function_blocks(ea)
    visible = _visible_nodes(graph)
    rects = {node: _rect_from_ida(graph.nrect(node)) for node in visible}
    nodes: list[Node] = []
    for node in visible:
        block = blocks.get(node)
        if block:
            lines = _block_lines_for_node(func, block, theme)
        else:
            lines = _fallback_node_label(func, node, theme)
        fill, stroke = _node_style(graph_viewer, node, theme)
        nodes.append(Node(node, rects[node], lines, fill, stroke))

    edges: list[Edge] = []
    for src in visible:
        for idx in range(graph.nsucc(src)):
            dst = graph.succ(src, idx)
            if dst in rects:
                edges.append(Edge(src, dst, _edge_points(graph, src, dst), _semantic_edge_color(src, dst, blocks, theme)))

    title = ida_name.get_ea_name(func.start_ea) or "IDA graph"
    return GraphExport(title, nodes, edges)


def _reachable_depths(blocks) -> dict[int, int]:
    if not blocks:
        return {}
    start = min(blocks)
    depths = {start: 0}

    # Block ids follow the function's address order for ordinary function
    # graphs. Treat edges that go to earlier ids as loop-backs so they don't
    # drag loop headers down into later rows.
    changed = True
    while changed:
        changed = False
        for node in sorted(blocks):
            depth = depths.get(node)
            if depth is None:
                continue
            for succ in blocks[node].succs():
                if succ.id not in blocks or succ.id <= node:
                    continue
                next_depth = depth + 1
                if next_depth > depths.get(succ.id, -1):
                    depths[succ.id] = next_depth
                    changed = True

    for node in blocks:
        depths.setdefault(node, len(depths))
    return depths


def _line_text(line: Line) -> str:
    return "".join(span.text for span in line)


def _node_size(lines: list[Line]) -> tuple[int, int]:
    max_len = max((len(_line_text(line)) for line in lines), default=1)
    width = NODE_PAD_Y * 2 + max_len * HEADLESS_CHAR_WIDTH
    width = max(HEADLESS_MIN_NODE_WIDTH, min(HEADLESS_MAX_NODE_WIDTH, width))
    height = HEADER_HEIGHT + NODE_PAD_Y * 2 + LINE_HEIGHT * max(1, len(lines))
    return width, height


def _graph_links(blocks) -> tuple[dict[int, list[int]], dict[int, list[int]]]:
    succs = {node: [succ.id for succ in block.succs() if succ.id in blocks] for node, block in blocks.items()}
    preds = {node: [] for node in blocks}
    for node, children in succs.items():
        for child in children:
            preds[child].append(node)
    return succs, preds


def _ordered_rows(blocks, depths: dict[int, int]) -> list[list[int]]:
    succs, preds = _graph_links(blocks)
    rows_by_depth: dict[int, list[int]] = {}
    for node, depth in depths.items():
        rows_by_depth.setdefault(depth, []).append(node)
    rows = [sorted(rows_by_depth[depth]) for depth in sorted(rows_by_depth)]

    positions = {node: float(idx) for row in rows for idx, node in enumerate(row)}
    for _ in range(8):
        for row in rows[1:]:
            row.sort(key=lambda node: (
                sum(positions[pred] for pred in preds[node]) / len(preds[node])
                if preds[node] else positions.get(node, 0.0),
                node,
            ))
            for idx, node in enumerate(row):
                positions[node] = float(idx)

        for row in reversed(rows[:-1]):
            row.sort(key=lambda node: (
                sum(positions[succ] for succ in succs[node]) / len(succs[node])
                if succs[node] else positions.get(node, 0.0),
                node,
            ))
            for idx, node in enumerate(row):
                positions[node] = float(idx)

    return rows


def _row_width(row: list[int], widths: dict[int, int]) -> int:
    if not row:
        return 0
    return sum(widths[node] for node in row) + HEADLESS_X_GAP * (len(row) - 1)


def _place_row(row: list[int], widths: dict[int, int], desired: dict[int, float], canvas_width: int) -> dict[int, int]:
    if not row:
        return {}

    row_width = _row_width(row, widths)
    if not desired:
        left = (canvas_width - row_width) / 2
    else:
        weighted = sum(desired.get(node, 0.0) for node in row if node in desired)
        count = sum(1 for node in row if node in desired)
        target_center = weighted / count if count else canvas_width / 2
        left = target_center - row_width / 2

    left = max(0.0, min(float(canvas_width - row_width), left))
    positions: dict[int, int] = {}
    cursor = left
    for node in row:
        positions[node] = int(round(cursor))
        cursor += widths[node] + HEADLESS_X_GAP
    return positions


def from_function(ea: int, theme: Theme) -> GraphExport:
    ida_auto.auto_wait()
    func, blocks = _function_blocks(ea)
    depths = _reachable_depths(blocks)
    rows = _ordered_rows(blocks, depths)
    succs, preds = _graph_links(blocks)

    rects: dict[int, Rect] = {}
    lines_by_node: dict[int, list[Line]] = {}
    sizes: dict[int, tuple[int, int]] = {}
    y = 0
    row_tops: list[int] = []
    for row in rows:
        row_tops.append(y)
        row_height = 0
        for node in row:
            block = blocks[node]
            lines = _block_lines_for_node(func, block, theme)
            lines_by_node[node] = lines
            sizes[node] = _node_size(lines)
            row_height = max(row_height, sizes[node][1])
        y += row_height + HEADLESS_Y_GAP

    widths = {node: size[0] for node, size in sizes.items()}
    canvas_width = max(_row_width(row, widths) for row in rows)

    row_lefts: list[dict[int, int]] = []
    for row_idx, row in enumerate(rows):
        desired: dict[int, float] = {}
        for node in row:
            parent_centers = []
            for pred in preds[node]:
                if pred in rects:
                    parent = rects[pred]
                    parent_centers.append((parent.left + parent.right) / 2)
            if parent_centers:
                desired[node] = sum(parent_centers) / len(parent_centers)
        lefts = _place_row(row, widths, desired, canvas_width)
        row_lefts.append(lefts)
        for node in row:
            width, height = sizes[node]
            left = lefts[node]
            top = row_tops[row_idx]
            rects[node] = Rect(left, top, left + width, top + height)

    # One upward relaxation pass centers simple parent rows over their children
    # while preserving row order.
    for row_idx in range(len(rows) - 2, -1, -1):
        row = rows[row_idx]
        desired = {}
        for node in row:
            child_centers = [
                (rects[succ].left + rects[succ].right) / 2
                for succ in succs[node]
                if succ in rects and depths.get(succ, 0) > depths.get(node, 0)
            ]
            if child_centers:
                desired[node] = sum(child_centers) / len(child_centers)
        lefts = _place_row(row, widths, desired, canvas_width)
        row_lefts[row_idx] = lefts
        for node in row:
            width, height = sizes[node]
            left = lefts[node]
            top = row_tops[row_idx]
            rects[node] = Rect(left, top, left + width, top + height)

    nodes = [
        Node(node, rects[node], lines_by_node[node], theme.node_fill, theme.node_stroke)
        for node in sorted(rects)
    ]

    edges: list[Edge] = []
    for node, block in blocks.items():
        if node not in rects:
            continue
        src = rects[node]
        succs = list(block.succs())
        for idx, succ in enumerate(succs):
            if succ.id not in rects:
                continue
            dst = rects[succ.id]
            start = ((src.left + src.right) // 2, src.bottom)
            end = ((dst.left + dst.right) // 2, dst.top)
            mid_y = (start[1] + end[1]) // 2
            color = _semantic_edge_color(node, succ.id, blocks, theme, succs)
            edges.append(Edge(node, succ.id, [start, (start[0], mid_y), (end[0], mid_y), end], color))

    title = ida_name.get_ea_name(func.start_ea) or "IDA graph"
    return GraphExport(title, nodes, edges)
