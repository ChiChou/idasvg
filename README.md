# idasvg

IDA Pro plugin for exporting the current function graph view as SVG.

![IDA SVG example](example.svg)

## Install

IDA SVG supports IDA Pro 9.x.

For release builds, prefer the Hex-Rays plugin manager via
[hcli](https://hex-rays.com/blog/introducing-hcli), following the same
installation style used by projects like Diaphora:

```sh
hcli plugin install https://github.com/chichou/idasvg/archive/refs/tags/v<version>.zip
```

Tagged releases are validated by GitHub Actions and include `ida-plugin.json`,
`idasvg.py`, and the `idasvg_exporter/` package, so the Hex-Rays plugin manager
can install them directly.

For local development or manual installs, copy `idasvg.py` and the
`idasvg_exporter/` package directory into IDA's user plugin directory:

```sh
mkdir -p ~/.idapro/plugins
cp idasvg.py ~/.idapro/plugins/idasvg.py
cp -R idasvg_exporter ~/.idapro/plugins/
```

Common locations:

- macOS/Linux: `~/.idapro/plugins/idasvg.py`
- Windows: `%APPDATA%\Hex-Rays\IDA Pro\plugins\idasvg.py`

Restart IDA after installing. During development, you can also load `idasvg.py`
from `File > Script file...`.

## Use

Open a function in graph view, right-click the graph, then choose
`Export graph as SVG...`.

The exporter uses IDA's current graph geometry for node positions and routed
edges, and IDA's colored disassembly text for syntax highlighting. If you move
nodes before exporting, the SVG follows that layout.

## License

MIT
