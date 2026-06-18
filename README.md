# idasvg

IDA Pro plugin for exporting the current function graph view as SVG.

![IDA SVG example](example.svg)

## Install

IDA SVG supports IDA Pro 9.x.

For release builds, prefer the Hex-Rays plugin manager, following the same
installation style used by projects like Diaphora:

```sh
hcli plugin install https://github.com/chichou/idasvg/releases/download/v<version>/idasvg-<version>.zip
```

Tagged releases are built by GitHub Actions. The release zip contains
`ida-plugin.json`, `main.py`, and the `idasvg_exporter/` package at its root, so
the Hex-Rays plugin manager can install it directly.

For local development or manual installs, copy `main.py` and the
`idasvg_exporter/` package directory into IDA's user plugin directory, renaming
`main.py` to `idasvg.py`:

```sh
mkdir -p ~/.idapro/plugins
cp main.py ~/.idapro/plugins/idasvg.py
cp -R idasvg_exporter ~/.idapro/plugins/
```

Common locations:

- macOS/Linux: `~/.idapro/plugins/idasvg.py`
- Windows: `%APPDATA%\Hex-Rays\IDA Pro\plugins\idasvg.py`

Restart IDA after installing. During development, you can also load `main.py`
from `File > Script file...`.

## Use

Open a function in graph view, right-click the graph, then choose
`Export graph as SVG...`.

The exporter uses IDA's current graph geometry for node positions and routed
edges, and IDA's colored disassembly text for syntax highlighting. If you move
nodes before exporting, the SVG follows that layout.

## License

MIT
