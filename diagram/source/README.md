# Iceberg architecture diagram: source

Source for `iceberg_architecture.pdf`, the diagram of Iceberg's components, signing controls and information flows. The PDF has five pages:

1. Overview: components, signing controls (numbered 1-4) and information flows
2. System architecture and verification pipeline (report Figure 1)
3. Three-layer local RPC architecture (report Figure 2)
4. Verifiable RPC proof of concept (report Figure 3)
5. Unlinkable API key issuance flow (report Figure 4)

## Files

| File | What it is |
| --- | --- |
| `make_diagram.py` | Code that generates the diagram (Python 3, standard library only); one function per page |
| `build.py` | Rebuilds the `.drawio` file and the PDF in one command |
| `iceberg_architecture.drawio` | The generated diagram, editable in draw.io |

## Reproduce the PDF

Requirements:

- Python 3
- draw.io Desktop, free from https://www.drawio.com. It renders the `.drawio` file to PDF. Set `DRAWIO` to its executable if it is not found automatically.
- Optional: Poppler's `pdftocairo`, which also writes one SVG per page.

Run this inside this folder:

```
python build.py
```

The PDF is written to `output/iceberg_architecture.pdf`, and the SVGs (if `pdftocairo` is installed) to `output/svg/`.

## Edit the diagram

Use one of these two ways:

- **As code:** change a page function in `make_diagram.py` (`page_overview`, `page_pipeline`, `page_rpc`, `page_vrpc`, `page_unlinkable`), then run `python build.py`.
- **Visually:** open `iceberg_architecture.drawio` in draw.io, either the desktop app or https://app.diagrams.net with no install. Edit it, then use File > Export as > PDF.

Do not mix the two: `build.py` regenerates the `.drawio` file, which overwrites visual edits.

The diagram uses Helvetica; where it is missing, a similar font such as Arial is used instead, and text can move by a few pixels.
