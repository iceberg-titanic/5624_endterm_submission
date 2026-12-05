"""Rebuilds the diagram from make_diagram.py, inside this folder.

  python build.py

1. make_diagram.py writes iceberg_architecture.drawio (five pages, editable in draw.io).
2. draw.io Desktop exports every page into output/iceberg_architecture.pdf (vector, A3 landscape).
3. If Poppler's pdftocairo is installed, one SVG per page goes into output/svg/.

Needs Python 3 and draw.io Desktop (https://www.drawio.com); pdftocairo is optional.
If draw.io is not found automatically, set DRAWIO to its executable.
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "output")
DRAWIO_FILE = os.path.join(HERE, "iceberg_architecture.drawio")
PDF_FILE = os.path.join(OUT, "iceberg_architecture.pdf")
SVG_DIR = os.path.join(OUT, "svg")
SVG_NAMES = ["1_overview", "2_report_fig1_pipeline", "3_report_fig2_local_rpc",
             "4_report_fig3_verifiable_rpc", "5_report_fig4_unlinkable_key"]


def find_drawio():
    candidates = [os.environ.get("DRAWIO"), shutil.which("drawio"), shutil.which("draw.io"),
                  os.path.expandvars(r"%LOCALAPPDATA%\Programs\draw.io\draw.io.exe"),
                  r"C:\Program Files\draw.io\draw.io.exe",
                  "/Applications/draw.io.app/Contents/MacOS/draw.io"]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    sys.exit("draw.io Desktop not found: install it or set DRAWIO to its executable")


os.makedirs(OUT, exist_ok=True)
subprocess.run([sys.executable, os.path.join(HERE, "make_diagram.py"), DRAWIO_FILE], check=True)
subprocess.run([find_drawio(), "-x", "-f", "pdf", "-a", "-o", PDF_FILE, DRAWIO_FILE], check=True)

pdftocairo = shutil.which("pdftocairo")
if not pdftocairo:
    print("Rebuilt the .drawio and output/iceberg_architecture.pdf; pdftocairo not found, so no SVGs")
    sys.exit(0)
os.makedirs(SVG_DIR, exist_ok=True)
for i, name in enumerate(SVG_NAMES, 1):
    subprocess.run([pdftocairo, "-svg", "-f", str(i), "-l", str(i), PDF_FILE,
                    os.path.join(SVG_DIR, name + ".svg")], check=True)
print("Rebuilt the .drawio, output/iceberg_architecture.pdf and", len(SVG_NAMES), "SVGs in output/svg/")
