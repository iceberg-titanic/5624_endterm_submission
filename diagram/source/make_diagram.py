"""Generates iceberg_architecture.drawio: five A3-landscape pages.

  1  Overview: components, signing controls and information flows
  2  Report Figure 1: System Architecture and Verification Pipeline
  3  Report Figure 2: three-layer local RPC architecture
  4  Report Figure 3: Verifiable RPC proof of concept
  5  Report Figure 4: unlinkable API key issuance flow

Pages 2-5 redraw the report's figures as vector drawings with the same boxes, text and arrows.
Usage: python make_diagram.py <out.drawio>   (or run build.py to rebuild the PDF too)
"""
import re
import sys
from xml.sax.saxutils import escape

PW, PH = 1920, 1358          # page size (A3 landscape proportions)
FONT = "Helvetica"
INK, MUTED = "#1f2633", "#4a5568"
KEY_ICON = "&#128273;"
NPAGES = 5


def qattr(s):
    return escape(s, {'"': "&quot;"})


class Page:
    def __init__(self, name, jumps=True):
        self.name = name
        self.jumps = jumps
        self.cells = []
        self.geo = {}
        self.n = 1

    def nid(self):
        self.n += 1
        return f"c{self.n}"

    # ---------------------------------------------------------------- vertices
    def vertex(self, label, style, x, y, w, h):
        i = self.nid()
        self.geo[i] = (x, y, w, h)
        self.cells.append(f'<mxCell id="{i}" value="{qattr(label)}" style="{style}" vertex="1" parent="1">'
                          f'<mxGeometry x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" as="geometry"/></mxCell>')
        return i

    def box(self, x, y, w, h, label, fill, stroke, dashed=0, sw=1.6, extra="", color=INK):
        return self.vertex(label, f"rounded=1;arcSize=8;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};"
                                  f"strokeWidth={sw};dashed={dashed};fontFamily={FONT};fontColor={color};spacing=4;{extra}",
                           x, y, w, h)

    def zone(self, x, y, w, h, label, color, fill="none", dash="8 5", left=10, align="left", valign="top",
             size=16, sw=2, extra=""):
        return self.vertex(label, f"rounded=1;arcSize=2;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={color};"
                                  f"strokeWidth={sw};dashed=1;dashPattern={dash};fontFamily={FONT};fontColor={color};"
                                  f"fontSize={size};fontStyle=1;align={align};verticalAlign={valign};spacingLeft={left};"
                                  f"spacingRight=10;spacingTop=3;spacingBottom=3;{extra}", x, y, w, h)

    def band(self, x, y, w, h):
        return self.vertex("", f"rounded=1;arcSize=6;fillColor=#f7f8fb;strokeColor=#a9b2c4;strokeWidth=2;", x, y, w, h)

    def text(self, x, y, w, h, label, size=15, color=INK, bold=0, align="left", valign="top", bg=None, extra=""):
        b = f"labelBackgroundColor={bg};" if bg else ""
        return self.vertex(label, f"text;html=1;whiteSpace=wrap;fontFamily={FONT};fontSize={size};fontColor={color};"
                                  f"fontStyle={bold};align={align};verticalAlign={valign};spacing=0;{b}{extra}", x, y, w, h)

    def label(self, x, y, s, anchor="middle", size=14, color=MUTED, italic=True, bg="#ffffff", w=None):
        """Edge label: a text cell whose anchor point (start, middle or end) and vertical centre is (x, y)."""
        if w is None:
            plain = re.sub(r"<[^>]+>", "", s.replace("<br>", "\n")).replace("&amp;", "&")
            longest = max(len(t) for t in plain.split("\n"))
            w = longest * size * 0.56 + 10
        lines = s.count("<br>") + 1
        h = size * 1.35 * lines
        x0 = {"start": x, "middle": x - w / 2, "end": x - w}[anchor]
        align = {"start": "left", "middle": "center", "end": "right"}[anchor]
        return self.text(x0, y - h / 2, w, h, s, size=size, color=color, bold=2 if italic else 0, align=align,
                         valign="middle", bg=bg)

    def vlabel(self, cx, cy, length, l1, l2, color):
        """Rotated layer label (reads bottom to top)."""
        html = (f'<b style="font-size:20px;letter-spacing:1.5px">{l1}</b><br>'
                f'<b style="font-size:13px;letter-spacing:1px">{l2}</b>')
        return self.vertex(html, f"text;html=1;whiteSpace=wrap;fontFamily={FONT};fontColor={color};align=center;"
                                 f"verticalAlign=middle;horizontal=0;", cx - 26, cy - length / 2, 52, length)

    # ---------------------------------------------------------------- edges
    def _style(self, color, width, dashed, start, end, size):
        s = (f"edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;strokeColor={color};strokeWidth={width};jumpStyle=arc;"
             f"jumpSize=10;endArrow={'block' if end else 'none'};endFill=1;endSize=7;dashed={dashed};"
             f"fontFamily={FONT};fontSize={size};")
        if start:
            s += "startArrow=block;startFill=1;startSize=7;"
        if not self.jumps:
            s = s.replace("jumpStyle=arc;", "jumpStyle=none;")
        return s

    def link(self, src, dst, pts, color, start=False, end=True, dashed=0, width=2):
        """Connected edge following the absolute polyline pts (first and last points lie on src and dst)."""
        def frac(cid, p):
            x, y, w, h = self.geo[cid]
            return min(1, max(0, (p[0] - x) / w)), min(1, max(0, (p[1] - y) / h))
        ex, ey = frac(src, pts[0])
        nx, ny = frac(dst, pts[-1])
        style = self._style(color, width, dashed, start, end, 14)
        style += f"exitX={ex:.4f};exitY={ey:.4f};exitDx=0;exitDy=0;entryX={nx:.4f};entryY={ny:.4f};entryDx=0;entryDy=0;"
        geo = '<mxGeometry relative="1" as="geometry">'
        if len(pts) > 2:
            geo += '<Array as="points">' + "".join(f'<mxPoint x="{px:.1f}" y="{py:.1f}"/>' for px, py in pts[1:-1]) + "</Array>"
        geo += "</mxGeometry>"
        i = self.nid()
        self.cells.append(f'<mxCell id="{i}" value="" style="{style}" edge="1" parent="1" source="{src}" target="{dst}">'
                          f'{geo}</mxCell>')
        return i

    def line(self, pts, color, start=False, end=True, dashed=0, width=2, dash_pattern=None):
        """Free polyline, not attached to shapes (legend samples, boundary outlines)."""
        style = self._style(color, width, dashed, start, end, 14).replace("edgeStyle=orthogonalEdgeStyle;", "")
        style = style.replace("rounded=1;", "rounded=0;")
        if dash_pattern:
            style += f"dashPattern={dash_pattern};"
        geo = (f'<mxGeometry relative="1" as="geometry"><mxPoint x="{pts[0][0]:.1f}" y="{pts[0][1]:.1f}" as="sourcePoint"/>'
               f'<mxPoint x="{pts[-1][0]:.1f}" y="{pts[-1][1]:.1f}" as="targetPoint"/>')
        if len(pts) > 2:
            geo += '<Array as="points">' + "".join(f'<mxPoint x="{px:.1f}" y="{py:.1f}"/>' for px, py in pts[1:-1]) + "</Array>"
        geo += "</mxGeometry>"
        i = self.nid()
        self.cells.append(f'<mxCell id="{i}" value="" style="{style}" edge="1" parent="1">{geo}</mxCell>')
        return i

    # ---------------------------------------------------------------- page furniture
    def header(self, number, title, subtitle):
        self.text(40, 22, 1700, 40, title, size=30, bold=1)
        self.text(1760, 30, 120, 24, f"{number} / {NPAGES}", size=15, color=MUTED, align="right")
        self.text(40, 64, 1840, 44, subtitle, size=16, color=MUTED)

    def xml(self):
        return (f'<diagram id="{self.name.lower().replace(" ", "-")}" name="{qattr(self.name)}">'
                f'<mxGraphModel grid="1" gridSize="5" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" '
                f'pageScale="1" pageWidth="{PW}" pageHeight="{PH}" math="0" shadow="0"><root>'
                f'<mxCell id="0"/><mxCell id="1" parent="0"/>' + "".join(self.cells) + "</root></mxGraphModel></diagram>")


def html(title, *lines, t=16, s=14):
    out = f'<b style="font-size:{t}px">{title}</b>'
    for ln in lines:
        out += f'<br><span style="font-size:{s}px">{ln}</span>'
    return out


# =====================================================================================================
# Page 1: overview
# =====================================================================================================
def page_overview():
    p = Page("1 Overview")
    TEAM = ("#e9eef9", "#5a6fa8", 0)
    THIRD = ("#fdf3e1", "#c08a2e", 0)
    TRUSTED_IN = ("#ffffff", "#2f855a", 0)
    UNTRUSTED_IN = ("#fff4e8", "#dd6b20", 0)
    KEYBOX = ("#f2eafc", "#6b46c1", 0)
    OPTIONAL = ("#ffffff", "#5a6fa8", 1)
    LOCAL, UNTR, KEY, EXT, GREY = "#2f855a", "#dd6b20", "#6b46c1", "#c53030", "#4a5568"

    def b(x, y, w, h, title, sub="", kind=TEAM):
        label = html(title, sub, t=16, s=14) if sub else f'<b style="font-size:16px">{title}</b>'
        return p.box(x, y, w, h, label, kind[0], kind[1], kind[2])

    def badge(x, y, n):
        p.vertex(f"<b>{n}</b>", f"ellipse;html=1;fillColor={KEY};strokeColor=#ffffff;strokeWidth=2;fontColor=#ffffff;"
                                f"fontSize=15;fontFamily={FONT};", x - 14, y - 14, 28, 28)

    def lab(x, y, t, col, anchor="middle"):
        return p.label(x, y, t, anchor=anchor, size=14, color=col)

    p.header(1, "Iceberg: components, signing controls and information flows",
             f"Dashed outlines are trust boundaries. {KEY_ICON} marks where a key is held; numbers 1-4 mark the signing "
             "controls. Read from top to bottom: inputs, the engine, local services, then third parties and the chain.")

    # ---------------------------------------------------------------- zones
    p.zone(40, 110, 1490, 655, "THIS PC (owner's control)", "#2b5797")
    eng = p.zone(490, 222, 905, 333, "ENGINE PROCESS (Python)", "#2b5797", fill="#f8f9fc",
                 dash="4 4", size=15)
    p.zone(765, 615, 180, 128, "Browser", "#c08a2e", dash="4 4", size=14, align="right")
    p.zone(1550, 110, 330, 655, "OWNER'S PHONE (same LAN)", "#6b46c1")
    p.zone(40, 785, 1840, 265, "OUTSIDE: third parties and the public chain", "#c53030", valign="bottom")
    sep = p.zone(495, 905, 1385, 130, "Ethereum Sepolia: public and permanent", GREY, dash="4 4", size=15)

    # ---------------------------------------------------------------- this PC
    typed = b(60, 250, 190, 70, "Typed request", "USER segment, trusted", TRUSTED_IN)
    docs = b(60, 335, 190, 70, "Pasted text, PDF", "untrusted; PDF sandboxed", UNTRUSTED_IN)
    ui = b(285, 265, 175, 100, "Desktop UI", "Rust (iced); shows<br>plans and cards;<br>holds no keys")
    pllm = b(640, 122, 175, 64, "P-LLM :11434", "qwen3.5:4b, planner", THIRD)
    qllm = b(840, 122, 175, 64, "Q-LLM :11435", "qwen2.5:0.5b, extractor", THIRD)

    s03 = b(505, 265, 195, 100, "Screening (0-3)", "secret redaction,<br>GlyphGuard, Prompt<br>Guard 2, spotlighting")
    s4 = b(730, 265, 195, 100, "Planning (4)", "plan from USER text;<br>extract one value;<br>intent reader")
    s56 = b(955, 265, 195, 100, "Verification (5-6)", "provenance labels,<br>60-check graph, Cedar,<br>DeFi simulation")
    s7 = b(1180, 265, 195, 100, "Approval (7)", "card with SHA-256<br>digest, risk acks,<br>300 s expiry")
    cloud = b(505, 450, 195, 85, "Cloud planner", "opt-in; input redacted,<br>reply un-masked locally", OPTIONAL)
    b(730, 450, 195, 85, "Local records", "sealed run logs,<br>hash-chained audit")
    rules = b(955, 450, 195, 85, "Spending rules", "Cedar rules the owner<br>accepts; SMT-checked")
    signer = b(1180, 450, 195, 85, f"{KEY_ICON} Session signer", "scrypt + AES-256-GCM<br>key, decrypted per approval",
               KEYBOX)
    pbridge = b(1395, 450, 128, 85, "Phone bridge", "LAN, encrypted<br>ticket")

    bbridge = b(605, 645, 150, 80, "Browser bridge", "loopback, exact<br>unsigned tx")
    mmext = b(775, 645, 160, 90, "MetaMask", f"{KEY_ICON} owner key<br>(extension)", KEYBOX)
    tor = b(960, 645, 150, 80, "Tor client", "SOCKS, one circuit<br>per wallet", THIRD)
    rpc = b(1180, 645, 195, 80, "RPC handler", "Rust on Reth + Helios;<br>verified local state")

    # ---------------------------------------------------------------- phone
    mmmob = b(1565, 150, 300, 90, "MetaMask mobile", f"{KEY_ICON} owner key (admin by phone)", KEYBOX)
    phone = b(1565, 380, 180, 140, "Phone page", f"{KEY_ICON} guardian key:<br>pause() only<br>{KEY_ICON} phone secret:"
                                                 f"<br>second factor", KEYBOX)

    # ---------------------------------------------------------------- outside
    gapi = b(305, 805, 175, 70, "Gmail API", "gmail.readonly", THIRD)
    orouter = b(495, 805, 135, 70, "OpenRouter", "opt-in, via Tor", THIRD)
    mmrpc1 = b(765, 805, 180, 70, "MetaMask RPC", "extension's provider", THIRD)
    viator = b(955, 805, 170, 70, "Tor-exit services", "providers, Beacon<br>API, DoH", THIRD)
    peers = b(1165, 805, 225, 70, "Ethereum peers", "devp2p: proofs, access<br>lists, tx gossip", THIRD)
    pubrpc = b(1565, 805, 150, 70, "Public RPC", "phone page", THIRD)
    mmrpc2 = b(1730, 805, 150, 70, "MetaMask RPC", "mobile", THIRD)
    b(510, 940, 327, 78, "PolicyWallet", "roles: owner, guardian, session key<br>caps, allowlist, timelock, pause")
    b(852, 940, 327, 78, "PrivateVault", "Groth16 notes, recipient-locked")
    b(1194, 940, 327, 78, "IcebergNFT", "session-key mints, daily cap")
    b(1536, 940, 327, 78, "Uniswap V3, Aave V3", "USDC, WETH", THIRD)

    # signing controls, marked where they act
    badge(1375, 265, 1)
    badge(1375, 450, 2)
    badge(837, 940, 3)
    badge(1745, 380, 4)

    # ---------------------------------------------------------------- request path
    p.link(typed, ui, [(250, 285), (267, 285), (267, 300), (285, 300)], LOCAL)
    p.link(docs, ui, [(250, 370), (267, 370), (267, 335), (285, 335)], UNTR)
    p.link(ui, s03, [(460, 312), (505, 312)], LOCAL, start=True)
    for a, c, x0, x1 in [(s03, s4, 700, 730), (s4, s56, 925, 955), (s56, s7, 1150, 1180)]:
        p.link(a, c, [(x0, 315), (x1, 315)], LOCAL, width=2.5)
    p.link(s4, pllm, [(760, 265), (760, 186)], LOCAL, start=True)
    lab(752, 204, "USER text", LOCAL, "end")
    p.link(s4, qllm, [(895, 265), (895, 186)], UNTR, start=True)
    lab(903, 204, "one segment, one value", UNTR, "start")
    p.link(rules, s56, [(1052.5, 450), (1052.5, 365)], LOCAL)
    lab(1060, 408, "accepted rules", LOCAL, "start")
    p.link(s7, signer, [(1277.5, 365), (1277.5, 450)], LOCAL, width=2.5)
    lab(1285, 408, "approved digest", LOCAL, "start")
    p.link(gapi, s03, [(475, 805), (475, 345), (505, 345)], UNTR)
    lab(475, 600, "e-mail<br>bodies", UNTR)
    p.link(s4, cloud, [(750, 365), (750, 410), (650, 410), (650, 450)], GREY, dashed=1)

    # ---------------------------------------------------------------- keys and signing
    p.link(pbridge, signer, [(1395, 492), (1375, 492)], KEY)
    p.link(pbridge, phone, [(1523, 492), (1565, 492)], EXT, start=True)
    p.link(signer, rpc, [(1320, 535), (1320, 645)], KEY, width=2.5)
    lab(1328, 590, "signed tx", KEY, "start")
    p.link(eng, rpc, [(1225, 555), (1225, 645)], LOCAL, start=True)
    lab(1219, 622, "reads, simulation", LOCAL, "end")
    p.link(signer, bbridge, [(1195, 535), (1195, 590), (680, 590), (680, 645)], LOCAL, dashed=1)
    lab(900, 590, "unsigned tx (MetaMask mode)", LOCAL)
    p.link(bbridge, mmext, [(755, 686), (775, 686)], LOCAL, start=True)
    p.link(rpc, tor, [(1180, 685), (1110, 685)], LOCAL)
    p.link(phone, mmmob, [(1640, 380), (1640, 240)], LOCAL, start=True)
    lab(1648, 310, "owner tx to sign", LOCAL, "start")

    # ---------------------------------------------------------------- leaving this PC and the phone
    p.link(mmext, mmrpc1, [(855, 735), (855, 805)], EXT)
    lab(855, 768, "owner-signed tx", EXT)
    p.link(tor, viator, [(1035, 725), (1035, 805)], EXT)
    lab(1035, 768, "HTTPS over Tor", EXT)
    p.link(rpc, peers, [(1277.5, 725), (1277.5, 805)], EXT)
    lab(1277.5, 768, "tx and reads, Tor first", EXT)
    p.link(cloud, orouter, [(560, 535), (560, 805)], GREY, dashed=1)
    lab(560, 612, "redacted<br>prompt", GREY)
    p.link(phone, pubrpc, [(1640, 520), (1640, 805)], EXT)
    lab(1640, 660, "guardian pause()", EXT)
    p.link(mmmob, mmrpc2, [(1805, 240), (1805, 805)], EXT)
    lab(1805, 560, "owner-<br>signed tx", EXT)
    for src, x in [(mmrpc1, 855), (viator, 1035), (peers, 1277.5), (pubrpc, 1640), (mmrpc2, 1805)]:
        p.link(src, sep, [(x, 875), (x, 905)], EXT)

    # ---------------------------------------------------------------- legend
    lx, ly = 40, 1068
    p.vertex("", "rounded=1;arcSize=3;fillColor=#f8f9fc;strokeColor=#a9b2c4;", lx, ly, 560, 272)
    p.text(lx + 16, ly + 12, 200, 22, "LEGEND", size=16, color="#2b5797", bold=1)
    arrows = [(LOCAL, 0, "local data"), (UNTR, 0, "untrusted content"), (KEY, 0, "key or signature"),
              (EXT, 0, "leaves the device"), (GREY, 1, "opt-in path")]
    swatches = [(TEAM, "Iceberg component"), (THIRD, "third-party component"), (KEYBOX, "holds a key"),
                (UNTRUSTED_IN, "untrusted input"), (OPTIONAL, "opt-in")]
    for k in range(5):
        y = ly + 62 + k * 40
        col, dsh, t = arrows[k]
        p.line([(lx + 16, y), (lx + 66, y)], col, dashed=dsh, width=2.5)
        p.text(lx + 78, y - 12, 200, 24, t, size=15)
        kind, t2 = swatches[k]
        p.box(lx + 290, y - 11, 32, 22, "", kind[0], kind[1], kind[2])
        p.text(lx + 334, y - 12, 220, 24, t2, size=15)

    # ---------------------------------------------------------------- signing controls
    controls = ["The owner approves the exact transaction digest; approval expires after 300 s.",
                "The signer re-checks the transaction against the card, then decrypts the session key for one signature.",
                "PolicyWallet enforces caps, allowlist, expiry and a timelock on-chain, even if the session key leaks.",
                "The guardian key on the phone can pause() the wallet."]
    keys = [("Owner", "MetaMask", "deploy, set session key and limits, unpause; never held by Iceberg"),
            ("Session", "this PC, encrypted", "pay, swap and mint within the on-chain limits"),
            ("Guardian", "phone page", "pause() only; cannot move funds"),
            ("Phone secret", "phone page", "optional second factor for the session key")]
    t = "<div style='text-align:left'><b style='font-size:16px;color:#6b46c1'>SIGNING CONTROLS</b>"
    for i, r in enumerate(controls, 1):
        t += (f"<div style='font-size:14px;margin-top:5px'><span style='display:inline-block;width:20px;height:20px;"
              f"border-radius:10px;background:#6b46c1;color:#fff;text-align:center;font-weight:bold'>{i}</span>"
              f"&nbsp; {r}</div>")
    t += "<table style='font-size:14px;border-collapse:collapse;margin-top:8px' cellpadding='1'>"
    for k, where, can in keys:
        t += f"<tr><td style='white-space:nowrap;padding-right:12px'>{KEY_ICON}&nbsp;<b>{k}</b></td><td style='color:#4a5568;white-space:nowrap;padding-right:14px'>{where}</td><td>{can}</td></tr>"
    t += "</table><div style='font-size:14px;color:#4a5568;margin-top:4px'>Models, UI and pipeline stages hold no key.</div></div>"
    p.vertex(t, f"rounded=1;arcSize=3;whiteSpace=wrap;html=1;fillColor=#faf7fe;strokeColor=#6b46c1;strokeWidth=1.6;"
                f"fontFamily={FONT};fontColor={INK};align=left;verticalAlign=top;spacing=12;", 615, ly, 760, 272)

    # ---------------------------------------------------------------- proofs of concept
    p.zone(1390, ly, 490, 272, "SEPARATE PROOFS OF CONCEPT", GREY)
    b(1405, ly + 42, 225, 215, "Unlinkable AI Key", "ZK spend from a shielded<br>pool; 2-of-3 minters create<br>"
                                                   "a spend-capped OpenRouter<br>key over 2PC TLS; used by<br>"
                                                   "the opt-in cloud planner", OPTIONAL)
    b(1642, ly + 42, 225, 215, "Verifiable RPC", "wallet reads answered<br>from proven state; review<br>"
                                                "pinned before signing;<br>review-bound relay", OPTIONAL)
    return p


# =====================================================================================================
# Page 2: Report Figure 1 (System Architecture and Verification Pipeline)
# =====================================================================================================
def page_pipeline():
    p = Page("2 Report Fig 1 pipeline", jumps=False)
    p.header(2, "System Architecture and Verification Pipeline",
             "Report, Figure 1. Redrawn as a vector drawing with the same components, text and arrows.")
    s, ox, oy = 1.5, 73, 110
    M = lambda x, y: (ox + s * x, oy + s * y)
    DET = ("#e8eaee", "#2d3340")
    UNT = ("#ffffff", "#1f7fd1")
    DARK, BLUE = "#2d3340", "#1f7fd1"

    def b(x, y, w, h, label, kind, valign="middle"):
        X, Y = M(x, y)
        return p.box(X, Y, w * s, h * s, label, kind[0], kind[1], sw=2.2, extra=f"verticalAlign={valign};spacingTop=14;")

    def L(pts, col, src, dst, **kw):
        return p.link(src, dst, [M(*q) for q in pts], col, width=2.4, **kw)

    # machine boundary (L-shaped) and labels
    p.line([M(10, 32), M(1172, 32), M(1172, 753), M(591, 753), M(591, 598), M(10, 598), M(10, 32)], "#8a8f99",
           end=False, dashed=1, width=2, dash_pattern="8 6")
    X, Y = M(26, 563)
    p.text(X, Y, 700, 26, "OWNER'S MACHINE: KEYS NEVER LEAVE IT", size=19, color="#5a6070", extra="spacingLeft=0;")
    X, Y = M(26, 603)
    p.text(X, Y, 400, 26, "ON-CHAIN, PUBLIC", size=19, color="#5a6070")

    T, S = 24, 19
    owner = b(26, 98, 223, 102, html("Owner request", "trusted", t=T, s=S), DET)
    def tall(title, lines):
        return (f'<b style="font-size:{T}px">{title}</b><div style="font-size:{S}px;line-height:1.85;margin-top:16px">'
                + "<br>".join(lines) + "</div>")
    ingress = b(329, 98, 222, 389, tall("Ingress checks", ["sanitizer", "Unicode tiers 1–4", "secret scanner", "Prompt Guard"]),
                DET, valign="top")
    X, Y = M(329, 410)
    p.text(X, Y, 222 * s, 70, '<div style="line-height:1.6">rejects bad input<br>before any model</div>', size=S,
           align="center")
    intent = b(631, 98, 223, 102, html("Intent reader", "code, no model", t=T, s=S), DET)
    planner = b(631, 241, 223, 102, html("Planner model", "owner's words only", t=T, s=S), UNT)
    extractor = b(631, 384, 223, 103, html("Extractor model", "returns one value", t=T, s=S), UNT)
    docs = b(26, 384, 223, 103, html("Documents", "emails, invoices, tools", t=T, s=S), UNT)
    verif = b(934, 98, 222, 389, tall("Verification", ["plan check", "8 envelope checks", "60-check graph"]),
              DET, valign="top")
    p.line([M(965, 327), M(1124, 327)], "#8a8f99", end=False, width=1.5)
    X, Y = M(934, 345)
    p.text(X, Y, 222 * s, 120, '<div style="line-height:1.7"><b>verdict</b><br>allow · flag<br>clarify · reject</div>',
           size=S, align="center")
    approval = b(934, 630, 222, 102, html("Owner approval", "digest, 300 s expiry", t=T, s=S), DET)
    signer = b(631, 630, 223, 102, html("Signer", "MetaMask or session key", t=T, s=S), DET)
    policy = b(329, 630, 222, 102, html("PolicyWallet", "allowlist, caps, pause", t=T, s=S), DET)
    eth = b(26, 630, 223, 102, html("Ethereum", "via RPC provider", t=T, s=S), DET)

    L([(249, 149), (329, 149)], DARK, owner, ingress)
    L([(249, 436), (329, 436)], BLUE, docs, ingress)
    L([(551, 149), (631, 149)], DARK, ingress, intent)
    L([(551, 293), (631, 293)], DARK, ingress, planner)
    L([(551, 436), (631, 436)], BLUE, ingress, extractor)
    L([(854, 149), (934, 149)], DARK, intent, verif)
    L([(854, 293), (934, 293)], BLUE, planner, verif)
    L([(854, 436), (934, 436)], BLUE, extractor, verif)
    L([(1045, 98), (1045, 67), (137, 67), (137, 98)], DARK, verif, owner)
    L([(1045, 487), (1045, 630)], DARK, verif, approval)
    L([(934, 681), (854, 681)], DARK, approval, signer)
    L([(631, 681), (551, 681)], DARK, signer, policy)
    L([(329, 681), (249, 681)], DARK, policy, eth)
    for (x, y, t, col) in [(590, 52, "question when unclear", DARK), (894, 133, "intent", DARK),
                           (894, 276, "plan", BLUE), (894, 419, "value", BLUE), (894, 664, "digest", DARK)]:
        X, Y = M(x, y)
        p.label(X, Y, t, size=18, color=col, italic=False)
    X, Y = M(1060, 558)
    p.label(X, Y, "allow or flag", anchor="start", size=18, color=DARK, italic=False)

    # legend
    X, Y = M(26, 797)
    p.box(X, Y - 11, 30, 22, "", UNT[0], UNT[1], sw=2.2)
    p.text(X + 42, Y - 12, 450, 26, "untrusted: content and model output", size=18)
    X, Y = M(456, 797)
    p.box(X, Y - 11, 30, 22, "", DET[0], DET[1], sw=2.2)
    p.text(X + 42, Y - 12, 400, 26, "deterministic code decides", size=18)
    X, Y = M(830, 797)
    p.line([(X, Y), (X + 45, Y)], "#8a8f99", end=False, dashed=1, width=2, dash_pattern="8 6")
    p.text(X + 58, Y - 12, 300, 26, "machine boundary", size=18)
    return p


# =====================================================================================================
# Page 3: Report Figure 2 (three-layer local RPC architecture)
# =====================================================================================================
C = {"blue": ("#e9eef9", "#6a7fb6"), "green": ("#e9f5ec", "#5c9c70"), "teal": ("#e2f3f4", "#4a9fa5"),
     "purple": ("#f3e9fb", "#9a73cf"), "white": ("#ffffff", "#3d4452"), "grey": ("#f2f2f2", "#7d828c"),
     "fade": ("#f4f4f4", "#a3a8b0"), "tealw": ("#ffffff", "#4a9fa5")}
ARROW = "#3d4452"


def page_rpc():
    p = Page("3 Report Fig 2 local RPC")
    p.header(3, "Local RPC Architecture",
             "Report, Figure 2. Three-layer local RPC architecture: the on-device RPC engine (Layer 1), the network and "
             "privacy layer separating direct peer-to-peer traffic from Tor-isolated sessions (Layer 2), and the "
             "external Ethereum network (Layer 3).")
    s, ox, oy = 1.3, 54, 110
    M = lambda x, y: (ox + s * x, oy + s * y)

    def b(x, y, w, h, t, sub, kind, extra=""):
        X, Y = M(x, y)
        f, st = C[kind]
        return p.box(X, Y, w * s, h * s, html(t, sub, t=18, s=15), f, st, sw=1.8, extra=extra)

    def L(pts, src, dst, **kw):
        return p.link(src, dst, [M(*q) for q in pts], ARROW, width=1.8, **kw)

    def lab(x, y, t, anchor="middle"):
        X, Y = M(x, y)
        return p.label(X, Y, t, anchor=anchor, size=15, color=MUTED)

    for (y, h, l1, l2, col) in [(10, 505, "LAYER 1", "LOCAL RPC ENGINE · USER DEVICE", "#3b4a7a"),
                                (531, 185, "LAYER 2", "NETWORK &amp; PRIVACY", "#6b4c9a"),
                                (733, 93, "LAYER 3", "ETHEREUM", "#4a4f59")]:
        X, Y = M(16, y)
        p.band(X, Y, 1362 * s, h * s)
        cx, cy = M(38, y + h / 2)
        p.vlabel(cx, cy, h * s - 10, l1, l2, col)

    X, Y = M(80, 212)
    gl = p.zone(X, Y, 437 * s, 283 * s, "Local processing", "#3f8a5a", dash="6 5", size=16, sw=1.6)
    X, Y = M(587, 212)
    gs = p.zone(X, Y, 527 * s, 283 * s, "State acquisition &amp; synchronization", "#2f8a90", dash="6 5", size=16, sw=1.6)

    ice = b(369, 22, 277, 47, "ICEBERG 2.0", "Wallet · Balance · Transactions · History", "grey")
    gw = b(369, 108, 277, 52, "Local JSON-RPC Gateway", "Request Validation", "blue")
    router = b(757, 108, 277, 52, "RPC Router", "Method · State Availability", "blue")
    bc = b(1146, 108, 211, 52, "Transaction Broadcaster", "Signed Transaction Relay", "blue")
    chain = b(95, 261, 189, 55, "Chain Data Engine", "Blocks · Receipts · Logs", "green")
    X, Y = M(329, 250)
    store = p.vertex(html("Local State Store", "Block-pinned Snapshots", t=18, s=15),
                     f"shape=cylinder3;whiteSpace=wrap;html=1;boundedLbl=1;backgroundOutline=1;size=12;"
                     f"fillColor={C['green'][0]};strokeColor={C['green'][1]};strokeWidth=1.8;fontFamily={FONT};"
                     f"fontColor={INK};", X, Y, 171 * s, 87 * s)
    revm = b(329, 409, 171, 56, "REVM", "Execution &amp; Gas Estimation", "green")
    snap = b(601, 261, 161, 55, "SNAP Protocol", "Account · Storage · Code", "teal")
    bal = b(771, 261, 161, 55, "Block Access Lists", "Continuous Updates", "teal")
    blc = b(942, 261, 159, 55, "Beacon Light Client", "Authenticated Heads", "teal")
    cv = b(637, 409, 428, 56, "Cryptographic Verification", "State Roots · Merkle Proofs · Header &amp; BAL Hashes", "green")
    p2p = b(89, 597, 239, 59, "Direct Ethereum P2P", "DevP2P · RLPx · ETH/71 · SNAP", "blue")
    tor = b(757, 597, 298, 59, "Local Tor Client", "SOCKS5 · isolated SNAP, tx &amp; HTTPS sessions", "purple")
    peers = b(89, 750, 428, 57, "Ethereum Execution Peers", "Geth · Nethermind · Reth", "tealw")
    doh = b(577, 750, 219, 57, "DNS-over-HTTPS", "DNS-based Peer Discovery", "white")
    bapi = b(856, 750, 230, 57, "Beacon API / Beacon Node", "Consensus-layer Updates", "white")
    clp = b(1145, 750, 212, 57, "Consensus-layer Peers", "Lighthouse · Prysm · Teku", "white")

    L([(507, 69), (507, 108)], ice, gw, start=True)
    lab(517, 88, "JSON-RPC requests &amp; responses", "start")
    L([(646, 134), (757, 134)], gw, router)
    lab(701, 121, "validated request")
    L([(1034, 134), (1146, 134)], router, bc)
    lab(1090, 121, "signed raw tx")
    L([(795, 160), (795, 185), (248, 185), (248, 261)], router, chain)
    lab(243, 199, "history · logs", "end")
    L([(795, 160), (795, 185), (412, 185), (412, 250)], router, store)
    lab(420, 199, "balance · nonce · storage", "start")
    L([(795, 160), (795, 185), (306, 185), (306, 437), (329, 437)], router, revm)
    lab(300, 423, "calls · gas", "end")
    L([(500, 281), (601, 281)], store, snap)
    lab(543, 258, "missing account<br>/ storage")
    L([(415, 337), (415, 409)], store, revm, start=True)
    lab(415, 373, "block-pinned reads")
    L([(681, 316), (681, 409)], snap, cv)
    L([(851, 316), (851, 409)], bal, cv)
    L([(1021, 316), (1021, 409)], blc, cv)
    L([(637, 437), (553, 437), (553, 320), (500, 320)], cv, store)
    lab(553, 380, "verified<br>state updates")
    L([(130, 316), (130, 597)], chain, p2p, start=True)
    lab(137, 479, "blocks · receipts · headers", "start")
    L([(248, 597), (248, 559), (603, 559), (603, 495)], p2p, gs, start=True)
    lab(426, 559, "BALs · SNAP requests")
    L([(797, 495), (797, 597)], gs, tor)
    lab(797, 545, "state retrieval")
    L([(916, 495), (916, 597)], gs, tor)
    lab(916, 545, "discovery queries")
    L([(1087, 316), (1087, 616), (1055, 616)], blc, tor, start=True)
    lab(1087, 545, "consensus requests")
    L([(1312, 160), (1312, 638), (1055, 638)], bc, tor)
    lab(1312, 393, "private broadcast")
    L([(1197, 160), (1197, 578), (297, 578), (297, 597)], bc, p2p)
    lab(1150, 578, "tx propagation")
    L([(208, 656), (208, 750)], p2p, peers, start=True)
    lab(217, 693, "wire protocols", "start")
    L([(757, 626), (478, 626), (478, 750)], tor, peers)
    lab(618, 612, "state proofs · bytecode · tx relay")
    L([(617, 750), (617, 680), (297, 680), (297, 656)], doh, p2p)
    lab(400, 668, "peer discovery")
    L([(787, 656), (787, 750)], tor, doh, start=True)
    lab(795, 693, "peer discovery queries", "start")
    L([(965, 656), (965, 750)], tor, bapi, start=True)
    lab(975, 693, "light-client updates", "start")
    L([(1086, 778), (1145, 778)], bapi, clp, start=True)
    lab(1115, 764, "libp2p")

    # legend
    lx = M(88, 0)[0]
    ly = M(0, 847)[1]
    for kind, t in [("blue", "Core RPC &amp; networking"), ("green", "Local processing &amp; verification"),
                    ("teal", "State synchronization"), ("purple", "Tor privacy layer"), ("white", "Ethereum network")]:
        f, st = C[kind]
        p.box(lx, ly - 11, 30, 22, "", f, st, sw=1.8)
        p.text(lx + 40, ly - 12, 320, 24, t, size=17)
        lx += 40 + len(t.replace("&amp;", "&")) * 9.2 + 60
    return p


# =====================================================================================================
# Page 4: Report Figure 3 (Verifiable RPC)
# =====================================================================================================
def page_vrpc():
    p = Page("4 Report Fig 3 Verifiable RPC")
    p.header(4, "Verifiable RPC (proof of concept)",
             "Report, Figure 3. Verifiable RPC proof of concept: the verifier on the user's device (Layer 1), its "
             "network channels (Layer 2), and the external parties it draws on, none of which is an execution provider "
             "(Layer 3).")
    s = 0.92
    ox, oy = 40, 110 + (1230 - 640 * s) / 2
    M = lambda x, y: (ox + s * x, oy + s * y)

    def b(x, y, w, h, t, sub, kind, dashed=0):
        X, Y = M(x, y)
        f, st = C[kind]
        col = "#7b818c" if kind == "fade" else INK
        return p.box(X, Y, w * s, h * s, html(t, sub, t=24, s=20), f, st, dashed=dashed, sw=2.2, color=col)

    def L(pts, src, dst, **kw):
        return p.link(src, dst, [M(*q) for q in pts], ARROW, width=2.2, **kw)

    def lab(x, y, t, anchor="middle"):
        X, Y = M(x, y)
        return p.label(X, Y, t, anchor=anchor, size=19, color="#4f5868")

    W = 2000
    for (y, h, l1, l2, col) in [(14, 170, "LAYER 1", "USER DEVICE", "#3b4a7a"), (252, 118, "LAYER 2", "NETWORK", "#6b4c9a"),
                                (438, 118, "LAYER 3", "EXTERNAL", "#4a4f59")]:
        X, Y = M(16, y)
        p.band(X, Y, (W - 32) * s, h * s)
        cx, cy = M(58, y + h / 2)
        p.vlabel(cx, cy, h * s - 6, l1, l2, col)

    bw, gap = 284, 108
    xs = [112 + i * (bw + gap) for i in range(5)]
    b1y, b1h, b2y, b2h, b3y, b3h = 50, 98, 270, 82, 456, 82
    relay = b(xs[0], b1y, bw, b1h, "Review-Bound Relay", "Live-review match only", "blue")
    signer = b(xs[1], b1y, bw, b1h, "Wallet Signer", "Re-check before key use", "blue")
    review = b(xs[2], b1y, bw, b1h, "Strict Review", "Registry · pinned REVM", "green")
    verifier = b(xs[3], b1y, bw, b1h, "Evidence Verifier", "Proofs · lifecycle store", "green")
    anchor = b(xs[4], b1y, bw, b1h, "Consensus Anchor", "342/512 · 256-epoch age", "teal")
    my = b1y + b1h / 2
    boxes = [relay, signer, review, verifier, anchor]
    for i, (top, bot, mode) in enumerate([("signed", "bytes", "left"), ("draft", "review", "both"),
                                          ("proven", "facts", "left"), ("trusted", "roots", "left")]):
        x1, x2 = xs[i] + bw, xs[i] + bw + gap
        if mode == "both":
            L([(x1, my), (x2, my)], boxes[i], boxes[i + 1], start=True)
        else:
            L([(x2, my), (x1, my)], boxes[i + 1], boxes[i])
        cx = (x1 + x2) / 2
        lab(cx, my - 20, top)
        lab(cx, my + 22, bot)

    icb_x, tor_x = xs[3] + 10, xs[4] + 10
    p2p = b(140, b2y, 520, b2h, "Direct Ethereum P2P", "RLPx · eth/71 · snap", "blue")
    icb = b(icb_x, b2y, 300, b2h, "icb/1 Channel", "Listed participants only", "teal")
    tor = b(tor_x, b2y, bw - 10, b2h, "Local Tor Client", "Beacon API · DoH", "purple")
    peers = b(140, b3y, 520, b3h, "Ethereum Execution Peers", "State proofs · access lists · gossip", "white")
    b(720, b3y, 480, b3h, "Execution RPC Provider", "Never contacted", "fade", dashed=1)
    parts = b(icb_x, b3y, 300, b3h, "Iceberg Participants", "Data suppliers, not trusted", "white")
    beacon = b(tor_x, b3y, bw - 10, b3h, "Beacon Endpoints", "Updates · 3 recovery ops", "white")

    b1bot, b2bot = b1y + b1h, b2y + b2h
    rx = xs[0] + 210
    L([(rx, b1bot), (rx, b2y)], relay, p2p)
    lab(rx + 12, b2y - 30, "reviewed tx", "start")
    vx, ymid = xs[3] + 50, b1bot + 68
    L([(560, b2y), (560, ymid), (vx, ymid), (vx, b1bot)], p2p, verifier)
    lab((560 + vx) / 2, ymid - 18, "SNAP proofs · block access lists")
    ix = icb_x + 236
    L([(ix, b2y), (ix, b1bot)], icb, verifier, start=True)
    lab(ix + 12, b2y - 30, "evidence · BALs", "start")
    ax = tor_x + 200
    L([(ax, b2y), (ax, b1bot)], tor, anchor, start=True)
    lab(ax - 12, b2y - 30, "LC updates", "end")
    for x, src, dst, t, anc in [(400, p2p, peers, "eth/71 · snap/1–2", "start"),
                                (icb_x + 150, icb, parts, "RLPx, listed node IDs", "start"),
                                (ax, tor, beacon, "isolated circuits", "end")]:
        L([(x, b2bot), (x, b3y)], src, dst, start=True)
        lab(x + 12 if anc == "start" else x - 12, (b2bot + b3y) / 2, t, anc)

    lx = M(150, 0)[0]
    ly = M(0, 590)[1]
    for kind, t in [("blue", "Review &amp; relay"), ("green", "Local verification"), ("teal", "Consensus &amp; participants"),
                    ("purple", "Tor privacy layer"), ("white", "External network")]:
        f, st = C[kind]
        p.box(lx, ly - 12, 30, 24, "", f, st, sw=2)
        p.text(lx + 40, ly - 13, 330, 26, t, size=20)
        lx += 40 + len(t.replace("&amp;", "&")) * 10.5 + 70
    return p


# =====================================================================================================
# Page 5: Report Figure 4 (unlinkable API key issuance flow)
# =====================================================================================================
def page_unlinkable():
    p = Page("5 Report Fig 4 Unlinkable key")
    p.header(5, "Unlinkable AI Key Framework",
             "Report, Figure 4. Three-layer unlinkable API key issuance flow: shielded deposit and ZK spend proving on the "
             "member device (Layer 1), Tor anonymity and 2-of-3 symmetric 2PC TLS 1.2 minting (Layer 2), and on-chain "
             "sealed delivery via IcebergPool.sol with OpenRouter provisioning (Layer 3).")
    s, ox, oy = 0.85, 78, 112
    M = lambda x, y: (ox + s * x, oy + s * y)
    K = {"green": ("#e8f5ec", "#2f7d4f"), "purple": ("#f3e8fd", "#8b5cc7"), "teal": ("#e2f3f2", "#2f6f6a"),
         "blue": ("#e8eef9", "#3d4452"), "wgreen": ("#ffffff", "#2f7d4f"), "white": ("#ffffff", "#2d3748")}
    A = "#2d3748"
    MONO = "font-family:Courier New,monospace"

    def b(x, y, w, h, label, kind, dashed=0):
        X, Y = M(x, y)
        f, st = K[kind]
        return p.box(X, Y, w * s, h * s, label, f, st, dashed=dashed, sw=2.6)

    def L(pts, src, dst, **kw):
        return p.link(src, dst, [M(*q) for q in pts], A, width=2.6, **kw)

    def lab(x, y, t, anchor="middle"):
        X, Y = M(x, y)
        return p.label(X, Y, t, anchor=anchor, size=21, color="#2d3748")

    for (y, h, l1, l2) in [(44, 317, "LAYER 1", "MEMBER DEVICE"), (487, 411, "LAYER 2", "TOR &amp; 2PC MINTING"),
                           (1082, 236, "LAYER 3", "ON-CHAIN &amp; API")]:
        X, Y = M(44, y)
        p.band(X, Y, 1982 * s, h * s)
        cx, cy = M(108, y + h / 2)
        p.vlabel(cx, cy, h * s - 10, l1, l2, "#2d3748")

    T, S = 26, 21
    ct = "(<i>ct</i><sub>0</sub>, <i>ct</i><sub>1</sub>)"
    kapi = "<i>K</i><sub>api</sub>"
    member = b(203, 98, 708, 207, html("Member Wallet &amp; ZK Prover", "Shielded Note <i>s</i> · Groth16 Spend Proof",
                                       "Gas Key (Deposit) · Relay Key (Request)", t=T, s=S), "green")
    recovery = b(1189, 98, 744, 207, html("Local Key Recovery",
                                          f"Unbox <span style='{MONO}'>crypto_box_seal</span> {ct}",
                                          f"Local XOR: {kapi} = <i>K</i><sub>0</sub> ⊕ <i>K</i><sub>1</sub> (Ready to Use)",
                                          t=T, s=S), "green")
    tor = b(374, 583, 436, 219, html("Local Tor Client", "SOCKS5 Proxy", "Hides Member IP", t=T, s=S), "purple")
    X, Y = M(864, 513)
    p.zone(X, Y, 1122 * s, 362 * s, "2-of-3 Threshold Minters · Direct Encrypted TCP", "#2f6f6a", dash="7 5", size=22,
           sw=2, extra="fontStyle=0;")
    mA = b(883, 566, 340, 130, html("Minter A (Leader)", "<i>m</i><sub>L</sub> → Share <i>K</i><sub>0</sub>", t=24, s=S), "teal")
    mB = b(1241, 566, 368, 130, html("Minter B (Follower)", "<i>m</i><sub>F</sub> → Share <i>K</i><sub>1</sub>", t=24, s=S), "teal")
    b(1653, 566, 289, 130, html("Minter C", "Standby Share", t=24, s=S), "teal", dashed=1)
    engine = b(893, 734, 1063, 134, html("Symmetric 2PC TLS 1.2 Engine",
                                         f"P-256 ECtF · Half-Gates GC · AES-GCM · Neither Sees Mgmt Key or {kapi}", t=24, s=S),
               "blue")
    pool = b(153, 1121, 902, 159, html(f"<span style='{MONO};font-weight:normal'>IcebergPool.sol</span> (Ethereum Sepolia)",
                                       "Poseidon Merkle Pool · Groth16 Verifier · Sealed Delivery Events", t=T, s=S), "wgreen")
    orouter = b(1197, 1121, 834, 159, html(f"OpenRouter API (<span style='{MONO};font-weight:normal'>openrouter.ai:443</span>)",
                                           f"<span style='{MONO}'>POST /api/v1/keys</span> · Mints Spend-Capped Child Key {kapi}",
                                           t=T, s=S), "white")

    L([(215, 305), (215, 1121)], member, pool, dashed=1)
    lab(215, 690, "1. deposit<br>(gas key)")
    L([(510, 305), (510, 583)], member, tor)
    lab(492, 442, "2. ZK request", "end")
    L([(510, 802), (510, 1121)], tor, pool)
    lab(492, 977, "2. ZK proof, cap <i>C</i><br>delivery <i>pk</i> (relay)", "end")
    L([(864, 1121), (864, 962), (1124, 962), (1124, 868)], pool, engine)
    lab(985, 937, f"3. <span style='{MONO}'>SessionRequested</span>")
    L([(1613, 868), (1613, 1121)], engine, orouter, start=True)
    lab(1635, 985, f"4. 2PC TLS mint<br>(<span style='{MONO}'>POST /api/v1/keys</span>)", "start")
    L([(1312, 868), (1312, 1022), (935, 1022), (935, 1121)], engine, pool)
    lab(958, 1047, f"5. sealed {ct} + 2-of-3 attest", "start")
    L([(675, 1121), (675, 802)], pool, tor)
    lab(697, 945, f"6. fetch<br>{ct}", "start")
    L([(675, 583), (675, 435), (1560, 435), (1560, 305)], tor, recovery)
    lab(1117, 410, f"6. download {ct} over Tor → unbox &amp; XOR to recover {kapi}")
    L([(1053, 696), (1053, 734)], mA, engine, start=True)
    L([(1425, 696), (1425, 734)], mB, engine, start=True)

    lx = M(95, 0)[0]
    ly = M(0, 1372)[1]
    for kind, t in [("green", "Member device (ZK &amp; recovery)"), ("purple", "Tor anonymity layer"),
                    ("teal", "2-of-3 minters"), ("blue", "2PC TLS engine"), ("white", "On-chain &amp; provider")]:
        f, st = K[kind]
        p.box(lx, ly - 12, 30, 24, "", f, st, sw=2)
        p.text(lx + 40, ly - 13, 330, 26, t, size=20)
        lx += 40 + len(t.replace("&amp;", "&")) * 10.5 + 60
    return p


pages = [page_overview(), page_pipeline(), page_rpc(), page_vrpc(), page_unlinkable()]
xml = '<mxfile host="drawio">' + "".join(pg.xml() for pg in pages) + "</mxfile>"
open(sys.argv[1], "w", encoding="utf-8").write(xml)
print("pages:", len(pages), "cells:", [len(pg.cells) for pg in pages])
