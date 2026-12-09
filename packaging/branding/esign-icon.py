# The PoliNetwork eSign icon, as commands for VectorCraft (ArtCraft): build-icons.sh runs
#   python3 packaging/branding/esign-icon.py VARIANT OUT.json
#   vectorcraft-cli run --commands OUT.json --export icon.png --width N
# A blue rounded square; the PoliNetwork graph (nodes, solid and dotted edges) reaches a pen nib whose vent is one of
# its nodes, and the nib ends a signature.
#
# Variants:
#   mac    the square is 824 of 1024, as on Apple's icon grid (macOS adds no frame of its own then)
#   flat   the square fills the canvas: Windows, Linux, the web pages and the app's window
#   small  as flat, without the graph and with a bolder nib and signature: 16 to 32 pixels, where the rest is noise
#   mac-small  as small, on Apple's grid: the 16 and 32 point sizes of the macOS icon
import json
import math
import sys

variant, out = sys.argv[1], sys.argv[2]
mac = variant.startswith("mac")
small = variant.endswith("small")

T = (548, 664)  # nib tip
ang = math.radians(45)
u = (math.cos(ang), -math.sin(ang))  # tip -> back of the pen
n = (math.sin(ang), math.cos(ang))  # across


def P(b, a):
    return (T[0] + a * u[0] + b * n[0], T[1] + a * u[1] + b * n[1])


def f(p):
    return f"{p[0]:.2f} {p[1]:.2f}"


def path(ops):
    return " ".join(op + " " + " ".join(f(P(*p)) for p in ps) for op, *ps in ops) + " Z"


W = 100
nib = path([("M", (0, 0)), ("C", (-16, 44), (-W, 120), (-W, 196)), ("L", (-W, 276)), ("Q", (-W, 300), (-W + 24, 300)),
            ("L", (W - 24, 300)), ("Q", (W, 300), (W, 276)), ("L", (W, 196)), ("C", (W, 120), (16, 44), (0, 0))])
slit_w = 10 if small else 7
slit = path([("M", (-slit_w, -10)), ("L", (slit_w, -10)), ("L", (slit_w, 170)), ("L", (-slit_w, 170))])
vent = P(0, 178)
collar_c = P(0, 346)

cmds = []


def c(cmd, **p):
    cmds.append({"command": cmd, "params": p})
    return f"${len(cmds) - 1}.id"


WHITE = "#ffffff"
c("file.new", width=1024, height=1024, units="Pixels")
bg = c("shape.rectangle", x=100, y=100, width=824, height=824, radius=185)
c("paint.setFill", ids=[bg], gradient={"kind": "linear", "angle": -90, "stops": [
    {"offset": 0, "color": "#2c76dc"}, {"offset": 0.55, "color": "#1156ae"}, {"offset": 1, "color": "#0b3577"}]})
c("paint.setStroke", ids=[bg], none=True)

if not small:
    # PoliNetwork graph, top left: a solid edge, dotted edges to the nib, nodes.
    N1, N2, N3 = (292, 318), (470, 226), (236, 500)
    R = {N1: 44, N2: 30, N3: 28}

    def seg(a, b, ra, rb):
        dx, dy = b[0] - a[0], b[1] - a[1]
        L = math.hypot(dx, dy)
        ux, uy = dx / L, dy / L
        return (a[0] + ux * ra, a[1] + uy * ra), (b[0] - ux * rb, b[1] - uy * rb)

    e = c("path.create", d=f"M {N1[0]} {N1[1]} L {N2[0]} {N2[1]}")
    c("paint.setFill", ids=[e], none=True)
    c("paint.setStroke", ids=[e], color=WHITE)
    c("stroke.set", ids=[e], weight=20, cap="round")
    for a, b, rb in ((N1, N3, R[N3] + 22), (N1, P(-W, 214), 18), (N2, P(-W, 282), 18)):
        (x0, y0), (x1, y1) = seg(a, b, R[a] + 22, rb)
        d = c("path.create", d=f"M {x0:.1f} {y0:.1f} L {x1:.1f} {y1:.1f}")
        c("paint.setFill", ids=[d], none=True)
        c("paint.setStroke", ids=[d], color=WHITE)
        c("stroke.set", ids=[d], weight=11, cap="round", dash=[0, 26])
    for (x, y), r in R.items():
        k = c("shape.ellipse", x=x - r, y=y - r, width=2 * r, height=2 * r)
        c("paint.setFill", ids=[k], color=WHITE)
        c("paint.setStroke", ids=[k], none=True)

# The signature, written left to right, ends at the tip.
sig = c("path.create", d="M 214 742 C 248 640 330 618 316 704 C 304 772 380 780 426 716 "
                         "C 452 680 480 674 482 708 C 484 742 528 720 560 668")
c("paint.setFill", ids=[sig], none=True)
c("paint.setStroke", ids=[sig], color=WHITE)
if small:
    c("stroke.set", ids=[sig], weight=46, cap="round", join="round")
else:
    c("stroke.set", ids=[sig], weight=30, cap="round", join="round", profile="taperStart")

# The nib, with its slit and vent cut out; the vent holds a node.
nb = c("path.create", d=nib)
c("paint.setFill", ids=[nb], color=WHITE)
c("paint.setStroke", ids=[nb], none=True)
sl = c("path.create", d=slit)
c("paint.setFill", ids=[sl], color="#000000")
r = 34 if small else 30
vh = c("shape.ellipse", x=vent[0] - r, y=vent[1] - r, width=2 * r, height=2 * r)
c("paint.setFill", ids=[vh], color="#000000")
c("object.pathfinder.minusFront", ids=[nb, sl, vh])
co = c("shape.rectangle", x=collar_c[0] - 112, y=collar_c[1] - 27, width=224, height=54, radius=14, rotation=45)
c("paint.setFill", ids=[co], color=WHITE)
c("paint.setStroke", ids=[co], none=True)
dr = 14 if small else 11
dot = c("shape.ellipse", x=vent[0] - dr, y=vent[1] - dr, width=2 * dr, height=2 * dr)
c("paint.setFill", ids=[dot], color=WHITE)
c("paint.setStroke", ids=[dot], none=True)

c("select.all")
c("select.remove", ids=[bg])
if small:
    # Alone, the pen and the signature grow a little and move to the middle.
    c("object.scale", sx=104, sy=104, origin=[542, 557], strokes=True, corners=True)
    c("object.move", dx=-30, dy=-45)
else:
    # The drawing leans right and up: its box (208–885, 196–767) goes to the middle.
    c("object.move", dx=-34, dy=30)
if variant == "mac":
    # A soft shadow under the white art, as macOS icons have; the flat and small ones stay flat for small sizes.
    art = c("object.group")
    c("effect.apply", ids=[art], effect="stylize.dropShadow",
      params={"mode": "multiply", "opacity": 35, "x": 0, "y": 10, "blur": 16, "color": "#06204a"})
if not mac:
    c("select.all")
    c("object.scale", sx=100 * 1024 / 824, sy=100 * 1024 / 824, origin=[512, 512], strokes=True, corners=True)

json.dump(cmds, open(out, "w"), indent=1)
