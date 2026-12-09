"""Builds PoliNetwork-eSign-macos.dmg, whose window says to drag the app onto Applications.

    python3 packaging/macos/dmg/build.py <the .app> <the .dmg>

scripts/build-macos.sh runs it, with ds_store and mac_alias installed (requirements.txt). It writes the window's layout
(.DS_Store) itself, as dmgbuild does, with no Finder or AppleScript, so it works on CI too.

The disk holds only the app, the link to /Applications and .DS_Store, which Finder never shows: nothing appears in the
window even to whoever shows hidden files, and nothing can make it scroll. So the background is not the usual
.background.tiff at the top of the disk but DMGBackground.tiff in the app's Resources, put there by build-macos.sh before
signing, and the disk has no icon of its own (.VolumeIcon.icns would be one more file at the top).
"""

import os
import plistlib
import shutil
import subprocess
import sys
import tempfile

from ds_store import DSStore
from mac_alias import Alias

VOLUME = "PoliNetwork eSign"
BACKGROUND = "Contents/Resources/DMGBackground.tiff"
# The content of the window is 660 × 400 points, as background.html; the height here also counts the title bar.
WINDOW = ((200, 120), (660, 432))
ICON_SIZE = 128
# Centres of the icons, where background.html draws their cards.
APP_AT = (165, 205)
APPLICATIONS_AT = (495, 205)


def hdiutil(*args):
    return subprocess.run(["hdiutil", *args], check=True, stdout=subprocess.PIPE).stdout


def size_mb(path):
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            total += os.lstat(os.path.join(root, name)).st_size
    # Room for the file system and .DS_Store.
    return total // (1 << 20) + 32


def write_layout(mount, app_name):
    background = os.path.join(mount, app_name, BACKGROUND)
    if not os.path.isfile(background):
        sys.exit(f"no {BACKGROUND} in the app")
    (x, y), (width, height) = WINDOW
    with DSStore.open(os.path.join(mount, ".DS_Store"), "w+") as store:
        store["."]["vSrn"] = ("long", 1)
        store["."]["bwsp"] = {
            "WindowBounds": f"{{{{{x}, {y}}}, {{{width}, {height}}}}}",
            "ShowStatusBar": False,
            "ShowTabView": False,
            "ShowToolbar": False,
            "ShowPathbar": False,
            "ShowSidebar": False,
            "ContainerShowSidebar": False,
            "PreviewPaneVisibility": False,
            "SidebarWidth": 180,
        }
        store["."]["icvp"] = {
            "viewOptionsVersion": 1,
            "backgroundType": 2,
            "backgroundImageAlias": Alias.for_file(background).to_bytes(),
            "backgroundColorRed": 1.0,
            "backgroundColorGreen": 1.0,
            "backgroundColorBlue": 1.0,
            "gridOffsetX": 0.0,
            "gridOffsetY": 0.0,
            "gridSpacing": 100.0,
            "arrangeBy": "none",
            "showIconPreview": False,
            "showItemInfo": False,
            "labelOnBottom": True,
            "textSize": 13.0,
            "iconSize": float(ICON_SIZE),
            "scrollPositionX": 0.0,
            "scrollPositionY": 0.0,
        }
        store["."]["icvl"] = ("type", b"icnv")
        store[app_name]["Iloc"] = APP_AT
        store["Applications"]["Iloc"] = APPLICATIONS_AT


def main(app, dmg):
    app = os.path.abspath(app.rstrip("/"))
    app_name = os.path.basename(app)
    work = tempfile.mkdtemp()
    try:
        writable = os.path.join(work, "writable.dmg")
        hdiutil("create", "-quiet", "-size", f"{size_mb(app)}m", "-fs", "HFS+", "-volname", VOLUME, writable)
        attached = plistlib.loads(hdiutil("attach", "-plist", "-nobrowse", "-noautoopen", "-noverify", writable))
        device = attached["system-entities"][0]["dev-entry"]
        try:
            mount = next(e["mount-point"] for e in attached["system-entities"] if e.get("mount-point"))
            subprocess.run(["ditto", app, os.path.join(mount, app_name)], check=True)
            os.symlink("/Applications", os.path.join(mount, "Applications"))
            write_layout(mount, app_name)
            # What the system may have added while the disk was mounted: Finder would show it.
            for extra in (".fseventsd", ".Trashes", ".Spotlight-V100"):
                shutil.rmtree(os.path.join(mount, extra), ignore_errors=True)
            left = sorted(set(os.listdir(mount)) - {app_name, "Applications", ".DS_Store"})
            if left:
                sys.exit(f"unexpected files on the disk: {left}")
            subprocess.run(["sync"], check=True)
        finally:
            hdiutil("detach", "-quiet", device)
        if os.path.exists(dmg):
            os.remove(dmg)
        hdiutil("convert", "-quiet", writable, "-format", "UDZO", "-imagekey", "zlib-level=9", "-o", dmg)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
