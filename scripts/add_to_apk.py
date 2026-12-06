"""Add classes.dex and assets/ into the APK produced by aapt2 link."""

from __future__ import annotations

import os
import sys
import zipfile


def add(apk: str, dex: str, assets: str | None) -> None:
    tmp = apk + ".tmp"
    with zipfile.ZipFile(apk, "r") as src, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            if item.filename == "classes.dex":
                continue
            dst.writestr(item, src.read(item.filename))
        dst.write(dex, "classes.dex")
        if assets and os.path.isdir(assets):
            for root, _dirs, files in os.walk(assets):
                for name in files:
                    full = os.path.join(root, name)
                    rel = os.path.relpath(full, assets).replace("\\", "/")
                    dst.write(full, "assets/" + rel)
    os.replace(tmp, apk)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit("usage: add_to_apk.py <apk> <classes.dex> [assetsDir]")
    add(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
    print("patched", sys.argv[1])
