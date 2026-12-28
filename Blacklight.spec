# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['blacklight/main.py'],
    pathex=['.'],
    binaries=[],
    datas=[
        (
            'blacklight/assets/Blacklight_Tight.ico',
            'blacklight/assets',
        ),
        (
            'blacklight/assets/Blacklight_Splash.png',
            'blacklight/assets',
        ),
    ],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
# Exclude unused optional Qt plugins and their dependencies.
from pathlib import PureWindowsPath
_excluded_qt_binaries = {"qt6virtualkeyboard.dll", "qtvirtualkeyboardplugin.dll", "qt6quick.dll", "qt6qml.dll", "qt6qmlmeta.dll", "qt6qmlmodels.dll", "qt6qmlworkerscript.dll", "qt6opengl.dll", "qt6pdf.dll", "qpdf.dll"}
_removed = [entry for entry in a.binaries if PureWindowsPath(entry[0]).parts[0].lower() == "pyside6" and PureWindowsPath(entry[0]).name.lower() in _excluded_qt_binaries]
if len(_removed) != len(_excluded_qt_binaries) or {PureWindowsPath(entry[0]).name.lower() for entry in _removed} != _excluded_qt_binaries:
    raise RuntimeError("Unexpected optional Qt binary inventory")
a.binaries = [entry for entry in a.binaries if entry not in _removed]
print("Excluded", len(_removed), "unused optional Qt binaries")

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='Blacklight',
    icon='blacklight/assets/Blacklight_Tight.ico',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='Blacklight',
)
