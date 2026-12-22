# PyInstaller onedir spec for the future standalone bidirectional sync CLI.
# All generated files are confined to
# packaging/build-output/windows-amd64-py312/<BuildId>/ by the build script.
# This spec intentionally bundles no config, state, or credentials.
from pathlib import Path
import os


repo_root = Path(os.environ["AS_BIDIR_REPO_ROOT"]).resolve()
build_root = Path(os.environ["AS_BIDIR_BUILD_ROOT"]).resolve()
allowed_build_root = (repo_root / "packaging" / "build-output" / "windows-amd64-py312").resolve()

if not build_root.is_relative_to(allowed_build_root):
    raise RuntimeError("build output must stay below packaging/build-output/windows-amd64-py312")

app_entry = repo_root / "anyshare_bidir_sync" / "__main__.py"
entry_script = repo_root / "packaging" / "pyinstaller_entry.py"
if not app_entry.is_file():
    raise RuntimeError("missing expected app entry: anyshare_bidir_sync/__main__.py")
if not entry_script.is_file():
    raise RuntimeError("missing packaging entry shim: packaging/pyinstaller_entry.py")

asset_dir = repo_root / "anyshare_bidir_sync" / "assets"
optional_datas = [
    (str(asset_dir / name), "anyshare_bidir_sync/assets")
    for name in (
        "signin-public.pem",
        "signin-web-public.pem",
        "target-server-leaf.pem",
    )
    if (asset_dir / name).is_file()
]

a = Analysis(
    [str(entry_script)],
    pathex=[str(repo_root)],
    binaries=[],
    datas=optional_datas,
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="AnyShareBidirSync",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
)
bundle = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="AnyShareBidirSync",
)
