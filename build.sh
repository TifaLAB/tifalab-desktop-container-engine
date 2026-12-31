#!/usr/bin/env bash
set -euo pipefail

# ===========================================================================
# build.sh - Standalone POSIX Portable & Isolated Builder (Linux / macOS)
# Zero dependency on any private/shared base-project library or hardcoded path.
#
# Usage:
#   ./build.sh                          Auto-detect OS and build portable package
#   ./build.sh --platform linux         Build Linux portable bundle (.tar.gz)
#   ./build.sh --platform macos         Build macOS portable bundle (.tar.gz)
#   ./build.sh --venv                   Build inside a clean isolated venv (.build_venv)
#   ./build.sh --test                   Run automated unit tests and exit
#   ./build.sh --check-only             Validate prerequisites without running PyInstaller
#
# Optional environment variables:
#   PYTHON               Python interpreter (default: python3)
#   TIFALAB_OUT_BASE     Output directory (default: <repo>/dist_packages)
#   TIFALAB_BUILD_VENV   Clean venv path used with --venv (default: <repo>/.build_venv)
# ===========================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

APP_NAME="TifaLAB_Container_Engine"
PYTHON_BIN="${PYTHON:-python3}"
OUT_ROOT="${TIFALAB_OUT_BASE:-$SCRIPT_DIR/dist_packages}"
VENV_DIR="${TIFALAB_BUILD_VENV:-$SCRIPT_DIR/.build_venv}"
USE_VENV=0
CHECK_ONLY=0
RUN_TESTS=0
TARGET_PLATFORM=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --platform)
      shift
      TARGET_PLATFORM="${1:-}"
      ;;
    --platform=*)
      TARGET_PLATFORM="${1#*=}"
      ;;
    --portable)
      ;;
    --venv|--container|--in-container)
      USE_VENV=1
      ;;
    --test)
      RUN_TESTS=1
      ;;
    --check-only)
      CHECK_ONLY=1
      ;;
    -h|--help)
      sed -n '4,18p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "[Build] Unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

if [[ -z "$TARGET_PLATFORM" ]]; then
  case "$(uname -s)" in
    Linux*)  TARGET_PLATFORM="linux" ;;
    Darwin*) TARGET_PLATFORM="macos" ;;
    *)       TARGET_PLATFORM="linux" ;;
  esac
fi

if [[ "$TARGET_PLATFORM" != "linux" && "$TARGET_PLATFORM" != "macos" ]]; then
  echo "[Build] Unsupported platform '$TARGET_PLATFORM' (use 'linux' or 'macos')." >&2
  exit 2
fi

VER="v_1.0_000"
if [[ -f "$SCRIPT_DIR/version.txt" ]]; then
  VER="$(tr -d '[:space:]' < "$SCRIPT_DIR/version.txt")"
fi

if [[ "$RUN_TESTS" -eq 1 ]]; then
  exec "$PYTHON_BIN" -m unittest discover -s tests -v
fi

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  echo "[Build] CHECK_ONLY=1"
  echo "[Build] App:      $APP_NAME ($VER)"
  echo "[Build] Platform: $TARGET_PLATFORM"
  echo "[Build] Root:     $SCRIPT_DIR"
  echo "[Build] Output:   $OUT_ROOT/${APP_NAME}_Portable/$VER/${APP_NAME}_Portable"
  echo "[Build] Python:   $PYTHON_BIN"
  [[ -f "$SCRIPT_DIR/icons/icon.png" ]] || { echo "[Build] ERROR: Missing icons/icon.png" >&2; exit 1; }
  [[ -f "$SCRIPT_DIR/portable_entry.py" ]] || { echo "[Build] ERROR: Missing portable_entry.py" >&2; exit 1; }
  [[ -f "$SCRIPT_DIR/requirements.txt" ]] || { echo "[Build] ERROR: Missing requirements.txt" >&2; exit 1; }
  exit 0
fi

BUILD_PY="$PYTHON_BIN"
if [[ "$USE_VENV" -eq 1 ]]; then
  echo "[1/4] Creating clean isolated venv at $VENV_DIR..."
  rm -rf "$VENV_DIR"
  "$PYTHON_BIN" -m venv "$VENV_DIR"
  BUILD_PY="$VENV_DIR/bin/python"
  "$BUILD_PY" -m pip install --upgrade pip pyinstaller
  "$BUILD_PY" -m pip install -r "$SCRIPT_DIR/requirements.txt"
else
  echo "[1/4] Using Python interpreter: $BUILD_PY"
fi

if ! "$BUILD_PY" -m PyInstaller --version >/dev/null 2>&1; then
  echo "[Build] ERROR: PyInstaller not installed in $BUILD_PY. Re-run with --venv or install pyinstaller." >&2
  exit 1
fi

OUT_BASE="$OUT_ROOT/${APP_NAME}_Portable/$VER"
PORTABLE_DIR="$OUT_BASE/${APP_NAME}_Portable"
BIN_DIR="$PORTABLE_DIR/app/bin"
WORK_DIR="$SCRIPT_DIR/dist_portable_build"

rm -rf "$WORK_DIR" "$PORTABLE_DIR"

EXTRA_ARGS=()
if [[ "$TARGET_PLATFORM" == "linux" ]]; then
  EXTRA_ARGS+=(
    --hidden-import "webview.platforms.gtk"
    --exclude-module "webview.platforms.edgechromium"
    --exclude-module "webview.platforms.winforms"
    --exclude-module "webview.platforms.cocoa"
    --exclude-module "win32security"
    --exclude-module "win32process"
    --exclude-module "win32api"
    --exclude-module "win32con"
    --exclude-module "clr"
    --exclude-module "pythonnet"
  )
else
  EXTRA_ARGS+=(
    --hidden-import "webview.platforms.cocoa"
    --exclude-module "webview.platforms.edgechromium"
    --exclude-module "webview.platforms.winforms"
    --exclude-module "webview.platforms.gtk"
    --exclude-module "win32security"
    --exclude-module "win32process"
    --exclude-module "win32api"
    --exclude-module "win32con"
    --exclude-module "clr"
    --exclude-module "pythonnet"
  )
fi

echo "[2/4] Building PyInstaller --onedir bundle for $TARGET_PLATFORM..."
"$BUILD_PY" -m PyInstaller --noconfirm --clean --onedir --console \
  --name "${APP_NAME}_Core" \
  --distpath "$WORK_DIR/dist" \
  --workpath "$WORK_DIR/build" \
  --specpath "$WORK_DIR" \
  --add-data "$SCRIPT_DIR/tifalab_container_engine/desktop/templates:tifalab_container_engine/desktop/templates" \
  --add-data "$SCRIPT_DIR/tifalab_container_engine/desktop/static:tifalab_container_engine/desktop/static" \
  --add-data "$SCRIPT_DIR/contracts:contracts" \
  --add-data "$SCRIPT_DIR/icons:icons" \
  --add-data "$SCRIPT_DIR/version.txt:." \
  --add-data "$SCRIPT_DIR/app-contract.json:." \
  --hidden-import "webview" \
  --hidden-import "pefile" \
  --hidden-import "psutil" \
  --hidden-import "cryptography" \
  --hidden-import "sqlite3" \
  --hidden-import "tkinter" \
  --hidden-import "tkinter.filedialog" \
  --exclude-module "mcp" \
  --exclude-module "fastmcp" \
  --exclude-module "webview.platforms.android" \
  --collect-submodules "tifalab_container_engine" \
  --collect-all "webview" \
  --collect-all "cryptography" \
  "${EXTRA_ARGS[@]}" \
  "$SCRIPT_DIR/portable_entry.py"

echo "[3/4] Assembling portable directory layout..."
mkdir -p "$BIN_DIR" "$PORTABLE_DIR/app/config" "$PORTABLE_DIR/app/data/engine_state" "$PORTABLE_DIR/app/logs" "$PORTABLE_DIR/app/icons"
cp -R "$WORK_DIR/dist/${APP_NAME}_Core/"* "$BIN_DIR/"
cp "$SCRIPT_DIR/icons/icon.png" "$PORTABLE_DIR/app/icons/icon.png"
if [[ -f "$SCRIPT_DIR/icons/app.ico" ]]; then
  cp "$SCRIPT_DIR/icons/app.ico" "$PORTABLE_DIR/app/icons/app.ico"
fi
printf "portable=true\n" > "$PORTABLE_DIR/app/.portable"

cat > "$PORTABLE_DIR/$APP_NAME.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
BASE_DIR="\$(cd "\$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
export TIFALAB_PORTABLE_ROOT="\$BASE_DIR"
exec "\$BASE_DIR/app/bin/${APP_NAME}_Core" "\$@"
EOF
chmod +x "$PORTABLE_DIR/$APP_NAME.sh"

echo "[4/4] Archiving portable tarball..."
PLATFORM_LABEL="$(tr '[:lower:]' '[:upper:]' <<< "${TARGET_PLATFORM:0:1}")${TARGET_PLATFORM:1}"
ARCHIVE_PATH="$OUT_BASE/${APP_NAME}_${PLATFORM_LABEL}_Portable.tar.gz"
tar -C "$OUT_BASE" -czf "$ARCHIVE_PATH" "${APP_NAME}_Portable"

echo "[DONE] Portable launcher ready: $PORTABLE_DIR/$APP_NAME.sh"
echo "[DONE] Portable archive ready:  $ARCHIVE_PATH"
