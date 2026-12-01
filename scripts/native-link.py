import json
import os
from pathlib import Path
import shlex
import subprocess
import sys


if os.environ["MOON_BACKEND"] != "native":
    print("{}")
else:
    root = Path(__file__).resolve().parent.parent
    stamp = root / "src/build-stamps/wasmtime_build.stamp"
    library = root / "deps/wasmtime/target/release"
    revision = (root / "deps/wasmtime.rev").read_text().strip()
    cached_revision = f"wasmtime rev: {revision}"
    library_exists = any(
        (library / filename).is_file()
        for filename in ("libwasmtime.so", "libwasmtime.dylib", "libwasmtime.a", "wasmtime.lib")
    )
    if not (library_exists and stamp.is_file() and cached_revision in stamp.read_text().splitlines()):
        subprocess.run(
            ["bash", str(root / "src/scripts/build-wasmtime.sh"), str(stamp)],
            check=True,
            stdout=sys.stderr,
        )
    flags = [f"-L{library}", "-lwasmtime"]
    if os.environ["MOON_HOST_OS"] in ("linux", "macos"):
        flags.append(f"-Wl,-rpath,{library}")
    print(json.dumps({"link_configs": [{
        "package": "mizchi/wasmtime", "link_flags": shlex.join(flags),
    }]}))
