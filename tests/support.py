"""Build an unprivileged CLI with fixture-only live source paths."""
import os
from pathlib import Path
import subprocess

REPO = Path(__file__).resolve().parents[1]

def build_scanner(directory, static=True):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    flags = [os.environ.get('CC', 'gcc'), '-std=gnu11', '-O2', '-g', '-Wall', '-Wextra', '-Werror', '-I' + str(REPO / 'include')]
    if static:
        flags.append('-DEPH_STATIC_BUILD')
    sources = [p for p in sorted((REPO / 'src').glob('*.c')) if p.name != 'main.c']
    sources += sorted((REPO / 'src/detectors').glob('*.c'))
    target = directory / 'ephedrine-test'
    command = [*flags, REPO / 'src/main.c', REPO / 'tests/cli_context.c', REPO / 'tests/sensor_placeholder.S', *sources, '-Wl,--wrap=eph_ctx_init', '-o', target]
    result = subprocess.run([str(x) for x in command], capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    return target
