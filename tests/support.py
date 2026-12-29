"""Build an unprivileged CLI with fixture-only live source paths."""
import os
from pathlib import Path
import subprocess
import shlex

REPO = Path(__file__).resolve().parents[1]

def build_scanner(directory, static=True):
    override = os.environ.get('EPH_TEST_BINARY')
    if override:
        target = Path(override).resolve()
        if not target.is_file():
            raise RuntimeError('EPH_TEST_BINARY is not a built scanner')
        return target
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    flags = [os.environ.get('CC', 'gcc'), '-std=gnu11', '-O2', '-g', '-Wall', '-Wextra', '-Werror', '-I' + str(REPO / 'include')]
    flags += shlex.split(subprocess.check_output(['pkg-config', '--cflags', 'openssl', 'libcurl'], text=True))
    libraries = shlex.split(subprocess.check_output(['pkg-config', '--libs', 'openssl', 'libcurl'], text=True))
    if static:
        flags.append('-DEPH_STATIC_BUILD')
    sources = [p for p in sorted((REPO / 'src').glob('*.c')) if p.name != 'main.c']
    sources += sorted((REPO / 'src/detectors').glob('*.c'))
    target = directory / 'ephedrine-test'
    command = [*flags, REPO / 'src/main.c', REPO / 'tests/cli_context.c', REPO / 'tests/sensor_placeholder.S', *sources, '-Wl,--wrap=eph_ctx_init', '-o', target, *libraries]
    result = subprocess.run([str(x) for x in command], capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    return target
