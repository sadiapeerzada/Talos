"""Closed process-scoped macOS profile; no installation or system-wide changes.

The bootstrap baseline is constrained by inverse data/map/write allowlists,
network denial and process-fork denial. Metadata names remain visible. macOS
private/deprecated interfaces still require actual host validation and approval.
"""
import json
from pathlib import Path


def public_read_roots(python_path,snapshot):
    python=Path(python_path)
    if not python.is_absolute():raise PermissionError('explicit isolated interpreter path required')
    runtime=python.parent.parent.resolve()
    if not (runtime/'pyvenv.cfg').is_file():raise PermissionError('isolated virtual environment required')
    base=python.resolve().parent.parent
    package=Path(__file__).resolve().parents[1]
    return sorted(set(map(str,(runtime,base,package,Path(snapshot).resolve()))))+['/System','/usr/lib','/usr/share','/Library/Apple','/private/var/db/dyld']


def build_profile(python_path,snapshot,read_files, *, ledger_root=None,archive_path=None):
    roots=public_read_roots(python_path,snapshot)
    expressions=['(subpath '+json.dumps(p)+')' for p in roots]
    # FileFinder lists this exact sys.path entry before discovering the inner
    # talos package. This is a directory anchor, never a recursive source grant.
    package_search=Path(__file__).resolve().parents[2]
    expressions.append('(literal '+json.dumps(str(package_search))+')')
    # The worker verifies the pinned runtime/source identity before model load.
    # This one required sibling file is readable; other project files are not.
    expressions.append('(literal '+json.dumps(str(package_search/'requirements-mlx-candidate.lock'))+')')
    ledger_expression=None
    if ledger_root is not None:
        if archive_path is None:raise PermissionError('private archive identity required for ledger grant')
        from talos.pilot.compat_ledger import validate_location
        ledger=validate_location(ledger_root,archive_path,python_path,snapshot)
        ledger_expression='(subpath '+json.dumps(str(ledger))+')'
        expressions.append(ledger_expression)
    expressions+=['(literal '+json.dumps(str(Path(p).resolve()))+')' for p in sorted(set(map(str,read_files)))]
    expressions+=['(literal "/")','(literal "/dev/urandom")','(literal "/dev/random")','(literal "/dev/null")',
                  '(subpath (param "SCRATCH"))']
    outside='(require-all '+' '.join('(require-not '+x+')' for x in expressions)+')'
    restrictions=('(deny file-write* '+ledger_expression+')\n(deny file-map-executable '+ledger_expression+')\n') if ledger_expression else ''
    return ('(version 1)\n(allow default)\n(deny network*)\n(deny process-fork)\n'+restrictions+
            '(deny file-read-data '+outside+')\n(deny file-map-executable '+outside+')\n'
            '(deny file-write* (require-all (require-not (subpath (param "SCRATCH"))) (require-not (literal "/dev/null"))))\n')
