"""Location and custody checks for the compatibility-only public budget journal.

Only budget metadata belongs here. Private model/tool/state evidence stays in the
separate archive. These checks do not create a ledger or start its clock.
"""
import os,re,stat
from pathlib import Path


def validate_location(ledger_root,archive_path,python_path,snapshot):
    from talos.pilot.compat_sandbox import public_read_roots
    ledger=Path(ledger_root)
    if not ledger.is_absolute() or '..' in ledger.parts or str(ledger.resolve())!=str(ledger):
        raise PermissionError('exact canonical non-symlink ledger path required')
    private=Path(archive_path).resolve()
    forbidden=[private,*map(Path,public_read_roots(python_path,snapshot))]
    if any(ledger.is_relative_to(p) or p.is_relative_to(ledger) for p in forbidden):
        raise PermissionError('ledger overlaps private archive or model assets')
    owner=ledger if ledger.exists() else ledger.parent
    st=owner.stat()
    if not owner.is_dir() or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)&0o077:
        raise PermissionError('dedicated operator-owned private ledger directory required')
    return ledger


def validate_tree(ledger):
    ledger=Path(ledger)
    if ledger.is_symlink() or not ledger.is_dir():raise PermissionError('real ledger directory required')
    required={'objects','events','.writer-lock'}
    if not required<=set(p.name for p in ledger.iterdir()):raise PermissionError('incomplete durable ledger')
    for p in ledger.rglob('*'):
        if p.is_symlink():raise PermissionError('ledger symlink escape prohibited')
        st=p.stat()
        if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)&0o022:
            raise PermissionError('unowned or shared-writable ledger entry')
        rel=p.relative_to(ledger)
        if len(rel.parts)==1:
            valid=(p.name in ('objects','events') and p.is_dir()) or (p.name in ('.writer-lock','seal.json') and p.is_file())
        elif len(rel.parts)==2 and rel.parts[0] in ('objects','events'):
            pattern=r'[0-9a-f]{64}\.json' if rel.parts[0]=='objects' else r'[0-9]{8}\.json'
            valid=p.is_file() and bool(re.fullmatch(pattern,p.name))
        else:valid=False
        if not valid:raise PermissionError('unrelated/noncanonical ledger entry')


def verify_journal(ledger,initial,batch_id,caps):
    from talos.research.recorder import read_payloads
    from talos.corpus.models import content_hash
    validate_tree(ledger)
    events=read_payloads(ledger,allow_incomplete=True)
    if (not events or events[0][0]!='MLX_batch_manifest'
        or content_hash(events[0][1])!=initial
        or events[0][1].get('batch_id')!=batch_id or events[0][1].get('caps')!=caps):
        raise PermissionError('wrong compatibility ledger identity/caps')
    return events
