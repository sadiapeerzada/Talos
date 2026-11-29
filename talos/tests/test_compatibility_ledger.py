"""Dedicated compatibility budget metadata access; no live model or live ledger."""
import os,json,stat
from pathlib import Path
import pytest
from talos.pilot.compat_ledger import validate_location,validate_tree
from talos.pilot.compat_sandbox import build_profile
from talos.pilot.compatibility import CompatibilityLedger
from talos.research.recorder import read_payloads,IntegrityError

@pytest.fixture
def layout(tmp_path,monkeypatch):
    base=tmp_path.resolve();base.chmod(0o700)
    asset=base/'model-assets';asset.mkdir()
    archive=base/'private-evidence';archive.mkdir(mode=0o700)
    monkeypatch.setattr('talos.pilot.compat_sandbox.public_read_roots',lambda *a:[str(asset)])
    return base,asset,archive

def test_exact_directory_only_read_and_explicit_write_execute_denial(layout):
    base,asset,archive=layout;ledger=base/'budget-ledger'
    profile=build_profile('/unused',asset,[],ledger_root=ledger,archive_path=archive)
    exact='(subpath '+json.dumps(str(ledger))+')'
    assert '(deny file-write* '+exact+')' in profile
    assert '(deny file-map-executable '+exact+')' in profile
    assert '(subpath '+json.dumps(str(base))+')' not in profile
    assert '(subpath '+json.dumps(str(archive))+')' not in profile

def test_package_discovery_grants_only_literal_outer_directory(layout):
    from talos.pilot import compat_sandbox
    base,asset,archive=layout
    outer=Path(compat_sandbox.__file__).resolve().parents[2]
    profile=build_profile('/unused',asset,[])
    assert '(literal '+json.dumps(str(outer))+')' in profile
    assert '(subpath '+json.dumps(str(outer))+')' not in profile
    assert '(subpath '+json.dumps(str(outer.parent))+')' not in profile
    from talos.pilot.mlx_assets import runtime_lock
    assert '(literal '+json.dumps(str(runtime_lock()))+')' in profile
    assert '(literal '+json.dumps(str(outer/'pyproject.toml'))+')' not in profile

@pytest.mark.parametrize('kind',['archive','archive_child','archive_parent','asset','asset_child','alias','parent_alias','dotdot','relative','shared_parent'])
def test_location_escape_and_overlap_denied(layout,kind):
    base,asset,archive=layout;ledger=base/'budget-ledger'
    if kind=='archive':ledger=archive
    elif kind=='archive_child':ledger=archive/'ledger'
    elif kind=='archive_parent':ledger=base
    elif kind=='asset':ledger=asset
    elif kind=='asset_child':ledger=asset/'ledger'
    elif kind=='alias':
        real=base/'real';real.mkdir(mode=0o700);ledger.symlink_to(real)
    elif kind=='parent_alias':
        real=base/'real';real.mkdir(mode=0o700);alias=base/'alias';alias.symlink_to(real);ledger=alias/'ledger'
    elif kind=='dotdot':ledger=base/'x/../ledger'
    elif kind=='relative':ledger=Path('ledger')
    elif kind=='shared_parent':base.chmod(0o755)
    with pytest.raises(PermissionError):validate_location(ledger,archive,'/unused',asset)

def make_journal(base):
    previous=os.umask(0o077)
    try:return CompatibilityLedger('offline-regression-only',state_path=base/'budget-ledger')
    finally:os.umask(previous)

def test_intact_journal_and_exclusive_writer(layout):
    base,asset,archive=layout;batch=make_journal(base)
    try:
        ledger=validate_location(base/'budget-ledger',archive,'/unused',asset);validate_tree(ledger)
        assert read_payloads(ledger,allow_incomplete=True)[0][0]=='MLX_batch_manifest'
        from talos.research.recorder import Recorder
        with pytest.raises(IntegrityError):Recorder(ledger)
        batch.begin('one');batch.request('one');batch.request('one')
        with pytest.raises(PermissionError):batch.request('one')
        with pytest.raises(PermissionError):batch.begin('two')
    finally:batch.close()

@pytest.mark.parametrize('kind',['payload_tamper','event_tamper','symlink','unrelated_file','shared_writable'])
def test_journal_tampering_and_escape_denied(layout,kind):
    base,asset,archive=layout;batch=make_journal(base);root=base/'budget-ledger'
    try:
        if kind=='payload_tamper':next((root/'objects').glob('*.json')).write_text('{}')
        elif kind=='event_tamper':next((root/'events').glob('*.json')).write_text('{}')
        elif kind=='symlink':(root/'objects/escape').symlink_to(archive)
        elif kind=='unrelated_file':(root/'private-data').write_text('not budget metadata')
        elif kind=='shared_writable':next((root/'objects').glob('*.json')).chmod(0o666)
        with pytest.raises((PermissionError,IntegrityError)):
            validate_tree(root);read_payloads(root,allow_incomplete=True)
    finally:batch.recorder.close()

def test_existing_nonresumable_time_ceiling_unchanged():
    now=[0.0];batch=CompatibilityLedger('offline-clock',clock=lambda:now[0])
    now[0]=120.001
    with pytest.raises(TimeoutError):batch.check()
    with pytest.raises(TimeoutError):batch.begin('cannot-resume')

@pytest.mark.parametrize('wrong',['digest','batch','caps'])
def test_exact_manifest_identity_and_caps(layout,wrong):
    from talos.pilot.compat_ledger import verify_journal
    base,asset,archive=layout;batch=make_journal(base)
    try:
        digest=batch.initial_sha256;identity=batch.batch_id;caps=batch.caps.model_dump(mode='json')
        verify_journal(base/'budget-ledger',digest,identity,caps)
        if wrong=='digest':digest='0'*64
        elif wrong=='batch':identity='other-batch'
        else:caps={**caps,'episodes':8}
        with pytest.raises(PermissionError):verify_journal(base/'budget-ledger',digest,identity,caps)
    finally:batch.close()
