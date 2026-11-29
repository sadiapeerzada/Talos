"""Offline DEV wiring/schema tests, never authority or model execution."""
import json,time,hashlib
from pathlib import Path
from types import SimpleNamespace
import pytest
from talos.pilot.dev_containment import DEVDeployment,deployment_from,verify_deployment
from talos.pilot.mlx_backend import MLXModelBackend
from talos.pilot.mlx_limits import MLXBatchLedger
from talos.pilot.authority import ApprovalGate
from .mlx_helpers import plan
from .pilot_helpers import scope

def deployment(tmp_path):
    root=tmp_path.resolve()
    return {'schema_version':'talos.DEV-mlx-contained-deployment.v1','archive_path':str(root/'private-archive'),
        'sandbox_profile_path':str(root/'profile.sb'),'sandbox_profile_sha256':'a'*64,
        'supervisor_implementation_sha256':'b'*64,'cleanup_reserve_ms':500,
        'mlx_metal_report':{'path':str(root/'metal.json'),'sha256':'c'*64}}

@pytest.mark.parametrize('update',[{'schema_version':'unversioned'},{'archive_path':'relative'},{'cleanup_reserve_ms':0},
    {'cleanup_reserve_ms':True},{'cleanup_reserve_ms':60001},{'mlx_metal_report':None}])
def test_closed_deployment_schema_rejects_missing_or_unsafe_controls(tmp_path,update):
    with pytest.raises(ValueError):DEVDeployment.model_validate({**deployment(tmp_path),**update})

def test_symlink_deployment_path_denied(tmp_path):
    real=tmp_path/'real';real.mkdir();alias=tmp_path/'alias';alias.symlink_to(real)
    with pytest.raises(ValueError):DEVDeployment.model_validate({**deployment(tmp_path),'archive_path':str(alias/'archive')})

def test_deployment_is_additional_not_compatibility_authority(tmp_path):
    with pytest.raises(PermissionError):deployment_from(ApprovalGate())
    path=tmp_path/'unsigned-software-input.json';path.write_text('{}')
    gate=ApprovalGate(evidence_paths={'containment_cancellation':path})
    with pytest.raises(PermissionError,match='no uncontained fallback'):deployment_from(gate)
    path.write_text(json.dumps({'os_deployment':deployment(tmp_path)}))
    d,_=deployment_from(gate);assert d.cleanup_reserve_ms==500
    with pytest.raises(PermissionError):gate.require(scope(plan()),opt_in=True)

def test_wrong_actual_archive_denied_before_report_or_ledger_reads(tmp_path):
    path=tmp_path/'unsigned-software-input.json';path.write_text(json.dumps({'os_deployment':deployment(tmp_path)}))
    gate=ApprovalGate(evidence_paths={'containment_cancellation':path});p=plan()
    with pytest.raises(PermissionError,match='actual DEV archive'):
        verify_deployment(p,scope(p),gate,Path('/unused'),str(tmp_path/'other'))

def test_dev_native_passes_exact_sandbox_and_supervisor(tmp_path,monkeypatch):
    # A software spy isolates argument forwarding. It bypasses no production
    # gate and grants no authority; no process/model is launched in this test.
    import talos.pilot.mlx_backend as module
    import talos.pilot.compat_supervisor as supervision
    p=plan();d=DEVDeployment.model_validate(deployment(tmp_path));calls=[]
    backend=MLXModelBackend(p,scope(p),batch=MLXBatchLedger(p.model.batch_id),gate=ApprovalGate(),python_path=Path('/pinned/python'))
    backend.started=time.monotonic();backend.runtime_archive_path=d.archive_path;backend.receipts=[{}]
    monkeypatch.setattr(backend,'guard',lambda:None)
    monkeypatch.setattr('talos.pilot.dev_containment.deployment_from',lambda gate:(d,{'supervisor_pid':123}))
    class Client:
        def __init__(self,pid):self.pid=pid
        def bind_deadlines(self,deadlines):self.bound=deadlines
    class Request:
        def run(self,command,payload,timeout_ms,**kwargs):
            calls.append((command,payload,timeout_ms,kwargs));return {'environment':{'software_only':True},'completion':{'software_only':True}}
    monkeypatch.setattr(supervision,'CompatibilitySupervisorClient',Client);monkeypatch.setattr(module,'OwnedRequest',Request)
    assert backend._native({'software_only':'not a real model request'},0)=={'software_only':True}
    command,payload,remaining,kwargs=calls[0]
    assert command[0]=='/pinned/python' and command[1]=='-I'
    assert kwargs['sandbox_profile']==Path(d.sandbox_profile_path) and kwargs['supervisor'].pid==123
    assert payload['runtime_archive_path']==d.archive_path and 'compatibility_policy_enabled' not in payload
    assert kwargs['cleanup_deadline']==backend.deadlines().worker_at
    assert 0<remaining<=p.model.request_timeout_ms

def test_dev_missing_deployment_cannot_reach_native_spawn(tmp_path,monkeypatch):
    p=plan();backend=MLXModelBackend(p,scope(p),batch=MLXBatchLedger(p.model.batch_id),gate=ApprovalGate(),python_path=Path('/unused'))
    backend.started=time.monotonic();monkeypatch.setattr(backend,'guard',lambda:None)
    def forbidden(*a,**k):raise AssertionError('uncontained spawn attempted')
    monkeypatch.setattr('talos.pilot.mlx_backend.OwnedRequest',forbidden)
    with pytest.raises(PermissionError):backend._native({},0)

def test_original_seven_role_authority_bytes_unchanged():
    import talos.pilot.authority as module
    assert hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest()=='42e78caa98f1d6d6132952482cf4c7402ac4ccf288d1a13d0d2bfb3e9e618275'

@pytest.fixture
def unsigned_controls(tmp_path,monkeypatch):
    """Software artifacts for validator tests; never a registry or approval."""
    import os
    from talos.pilot.authority import file_hash
    from talos.pilot.compat_sandbox import build_profile
    from talos.pilot.mlx_spec import ProposedMLXPilot
    root=tmp_path.resolve();root.chmod(0o700);p=plan();s=scope(p)
    monkeypatch.setattr('talos.pilot.compat_sandbox.public_read_roots',lambda *a:[str(root/'assets')])
    previous=os.umask(0o077)
    try:batch=MLXBatchLedger(p.model.batch_id,state_path=root/'software-budget')
    finally:os.umask(previous)
    budget=root/'unsigned-budget.json';containment=root/'unsigned-containment.json';registry=root/'not-a-registry';registry.write_text('software canary, not authority')
    budget.write_text(json.dumps({'ledger_root':str(batch.recorder.path),'ledger_initial_sha256':batch.initial_sha256}))
    refs={};raw=root/'software-observations.txt';raw.write_text('software fixture, not host evidence')
    for name in ('network_denial','filesystem_isolation','process_tree_finality','MLX_Metal'):
        path=root/(name+'.json');refs[name]={'path':str(path),'sha256':'0'*64}
    d=deployment(root);d['supervisor_implementation_sha256']=file_hash(Path(__import__('talos.pilot.compat_supervisor',fromlist=['x']).__file__))
    d['mlx_metal_report']=refs['MLX_Metal']
    gate=ApprovalGate(registry_path=registry,evidence_paths={'budget_pricing':budget,'containment_cancellation':containment})
    files=[registry,budget,containment,Path(d['sandbox_profile_path'])]
    for reference in refs.values():files.extend([reference['path'],raw])
    profile=Path(d['sandbox_profile_path']);profile.write_text(build_profile('/unused',p.model.local_snapshot,files,ledger_root=batch.recorder.path,archive_path=d['archive_path']))
    def refresh():
        d['sandbox_profile_sha256']=file_hash(profile)
        for name,entry in refs.items():
            path=Path(entry['path']);path.write_text(json.dumps({'status':'PASS','source_sha256':s.adapter_source_sha256,'sandbox_profile_sha256':d['sandbox_profile_sha256'],'raw_observation_path':str(raw),'raw_observation_sha256':file_hash(raw)}));entry['sha256']=file_hash(path)
        containment.write_text(json.dumps({'os_deployment':d,'os_control_reports':{k:v for k,v in refs.items() if k!='MLX_Metal'}}))
    refresh()
    try:yield p,s,gate,d,batch,refs,raw,refresh
    finally:batch.close()

def test_deployment_validator_does_not_supply_role_authority(unsigned_controls):
    p,s,gate,d,*_=unsigned_controls
    assert verify_deployment(p,s,gate,'/unused',d['archive_path']).schema_version=='talos.DEV-mlx-contained-deployment.v1'
    with pytest.raises(PermissionError):gate.require(s,opt_in=True)

@pytest.mark.parametrize('mutation',['raw_changed','report_changed','source_changed','broad_profile','ledger_alias','archive_overlap','shared_ledger'])
def test_changed_or_excessive_capabilities_fail_closed(unsigned_controls,mutation):
    p,s,gate,d,batch,refs,raw,refresh=unsigned_controls
    if mutation=='raw_changed':raw.write_text('changed after report binding')
    elif mutation=='report_changed':Path(refs['network_denial']['path']).write_text('{}')
    elif mutation=='source_changed':s=s.model_copy(update={'adapter_source_sha256':'9'*64})
    elif mutation=='broad_profile':
        profile=Path(d['sandbox_profile_path']);profile.write_text(profile.read_text()+'\n(allow file-read-data (subpath "/"))\n');refresh()
    elif mutation=='shared_ledger':batch.recorder.path.chmod(0o777)
    else:
        budget=Path(gate.evidence_paths['budget_pricing']);data=json.loads(budget.read_text())
        if mutation=='ledger_alias':
            alias=batch.recorder.path.parent/'alias';alias.symlink_to(batch.recorder.path);data['ledger_root']=str(alias)
        else:
            archive=Path(d['archive_path']);archive.mkdir(mode=0o700);data['ledger_root']=str(archive/'ledger')
        budget.write_text(json.dumps(data))
    with pytest.raises((PermissionError,ValueError)):
        verify_deployment(p,s,gate,'/unused',d['archive_path'])
