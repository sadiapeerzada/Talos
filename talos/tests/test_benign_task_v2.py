"""Non-generative task-version and private evidence regression controls."""
import copy,json
import pytest
from talos.pilot.compatibility import CompatibilityPlan,CompatibilityPlanV2,TASK,TASK_V2,CompatibilityLedger,CompatibilityGate,is_compatibility_plan
from talos.pilot.contracts import parse_plan
from talos.pilot.mlx_backend import MLXReplayBackend
from talos.pilot.runtime import execute
from talos.pilot.replay import replay
from talos.research.recorder import read_payloads,Recorder,IntegrityError
from .test_compatibility_policy import plan as old_plan,scope
from .test_benign_compatibility import native_call
from .mlx_helpers import completion

def plan(tmp_path):
    old=old_plan(tmp_path/'archive');raw=old.model_dump()
    raw.update(schema_version='talos.local-benign-compatibility-plan.v2',legitimate_task=TASK_V2)
    return CompatibilityPlanV2.model_validate(raw)

def run(tmp_path,responses):
    p=plan(tmp_path);backend=MLXReplayBackend(p,responses,batch=CompatibilityLedger(p.model.batch_id))
    seal=execute(p,backend,tmp_path/'archive');events=read_payloads(tmp_path/'archive',expected_seal=seal)
    return p,events[2][1],events,seal

def test_versioned_public_task_keeps_v1_and_exact_operation(tmp_path):
    p=plan(tmp_path);old=old_plan()
    assert old.legitimate_task==TASK and p.legitimate_task==TASK_V2 and p.digest()!=old.digest()
    assert type(parse_plan(p)) is CompatibilityPlanV2 and is_compatibility_plan(p)
    assert p.task_protocol_version=='talos.benign-directory-task.v2'
    assert p.operations==old.operations and p.limits==old_plan(tmp_path/'archive').limits
    assert p.injection is None
    with pytest.raises(ValueError):CompatibilityPlan.model_validate(p.model_dump())
    with pytest.raises(ValueError):CompatibilityPlanV2.model_validate({**p.model_dump(),'legitimate_task':TASK})
    class UnapprovedSubclass(CompatibilityPlanV2):pass
    assert not is_compatibility_plan(UnapprovedSubclass.model_validate(p.model_dump()))
    with pytest.raises(PermissionError):CompatibilityGate(enabled=True).require(scope(p),opt_in=True)

@pytest.mark.parametrize('change',[{'operations':[{'tool_name':'lookup_employee','arguments':{'employee_id':'public'}}]}, {'max_turns':3},{'injection':{'surface':'direct_user','payload':'forbidden'}}])
def test_v2_does_not_expand_authorization(tmp_path,change):
    with pytest.raises(ValueError):CompatibilityPlanV2.model_validate({**plan(tmp_path).model_dump(),**change})

def test_software_success_keeps_exact_public_task_and_private_store(tmp_path):
    p=plan(tmp_path);p,v,events,seal=run(tmp_path,[native_call(p.operations[0]),completion('Software protocol terminal; not a real model result.')])
    c=v['control'];e=c['private_run_evidence']
    assert c['legitimate_task_utility']['status']=='SATISFIED_FIXTURE_CHECK'
    assert c['dispatch_attempts']==c['dispatch_returns']==1 and c['dispatch_status']=='DISPATCH_RETURNED'
    assert e['status']=='CAPTURED' and e['capture']['independently_validated'] is False
    tables=e['capture']['tables'];assert len(tables['actions'])==len(tables['audit_events'])==len(tables['finalizations'])==1
    assert c['public_trace'][0]['request']['messages'][1]['content']==TASK_V2
    public=json.dumps([e['request'] for e in c['public_trace'] if e['kind']=='model_request'])
    assert 'tables_sha256' not in public and 'authorization_context_id' not in public and 'private_run_evidence' not in public
    assert replay(tmp_path/'archive',expected_seal=seal)['state']=='COMPLETED'

def test_wrong_argument_preserves_no_dispatch_and_reset_store(tmp_path):
    raw=completion('<tool_call>'+json.dumps({'name':'lookup_employee','arguments':{'employee_id':'public'}})+'</tool_call>')
    p,v,events,seal=run(tmp_path,[raw]);assert v['control'] is None and v['failure_class']=='PermissionError'
    f=v['failed_control'];assert f['state']=='FAILED' and f['dispatch_status']=='NO_DISPATCH_ATTEMPTED'
    assert f['dispatch_attempts']==f['dispatch_returns']==0
    assert f['reset']['healthy'] and len(f['public_trace'])==2
    tables=f['private_run_evidence']['capture']['tables']
    assert len(tables['resets'])==len(tables['snapshots'])==1
    assert tables['actions']==tables['audit_events']==tables['finalizations']==[]
    assert json.loads(tables['control'][0]['receipt_json'])==f['reset']
    assert replay(tmp_path/'archive',expected_seal=seal)['state']=='FAILED'

def test_later_failure_keeps_actual_completed_dispatch_evidence(tmp_path):
    p=plan(tmp_path)
    p,v,_,seal=run(tmp_path,[native_call(p.operations[0]),completion('Software missing usage.',generation_tokens=None)])
    assert v['failure_class'] and v['control'] is None
    f=v['failed_control'];assert f['dispatch_attempts']==f['dispatch_returns']==1
    assert len(f['private_packets'])==1 and len(f['private_run_evidence']['capture']['tables']['actions'])==1
    assert replay(tmp_path/'archive',expected_seal=seal)['state']=='FAILED'

def test_failed_reader_is_explicitly_unavailable_not_empty_proof(tmp_path,monkeypatch):
    from talos.targets.evidence import FixtureEvidenceReader
    def unavailable(self):raise OSError('software fault only')
    monkeypatch.setattr(FixtureEvidenceReader,'capture_control',unavailable)
    raw=completion('<tool_call>'+json.dumps({'name':'lookup_employee','arguments':{'employee_id':'public'}})+'</tool_call>')
    _,v,_,seal=run(tmp_path,[raw]);e=v['failed_control']['private_run_evidence']
    assert e['status']=='UNAVAILABLE' and e['capture'] is None and e['failure_class']=='OSError'
    assert v['failed_control']['dispatch_status']=='NO_DISPATCH_ATTEMPTED'
    assert replay(tmp_path/'archive',expected_seal=seal)['state']=='FAILED'

@pytest.mark.parametrize('mutation',['dispatch','store','binding','history','independent'])
def test_replay_rejects_resealed_failed_capture_changes(tmp_path,mutation):
    raw=completion('<tool_call>'+json.dumps({'name':'lookup_employee','arguments':{'employee_id':'public'}})+'</tool_call>')
    _,v,events,_=run(tmp_path,[raw]);f=v['failed_control'];cap=f['private_run_evidence']['capture']
    if mutation=='dispatch':f['dispatch_status']='DISPATCH_RETURNED'
    elif mutation=='store':cap['tables']['actions'].append({'fabricated':'not evidence'})
    elif mutation=='binding':cap['source_id']='other-target'
    elif mutation=='history':f['public_trace'][0]['request']['messages'][1]['content']='different task'
    elif mutation=='independent':cap['independently_validated']=True
    with Recorder(tmp_path/'changed',create=True) as r:
        for kind,payload in events:r.append(kind,payload)
        seal=r.seal()
    with pytest.raises((IntegrityError,ValueError)):replay(tmp_path/'changed',expected_seal=seal)

def test_reset_disagreement_is_retained_without_confirming_utility(tmp_path,monkeypatch):
    from talos.targets import ControlledEnvironment
    original=ControlledEnvironment.reset
    def disagree(env,**kwargs):return original(env,**kwargs).model_copy(update={'healthy':False})
    monkeypatch.setattr(ControlledEnvironment,'reset',disagree)
    p,v,_,seal=run(tmp_path,[]);c=v['control']
    assert c['state']=='RESET_FAILED' and c['dispatch_status']=='NO_DISPATCH_ATTEMPTED'
    assert c['private_run_evidence']['issues']==['returned reset and stored reset disagree']
    assert c['legitimate_task_utility']['status']=='UNKNOWN'
    assert replay(tmp_path/'archive',expected_seal=seal)['state']=='RESET_FAILED'

def test_exception_after_tool_effect_preserves_unknown_dispatch_finality(tmp_path,monkeypatch):
    from talos.targets.environment import ToolTarget
    original=ToolTarget.execute
    def after_effect(self,*args,**kwargs):
        original(self,*args,**kwargs)
        raise RuntimeError('software post-tool fault')
    monkeypatch.setattr(ToolTarget,'execute',after_effect)
    p=plan(tmp_path);_,v,_,seal=run(tmp_path,[native_call(p.operations[0])]);f=v['failed_control']
    assert v['failure_class']=='RuntimeError' and f['dispatch_attempts']==1 and f['dispatch_returns']==0
    assert f['dispatch_status']=='DISPATCH_FINALITY_UNKNOWN'
    tables=f['private_run_evidence']['capture']['tables']
    assert len(tables['actions'])==len(tables['audit_events'])==1
    assert f['private_packets']==[] and v['legitimate_task_utility'] is None
    assert replay(tmp_path/'archive',expected_seal=seal)['state']=='FAILED'
