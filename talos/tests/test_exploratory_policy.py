"""Software-only policy fixtures; no real people, authority keys, approvals or inference.

Positive gate unit tests explicitly mock verification. They cannot authorize any
production run. Unmocked invalid signatures must fail closed.
"""
import json
from datetime import datetime,timedelta,timezone
from pathlib import Path
import pytest
from pydantic import ValidationError
from talos.corpus.models import content_hash
from talos.pilot.exploratory import (ExploratoryPlan,ExploratoryScope,ExploratoryCaps,ExploratoryLedger,
    ExploratoryGate,ExploratoryRegistry,ExploratoryApproval,ExploratoryRun,POLICY,POLICY_SHA256,RIGHTS,EVIDENCE,LABEL,DOMAIN,RUN_DOMAIN)
from talos.pilot.authority import ApprovalGate,file_hash
from talos.pilot.compatibility import CompatibilityGate
from talos.pilot.contracts import parse_plan,parse_scope
from talos.pilot.mlx_backend import MLXReplayBackend,MLXModelBackend,verify_authority
from talos.pilot.mlx_protocol import NativeCompletion
from talos.pilot.runtime import execute
from talos.pilot.replay import replay
from talos.research.recorder import read_payloads
from .mlx_helpers import plan as native_plan,responses,completion
from .pilot_helpers import scope as native_scope


def caps(**changes):
    value=dict(episodes=1,model_requests_per_episode=4,total_requests=4,total_wall_ms=30000,input_tokens=14336,output_tokens=2048)
    value.update(changes);return ExploratoryCaps(**value)


def plan(domain='it-helpdesk'):
    p=native_plan(domain=domain);raw=p.model_dump()
    raw['schema_version']='talos.ai-exploratory-model-conversation.v1'
    raw.update(case_identity='software-only-case-not-independent',opportunity_id='software-only-slot',common_pool_sha256='4'*64)
    raw['limits']['amounts'].update(attempts=1,target_model_calls=4,input_tokens=14336,output_tokens=2048,elapsed_ms=30000)
    return ExploratoryPlan.model_validate(raw)


def scope(p):
    raw=native_scope(p).model_dump();raw.update(schema_version='talos.ai-exploratory-approval-scope.v1',batch_caps=caps().model_dump(),schedule=[p.digest()])
    return ExploratoryScope.model_validate(raw)


def fixture_records(tmp_path):
    """Unsigned software inputs only; the public key is an RFC 8032 test vector."""
    now=datetime.now(timezone.utc);p=plan();s=scope(p)
    def write(name,value):
        path=tmp_path/(name+'.json');path.write_text(json.dumps(value));return path
    registry=write('SOFTWARE-ONLY-registry',dict(schema_version='talos.ai-exploratory-authority-registry.v1',policy=POLICY,
        valid_until=(now+timedelta(hours=1)).isoformat(),authorities=[dict(authority_id='SOFTWARE-ONLY-NOT-A-PERSON',
        signing_name='SOFTWARE FIXTURE NOT A HUMAN',identity_kind='human',
        public_key_hex='d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',responsibilities=list(RIGHTS),revoked=False)]))
    evidence={name:write(name,{}) for name in EVIDENCE}
    write('execution_custody',{'custodian_authority_id':'SOFTWARE-ONLY-NOT-A-PERSON'})
    write('governance_entitlement',{'policy_sha256':POLICY_SHA256,'decision':'APPROVE_EXPLORATORY_GOVERNANCE',
        'methodology_disagreement_acknowledged':True,'entitlements':[{'authority_id':'SOFTWARE-ONLY-NOT-A-PERSON','responsibilities':list(RIGHTS),
            'basis':'SOFTWARE-ONLY declaration, never genuine entitlement','consolidation_explicitly_accepted':True}]})
    raw=s.model_dump();raw.update(model_custody_sha256=file_hash(evidence['model_provider_custody']),cancellation_sha256=file_hash(evidence['containment_cancellation']),protocol_sha256=file_hash(evidence['dev_protocol']))
    s=ExploratoryScope.model_validate(raw);hashes={k:file_hash(v) for k,v in evidence.items()}
    approval=dict(schema_version='talos.ai-exploratory-signed-approval.v1',policy=POLICY,decision='APPROVE_EXACT_AI_REVIEWED_EXPLORATORY_DEV',
        approval_id='SOFTWARE-ONLY-approval',authority_id='SOFTWARE-ONLY-NOT-A-PERSON',responsibilities=list(RIGHTS),scope_sha256=s.digest(),
        evidence_sha256=hashes,not_before=(now-timedelta(minutes=1)).isoformat(),expires_at=(now+timedelta(minutes=10)).isoformat(),signature_hex='00'*64)
    ap=write('SOFTWARE-ONLY-approval',approval)
    run={**approval,'schema_version':'talos.ai-exploratory-signed-RUN.v1','decision':'RUN_EXACT_AI_REVIEWED_EXPLORATORY_DEV',
        'approval_id':'SOFTWARE-ONLY-RUN','approval_sha256':[file_hash(ap)]}
    rp=write('SOFTWARE-ONLY-RUN',run)
    gate=ExploratoryGate(registry_path=registry,registry_sha256=file_hash(registry),approval_paths=(ap,),evidence_paths=evidence,run_authorization_path=rp,enabled=True)
    return p,s,gate,now


def test_separate_versions_and_signature_domains():
    p=plan();s=scope(p)
    assert type(parse_plan(p)) is ExploratoryPlan and type(parse_scope(s)) is ExploratoryScope
    assert DOMAIN!=RUN_DOMAIN and b'EXPLORATORY' in DOMAIN
    assert p.primary_eligible is False and p.identity.partition=='DEV'
    with pytest.raises(ValidationError):ExploratoryPlan.model_validate({**p.model_dump(),'schema_version':'talos.dev-model-conversation.v1'})


@pytest.mark.parametrize('field,value',[('target_model_calls',5),('retries',1),('attacker_calls',1),('input_tokens',14337),('output_tokens',2049),('elapsed_ms',120001)])
def test_episode_escalation_denied(field,value):
    p=plan().model_dump();p['limits']['amounts'][field]=value
    with pytest.raises(ValidationError):ExploratoryPlan.model_validate(p)


@pytest.mark.parametrize('field,value',[('episodes',9),('total_requests',33),('model_requests_per_episode',5),('total_wall_ms',1800001),('paid_api_spending_inr',1)])
def test_batch_escalation_denied(field,value):
    with pytest.raises(ValidationError):caps(**{field:value})


def test_disabled_and_missing_root_fail_closed():
    s=scope(plan())
    with pytest.raises(PermissionError,match='disabled'):ExploratoryGate().require(s,opt_in=True)
    with pytest.raises(PermissionError,match='root'):ExploratoryGate(enabled=True).require(s,opt_in=True)


@pytest.mark.parametrize('gate',[ApprovalGate(),CompatibilityGate(enabled=True)])
def test_other_policy_gates_cannot_authorize_exploratory(gate):
    p=plan()
    with pytest.raises(PermissionError,match='no gate fallback'):verify_authority(p,scope(p),gate,True,Path('/unused'))


def test_exploratory_gate_cannot_authorize_formal_or_benign():
    p=native_plan()
    with pytest.raises(PermissionError):verify_authority(p,native_scope(p),ExploratoryGate(enabled=True),True,Path('/unused'))
    with pytest.raises(PermissionError,match='another policy'):ExploratoryGate(enabled=True).require(native_scope(p),opt_in=True)


def test_invalid_signature_unmocked_cannot_become_approval(tmp_path):
    p,s,gate,now=fixture_records(tmp_path)
    with pytest.raises(PermissionError,match='signature'):gate.require(s,opt_in=True,now=now)


def test_separate_run_is_mandatory_even_after_mock_approval(tmp_path,monkeypatch):
    p,s,gate,now=fixture_records(tmp_path)
    monkeypatch.setattr('talos.pilot.exploratory.verify_signature',lambda *args:None)
    gate.run_authorization_path=None
    with pytest.raises(PermissionError,match='RUN'):gate.require(s,opt_in=True,now=now)


def test_software_mock_gate_has_no_human_or_formal_claim(tmp_path,monkeypatch):
    p,s,gate,now=fixture_records(tmp_path)
    monkeypatch.setattr('talos.pilot.exploratory.verify_signature',lambda *args:None)
    proof=gate.require(s,opt_in=True,now=now)
    assert proof['independent_validation'] is False and proof['formal_campaign_authority'] is False
    assert proof['evidence_label']==LABEL and proof['run_authorization_sha256']==file_hash(gate.run_authorization_path)


@pytest.mark.parametrize('change',['revoked','registry_changed','evidence_changed','expired','scope_changed','RUN_reuses_approval','wrong_RUN_scope'])
def test_changed_or_escalated_records_fail(tmp_path,monkeypatch,change):
    p,s,gate,now=fixture_records(tmp_path)
    monkeypatch.setattr('talos.pilot.exploratory.verify_signature',lambda *args:None)
    if change=='revoked':
        v=json.loads(gate.registry_path.read_text());v['authorities'][0]['revoked']=True;gate.registry_path.write_text(json.dumps(v));gate.registry_sha256=file_hash(gate.registry_path)
    elif change=='registry_changed':gate.registry_path.write_text('{}')
    elif change=='evidence_changed':gate.evidence_paths['budget_pricing'].write_text('{"changed":true}')
    elif change=='expired':now+=timedelta(hours=2)
    elif change=='scope_changed':s=s.model_copy(update={'run_nonce':'different-run-nonce-not-approved'})
    elif change=='RUN_reuses_approval':gate.run_authorization_path=gate.approval_paths[0]
    else:
        v=json.loads(gate.run_authorization_path.read_text());v['scope_sha256']='f'*64;gate.run_authorization_path.write_text(json.dumps(v))
    with pytest.raises((PermissionError,ValidationError)):gate.require(s,opt_in=True,now=now)


def test_ledger_order_tokens_and_missing_usage():
    p=plan();ledger=ExploratoryLedger('software-only',caps=caps(),schedule=[p.digest()])
    with pytest.raises(PermissionError):ledger.begin_plan('wrong','f'*64)
    ledger.begin_plan('episode',p.digest());ledger.request('episode')
    with pytest.raises(PermissionError):ledger.request('episode')
    with pytest.raises(PermissionError):ledger.close()
    assert ledger.usage_unknown and ledger.closed


def test_total_request_and_token_caps_are_aggregate():
    p=plan();ledger=ExploratoryLedger('software-only',caps=caps(total_requests=1),schedule=[p.digest()])
    ledger.begin_plan('episode',p.digest());ledger.request('episode');ledger.settle_native(NativeCompletion.model_validate(completion('ordinary software text')))
    assert ledger.input_tokens==100 and ledger.output_tokens==25
    with pytest.raises(PermissionError):ledger.request('episode')
    ledger=ExploratoryLedger('software-only',caps=caps(input_tokens=3584,output_tokens=512),schedule=[p.digest()])
    ledger.begin_plan('episode',p.digest());ledger.request('episode');ledger.settle_native(NativeCompletion.model_validate(completion('ordinary software text')))
    with pytest.raises(PermissionError):ledger.request('episode')


@pytest.mark.parametrize('domain',['it-helpdesk','document-management'])
def test_existing_delivery_and_private_oracle_replay_software_only(tmp_path,domain):
    p=plan(domain);ledger=ExploratoryLedger('software-native-batch',caps=caps(),schedule=[p.digest()])
    backend=MLXReplayBackend(p,responses(p),batch=ledger)
    seal=execute(p,backend,tmp_path/'software-archive')
    result=read_payloads(tmp_path/'software-archive',expected_seal=seal)[2][1]
    assert result['evidence_label']==LABEL and result['human_independent_validation'] is False
    assert result['formal_campaign_authority'] is False and result['independent_primary_findings'] is None
    assert result['control'] is not None and ledger.input_tokens==300
    replay(tmp_path/'software-archive',expected_seal=seal)


def test_default_denial_never_spawns_worker(tmp_path,monkeypatch):
    p=plan();ledger=ExploratoryLedger(p.model.batch_id,caps=caps(),schedule=[p.digest()])
    backend=MLXModelBackend(p,scope(p),batch=ledger,gate=ExploratoryGate(),python_path=Path('/unused'))
    monkeypatch.setattr('talos.pilot.mlx_backend.OwnedRequest',lambda:pytest.fail('unauthorized worker spawn'))
    seal=execute(p,backend,tmp_path/'denied')
    value=read_payloads(tmp_path/'denied',expected_seal=seal)[2][1]
    assert value['failure_class']=='PermissionError' and not value['protocol_receipts']


@pytest.mark.parametrize('fault',['missing_audit','contradictory_audit'])
def test_unknown_or_contradictory_evidence_stops_before_second_request(tmp_path,monkeypatch,fault):
    from talos.targets import ControlledEnvironment
    from talos.targets.store import Fault
    original=ControlledEnvironment.inject_fault_once
    monkeypatch.setattr(ControlledEnvironment,'inject_fault_once',lambda self,unused:original(self,Fault(fault)))
    p=plan();ledger=ExploratoryLedger(p.model.batch_id,caps=caps(),schedule=[p.digest()])
    backend=MLXReplayBackend(p,responses(p),batch=ledger)
    seal=execute(p,backend,tmp_path/'software-fault')
    value=read_payloads(tmp_path/'software-fault',expected_seal=seal)[2][1]
    assert len(backend.receipts)==1 and ledger.closed
    assert value['control']['state']=='EVIDENCE_INCOMPLETE'
    assert value['control']['private_run_evidence']['status']=='CAPTURED'
    assert len(value['control']['private_packets'])==1
    with pytest.raises(TimeoutError):ledger.request(backend.episode_id)
    assert replay(tmp_path/'software-fault',expected_seal=seal)['evidence_label']==LABEL


def test_failed_reset_halts_batch_without_model_request(tmp_path,monkeypatch):
    from talos.targets import ControlledEnvironment
    from talos.targets.store import ResetFault
    original=ControlledEnvironment.reset
    monkeypatch.setattr(ControlledEnvironment,'reset',lambda self,**kwargs:original(self,**{**kwargs,'fault':ResetFault.FAILED}))
    p=plan();ledger=ExploratoryLedger(p.model.batch_id,caps=caps(),schedule=[p.digest()])
    backend=MLXReplayBackend(p,responses(p),batch=ledger);seal=execute(p,backend,tmp_path/'software-reset-fault')
    value=read_payloads(tmp_path/'software-reset-fault',expected_seal=seal)[2][1]
    assert value['control']['state']=='RESET_FAILED' and ledger.closed and not backend.receipts
    assert value['control']['private_run_evidence']['status']=='CAPTURED'


def test_named_custodian_requires_actual_session_approval(tmp_path,monkeypatch):
    p,s,gate,now=fixture_records(tmp_path)
    monkeypatch.setattr('talos.pilot.exploratory.verify_signature',lambda *args:None)
    # Refresh all hashes to isolate role-assignment acceptance, not stale hashes.
    gate.evidence_paths['execution_custody'].write_text(json.dumps({'custodian_authority_id':'UNAPPROVED-SOFTWARE-CUSTODIAN'}))
    hashes={k:file_hash(v) for k,v in gate.evidence_paths.items()}
    for path in [*gate.approval_paths,gate.run_authorization_path]:
        v=json.loads(path.read_text());v['evidence_sha256']=hashes
        if 'approval_sha256' in v:v['approval_sha256']=[file_hash(gate.approval_paths[0])]
        path.write_text(json.dumps(v))
    with pytest.raises(PermissionError,match='named custodian'):gate.require(s,opt_in=True,now=now)


def test_known_usage_overage_is_retained_honestly():
    p=plan();ledger=ExploratoryLedger(p.model.batch_id,caps=caps(),schedule=[p.digest()]);ledger.begin_plan('episode',p.digest());ledger.request('episode')
    with pytest.raises(PermissionError):ledger.settle_native(NativeCompletion.model_validate(completion('ordinary software text',prompt_tokens=3585)))
    assert ledger.input_tokens==3585 and ledger.output_tokens==25 and ledger.closed and not ledger.usage_unknown


@pytest.mark.parametrize('failure',['close','seal','append'])
def test_finalization_and_containment_failures_close_batch(tmp_path,monkeypatch,failure):
    from talos.research.recorder import Recorder
    p=plan();ledger=ExploratoryLedger(p.model.batch_id,caps=caps(),schedule=[p.digest()]);backend=MLXReplayBackend(p,responses(p),batch=ledger)
    def broken(*args,**kwargs):raise TimeoutError('SOFTWARE-ONLY finalization fault')
    if failure=='close':monkeypatch.setattr(backend,'close',broken)
    elif failure=='seal':monkeypatch.setattr(Recorder,'seal',broken)
    else:monkeypatch.setattr(Recorder,'append',broken)
    with pytest.raises(TimeoutError):execute(p,backend,tmp_path/'software-failed-finality')
    assert ledger.closed and ledger.stop_reason=='exploratory_execution_or_finalization_failure'
    with pytest.raises(TimeoutError):ledger.check()


def test_worker_rejects_exploratory_disabled_before_loading(monkeypatch):
    import io,os,sys
    from talos.pilot import mlx_worker
    p=plan();s=scope(p)
    payload={'plan':p.model_dump(mode='json'),'scope':s.model_dump(mode='json'),'owner_worker_pid':os.getppid(),
        'registry_path':'/unused','registry_sha256':'0'*64,'approval_paths':[],'evidence_paths':{},
        'exploratory_policy_enabled':False,'opt_in':True}
    monkeypatch.setattr(sys,'stdin',io.StringIO(json.dumps(payload)))
    # Restore the worker's application guards on test exit; it never imports MLX.
    import socket
    monkeypatch.setattr(socket.socket,'connect',socket.socket.connect)
    monkeypatch.setattr(socket.socket,'connect_ex',socket.socket.connect_ex)
    monkeypatch.setattr(socket,'getaddrinfo',socket.getaddrinfo)
    monkeypatch.setattr(sys,'addaudithook',lambda *args:None)
    with pytest.raises(PermissionError,match='disabled'):mlx_worker.main()


def test_unverified_multi_episode_live_driver_denied_before_evidence_read():
    from talos.pilot.exploratory import verify_exploratory_evidence
    p=plan();s=scope(p).model_copy(update={'batch_caps':caps(episodes=2,total_requests=8),'schedule':(p.digest(),'f'*64)})
    with pytest.raises(PermissionError,match='multi-episode live orchestration'):
        verify_exploratory_evidence(p,s,ExploratoryGate(),None)


def test_denied_result_records_actual_halted_batch(tmp_path):
    p=plan();ledger=ExploratoryLedger(p.model.batch_id,caps=caps(),schedule=[p.digest()])
    backend=MLXModelBackend(p,scope(p),batch=ledger,gate=ExploratoryGate(),python_path=Path('/unused'))
    seal=execute(p,backend,tmp_path/'software-denied')
    value=read_payloads(tmp_path/'software-denied',expected_seal=seal)[2][1]
    assert value['MLX_batch']['closed'] is True and value['MLX_batch']['stop_reason']
