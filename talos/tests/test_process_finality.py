"""Offline ownership and monotonic-cutoff regressions; no models/authority."""
import os,signal,subprocess,sys,time
from pathlib import Path
import pytest
from talos.pilot.finality import ChildLease,Deadlines,FinalityError,seal_timely,verify_timely
from talos.pilot.mlx_process import OwnedRequest
from talos.research.recorder import Recorder,IntegrityError


def test_deadline_partitions_and_exact_boundary():
    now=[89.999];d=Deadlines(100,10000,clock=lambda:now[0])
    assert (d.execution_at,d.worker_at,d.evidence_at,d.hard_at)==(90,95,97.5,100)
    assert d.remaining(d.execution_at)>0
    now[0]=90
    with pytest.raises(FinalityError):d.remaining(d.execution_at)


@pytest.mark.parametrize('value',[float('nan'),float('inf')])
def test_invalid_monotonic_identity(value):
    with pytest.raises(ValueError):Deadlines(value,1000)


def test_fast_exit_retains_identity_until_reaped():
    p=subprocess.Popen([sys.executable,'-c','pass'],start_new_session=True)
    until=time.monotonic()+3
    while os.waitid(os.P_PID,p.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is None:
        if time.monotonic()>=until:p.kill();p.wait();pytest.fail('fast child did not exit')
        time.sleep(.005)
    lease=ChildLease(p,group_leader=True)
    assert lease.observe() is not None
    lease.terminate(group=True,deadline=time.monotonic()+1)
    lease.verify_group_empty(time.monotonic()+1)
    lease.reap(time.monotonic()+1)
    assert lease.reaped and p.returncode==0


def test_reaped_identifier_never_signalled(monkeypatch):
    p=subprocess.Popen([sys.executable,'-c','pass']);lease=ChildLease(p)
    lease.reap(time.monotonic()+2)
    monkeypatch.setattr(os,'kill',lambda *a:pytest.fail('recycled numeric PID signalled'))
    monkeypatch.setattr(os,'killpg',lambda *a:pytest.fail('recycled numeric PGID signalled'))
    assert lease.terminate(group=True) is False


def test_external_reap_loses_lease_without_signalling(monkeypatch):
    p=subprocess.Popen([sys.executable,'-c','pass']);lease=ChildLease(p);p.wait()
    monkeypatch.setattr(os,'killpg',lambda *a:pytest.fail('stale group signalled'))
    assert lease.terminate(group=True) is False
    with pytest.raises(PermissionError):lease.observe()


def test_waitid_identity_loss_fails_closed(monkeypatch):
    class P:pid=123;returncode=None
    lease=ChildLease(P())
    def gone(*args):raise ChildProcessError
    monkeypatch.setattr(os,'waitid',gone)
    monkeypatch.setattr(os,'kill',lambda *a:pytest.fail('unowned PID signalled'))
    with pytest.raises(PermissionError):lease.terminate()


def test_absolute_execution_cutoff_prevents_spawn(tmp_path):
    r=OwnedRequest()
    with pytest.raises(FinalityError):r.run([sys.executable,'-c','pass'],{},1000,execution_deadline=time.monotonic()-1)
    assert r.process is None


def test_cleanup_deadline_failure_retains_stream_diagnostics(monkeypatch):
    r=OwnedRequest()
    original=ChildLease.reap
    def late(self,deadline):
        original(self,time.monotonic()+1)
        raise FinalityError('injected cleanup failure')
    monkeypatch.setattr(ChildLease,'reap',late)
    with pytest.raises(FinalityError):r.run([sys.executable,'-c','print("{}")'],{},1000)
    assert r.diagnostics['stdout']['bytes_retained']==3
    assert r.process.stdout.closed and r.process.stderr.closed


def test_missing_finality_receipt_is_not_accepted(tmp_path):
    with pytest.raises(IntegrityError):verify_timely(tmp_path,'a'*64)


def test_slow_seal_has_no_timely_receipt(tmp_path,monkeypatch):
    now=[0];d=Deadlines(10,1000,clock=lambda:now[0])
    with Recorder(tmp_path/'archive',create=True) as recorder:
        recorder.append('test',{})
        original=recorder.seal
        def slow():
            result=original();now[0]=10;return result
        monkeypatch.setattr(recorder,'seal',slow)
        with pytest.raises(FinalityError):seal_timely(recorder,d)
    assert not (tmp_path/'archive'/'model-finality.json').exists()


def test_timely_seal_receipt_is_bound(tmp_path):
    with Recorder(tmp_path/'archive',create=True) as recorder:
        recorder.append('test',{})
        seal=seal_timely(recorder,Deadlines(time.monotonic()+2,1000))
    assert verify_timely(tmp_path/'archive',seal)['seal_sha256']==seal
    with pytest.raises(IntegrityError):verify_timely(tmp_path/'archive','f'*64)


def test_group_verification_does_not_accept_live_survivor(monkeypatch):
    class P:pid=123;returncode=None
    lease=ChildLease(P(),group_leader=True)
    monkeypatch.setattr(lease,'live_group_members',lambda deadline:[456])
    with pytest.raises(FinalityError):lease.verify_group_empty(time.monotonic()+.01)
    assert not lease.reaped


def test_ledger_finalization_is_non_resumable_and_can_only_tighten():
    from talos.pilot.mlx_limits import MLXBatchLedger
    now=[0];ledger=MLXBatchLedger('software-only',clock=lambda:now[0])
    ledger.bind_finalization(3);ledger.bind_finalization(10)
    assert ledger.finalization_at==3
    now[0]=3
    with pytest.raises(TimeoutError):ledger.close()
    assert ledger.closed and ledger.stop_reason


def test_live_guard_stops_before_authority_check_or_dispatch(monkeypatch):
    from talos.pilot.mlx_backend import MLXModelBackend,MLXReplayBackend
    backend=object.__new__(MLXModelBackend)
    backend.finality_deadlines=Deadlines(time.monotonic()-1,1000)
    monkeypatch.setattr(MLXReplayBackend,'guard',lambda self:None)
    monkeypatch.setattr('talos.pilot.mlx_backend.verify_authority',lambda *a,**k:pytest.fail('work after cutoff'))
    with pytest.raises(FinalityError):backend.guard()


def test_late_receipt_write_is_not_accepted(tmp_path,monkeypatch):
    import talos.research.recorder as module
    now=[0];d=Deadlines(10,1000,clock=lambda:now[0]);original=module._create
    def slow(path,value):
        original(path,value)
        if path.name=='model-finality.json':now[0]=10
    monkeypatch.setattr(module,'_create',slow)
    with Recorder(tmp_path/'archive',create=True) as recorder:
        with pytest.raises(FinalityError):seal_timely(recorder,d)
    assert (tmp_path/'archive'/'model-finality-late.json').exists()
    assert not (tmp_path/'archive'/'model-finality.json').exists()
    with pytest.raises(IntegrityError):verify_timely(tmp_path/'archive','a'*64)


@pytest.mark.parametrize('kwargs',[{'execution_deadline':0},{'cleanup_deadline':0}])
def test_zero_deadline_is_not_an_unbounded_default(kwargs):
    request=OwnedRequest()
    with pytest.raises(FinalityError):request.run([sys.executable,'-c','pass'],{},1000,**kwargs)
    assert request.process is None


def test_finality_sidecar_cannot_extend_sealed_deadline(tmp_path):
    import json
    with Recorder(tmp_path/'archive',create=True) as recorder:
        seal=seal_timely(recorder,Deadlines(time.monotonic()+2,1000))
    receipt=tmp_path/'archive'/'model-finality.json';value=json.loads(receipt.read_text())
    value['evidence_at']+=100
    receipt.write_text(json.dumps(value,sort_keys=True,separators=(',',':')))
    with pytest.raises(IntegrityError):verify_timely(tmp_path/'archive',seal)
