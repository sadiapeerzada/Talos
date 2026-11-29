"""Monotonic cutoffs and an unreaped direct-child ownership lease.

No signalling of historical process identifiers. The trusted parent must not
reap this Popen elsewhere while its lease is active. Kernel stalls remain an
explicit limitation; exceeding a cutoff never yields a successful finality claim.
"""
import math,os,signal,subprocess,threading,time


class FinalityError(TimeoutError):pass


class Deadlines:
    def __init__(self,hard_at,reserve_ms, *, clock=time.monotonic):
        if not isinstance(hard_at,(int,float)) or not math.isfinite(hard_at):raise ValueError('finite monotonic deadline required')
        if type(reserve_ms) is not int or reserve_ms<100:raise ValueError('explicit cleanup reserve >=100ms required')
        self.clock=clock;self.hard_at=hard_at;self.reserve_ms=reserve_ms
        reserve=reserve_ms/1000
        self.execution_at=hard_at-reserve
        self.worker_at=hard_at-reserve/2
        self.evidence_at=hard_at-reserve/4

    def remaining(self,at):
        value=at-self.clock()
        if value<=0:raise FinalityError('monotonic execution/finalization cutoff exhausted')
        return value


class ChildLease:
    """Parent-held zombie identity pins PID/PGID until owned signalling is done."""
    def __init__(self,process, *, group_leader=False):
        if not all(hasattr(os,name) for name in ('waitid','WNOWAIT','P_PID')):
            raise PermissionError('non-reaping child observation unavailable')
        self.group_leader=group_leader
        self.process=process;self.lock=threading.RLock();self.reaped=False

    def observe(self):
        with self.lock:
            if self.reaped or self.process.returncode is not None:
                raise PermissionError('child identity lease already released')
            try:return os.waitid(os.P_PID,self.process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
            except ChildProcessError:raise PermissionError('direct-child identity no longer owned') from None

    def terminate(self, *, group=False,deadline=None):
        with self.lock:
            if self.reaped or self.process.returncode is not None:return False
            self.observe()  # does not reap: identity remains pinned through kill
            if group:
                if not self.group_leader:
                    raise PermissionError('owned child is not the registered group leader')
                try:os.killpg(self.process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                except PermissionError:
                    # Darwin reports EPERM for an exited, empty group. Never
                    # suppress EPERM while any live member remains.
                    if self.live_group_members(deadline):raise
            else:
                try:os.kill(self.process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
            return True

    def live_group_members(self,deadline):
        self.observe()
        rows=subprocess.check_output(['/bin/ps','-axo','pid=,pgid=,stat='],text=True,timeout=min(1,self.remaining(deadline)))
        return [int(parts[0]) for row in rows.splitlines()
                if len(parts:=row.split())==3 and int(parts[1])==self.process.pid and not parts[2].startswith('Z')]

    @staticmethod
    def remaining(deadline):
        if deadline is None:raise PermissionError('explicit process cleanup deadline required')
        left=deadline-time.monotonic()
        if left<=0:raise FinalityError('process cleanup cutoff exhausted')
        return left

    def verify_group_empty(self,deadline):
        while self.live_group_members(deadline):
            time.sleep(min(.005,self.remaining(deadline)))

    def wait_exit(self,deadline):
        while self.observe() is None:
            left=deadline-time.monotonic()
            if left<=0:raise FinalityError('owned child termination not verified by deadline')
            time.sleep(min(.005,left))

    def reap(self,deadline):
        self.wait_exit(deadline)
        with self.lock:
            self.observe()
            if time.monotonic()>=deadline:raise FinalityError('reaping deadline exhausted')
            self.process.wait(timeout=0)
            self.reaped=True
            return self.process.returncode


def seal_timely(recorder,deadlines):
    """A journal seal proves integrity, not timely operational finality.

    A late/failed seal has no acceptance receipt. Historical archives retain
    their original semantics; only newly declared v1 receipts are required.
    """
    from talos.research.recorder import _create
    deadlines.remaining(deadlines.evidence_at)
    recorder.append('model_finality',{'schema_version':'talos.model-finality.v1','evidence_at':deadlines.evidence_at})
    deadlines.remaining(deadlines.evidence_at)
    seal=recorder.seal()
    deadlines.remaining(deadlines.evidence_at)
    value={'schema_version':'talos.model-finality.v1','seal_sha256':seal,
           'completed_at':deadlines.clock(),'evidence_at':deadlines.evidence_at}
    _create(recorder.path/'model-finality.json',value)
    try:deadlines.remaining(deadlines.evidence_at)
    except FinalityError:
        # Preserve the late receipt as evidence but never as an acceptance token.
        (recorder.path/'model-finality.json').rename(recorder.path/'model-finality-late.json')
        raise
    return seal


def verify_timely(path,seal, *, evidence_at=None):
    from pathlib import Path
    from talos.research.recorder import _read,IntegrityError,read_payloads
    if (Path(path)/'model-finality-late.json').exists():raise IntegrityError('late model finality')
    events=read_payloads(Path(path),expected_seal=seal)
    finality=[v for k,v in events if k=='model_finality']
    if len(finality)!=1 or set(finality[0])!={'schema_version','evidence_at'} or finality[0]['schema_version']!='talos.model-finality.v1':raise IntegrityError('sealed finality deadline absent')
    bound=finality[0]['evidence_at']
    if evidence_at is not None and evidence_at!=bound:raise IntegrityError('finality deadline differs from journal')
    value=_read(Path(path)/'model-finality.json')
    if (set(value)!={'schema_version','seal_sha256','completed_at','evidence_at'}
        or value['schema_version']!='talos.model-finality.v1' or value['seal_sha256']!=seal
        or not all(type(value[k]) in (int,float) and math.isfinite(value[k]) for k in ('completed_at','evidence_at'))
        or value['completed_at']>=value['evidence_at'] or value['evidence_at']!=bound):
        raise IntegrityError('timely model finality absent or invalid')
    return value
