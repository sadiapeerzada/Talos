"""One-shot mutual supervision and pre-payload child registration.

No model launcher, authority or inference CLI. Single-process-failure coverage
requires at least one of supervisor/coordinator to remain runnable. Simultaneous
death, hostile root and kernel/driver hangs are not claimed covered.
"""
import json,os,selectors,signal,socket,subprocess,threading,time
from talos.pilot.finality import ChildLease,FinalityError


class CompatibilitySupervisor:
    def __init__(self):self.process=None;self.workers=set();self.events=[];self.cancelled=threading.Event()

    def cancel(self):self.cancelled.set()

    def run(self,command,timeout_ms, *, environment=None,stdout=None,stderr=None):
        if self.process is not None:raise PermissionError('supervisor is one-shot')
        parent,child=socket.socketpair();started=time.monotonic();hard_at=started+timeout_ms/1000;stop_at=hard_at-min(1,timeout_ms/2000);data=b'';completed=False;channel_lost=False;deadlines_bound=False
        env=dict(environment or {});env['TALOS_COMPAT_SUPERVISOR_FD']=str(child.fileno())
        env['TALOS_COMPAT_SUPERVISOR_PID']=str(os.getpid())
        try:
            self.process=subprocess.Popen(command,env=env,pass_fds=(child.fileno(),),start_new_session=True,stdout=stdout,stderr=stderr)
            lease=ChildLease(self.process,group_leader=True)
            child.close();parent.setblocking(False)
            with selectors.DefaultSelector() as selected:
                selected.register(parent,selectors.EVENT_READ)
                while lease.observe() is None and not channel_lost:
                    if self.cancelled.is_set() or time.monotonic()>=stop_at:
                        self.events.append({'kind':'stop','reason':'cancelled_or_deadline'});break
                    for _,_ in selected.select(max(0,min(0.02,stop_at-time.monotonic()))):
                        chunk=parent.recv(4096)
                        if not chunk:
                            if completed:selected.unregister(parent);continue
                            self.events.append({'kind':'stop','reason':'coordinator_supervision_channel_lost'})
                            channel_lost=True;break
                        data+=chunk
                        if len(data)>8192:raise PermissionError('oversized supervisor message')
                        while b'\n' in data:
                            line,data=data.split(b'\n',1);message=json.loads(line)
                            if message.get('op')=='deadlines':
                                if deadlines_bound:raise PermissionError('supervisor deadlines cannot be rebound')
                                if set(message)!={'op','execution_at','worker_at','evidence_at','hard_at'}:raise PermissionError('invalid deadline binding')
                                e,w,f,h=(message[k] for k in ('execution_at','worker_at','evidence_at','hard_at'))
                                if not all(type(v) in (int,float) for v in (e,w,f,h)) or not time.monotonic()<e<w<f<h<=hard_at:
                                    raise PermissionError('deadline extension or invalid reserve')
                                deadlines_bound=True;hard_at=h;stop_at=f
                                self.events.append({'kind':'deadlines_bound','execution_at':e,'worker_at':w,'evidence_at':f,'hard_at':h})
                                parent.sendall(b'{"deadlines_bound":true}\n');continue
                            if message=={'op':'complete'}:
                                completed=True;self.events.append({'kind':'coordinator_finished_requests'});continue
                            if message.get('op')=='retire' and set(message)=={'op','pid'}:
                                self.workers.discard(message['pid'])
                                self.events.append({'kind':'retired','pid':message['pid']});continue
                            if set(message)!={'op','pid'} or message['op']!='register' or type(message['pid']) is not int:
                                raise PermissionError('unknown supervisor operation')
                            pid=message['pid']
                            # Check actual parent before acknowledging release. No caller
                            # can register an arbitrary unrelated user's process/group.
                            actual=int(subprocess.check_output(['/bin/ps','-p',str(pid),'-o','ppid='],text=True,timeout=min(1,lease.remaining(stop_at))).strip())
                            if actual!=self.process.pid or os.getpgid(pid)!=self.process.pid:raise PermissionError('unowned native request group')
                            if pid in self.workers:raise PermissionError('duplicate active worker registration')
                            self.workers.add(pid);self.events.append({'kind':'registered_before_payload','pid':pid,'coordinator_pid':actual})
                            parent.sendall(json.dumps({'registered':pid}).encode()+b'\n')
            observed=lease.observe()
            returncode=observed.si_status if observed else None
            result={'coordinator_returncode':returncode,'inference_authorized_by_supervisor':False}
        finally:
            # The unreaped coordinator pins this cohort PGID. Historical
            # worker IDs are never signalling targets, even after PID reuse.
            try:
                if self.process is not None:
                    lease.terminate(group=True,deadline=hard_at)
                    lease.verify_group_empty(hard_at)
                    lease.reap(hard_at)
                    lease.remaining(hard_at)
                    self.events.append({'kind':'cohort_cleanup_verified','historical_worker_identifiers_signalled':False})
            finally:
                self.workers.clear()
                parent.close();child.close()
        result.update(events=list(self.events),cleanup_verified=True)
        return result



class CompatibilitySupervisorClient:
    def __init__(self,expected_supervisor_pid):
        if expected_supervisor_pid!=os.getppid() or str(expected_supervisor_pid)!=os.environ.get('TALOS_COMPAT_SUPERVISOR_PID'):
            raise PermissionError('actual approved supervisor parent unavailable')
        value=os.environ.pop('TALOS_COMPAT_SUPERVISOR_FD',None)
        if value is None:raise PermissionError('private inherited supervisor channel unavailable')
        fd=int(value)
        if fd<3:raise PermissionError('invalid supervisor capability descriptor')
        self.socket=socket.socket(fileno=fd);self.lock=threading.Lock();self.active=None
        self.condition=threading.Condition();self.acknowledged=set();self.dead=False;self.closed=False;self.deadline_ack=False;self.finalization_at=None
        self.monitor=threading.Thread(target=self._monitor,daemon=True);self.monitor.start()

    def _monitor(self):
        pending=b''
        try:
            while not self.closed:
                chunk=self.socket.recv(4096)
                if not chunk:break
                pending+=chunk
                if len(pending)>8192:break
                while b'\n' in pending:
                    line,pending=pending.split(b'\n',1);reply=json.loads(line)
                    with self.condition:
                        if reply=={'deadlines_bound':True}:self.deadline_ack=True
                        else:self.acknowledged.add(reply['registered'])
                        self.condition.notify_all()
        except (OSError,ValueError,KeyError):pass
        finally:
            with self.condition:self.dead=True;self.condition.notify_all()
            if not self.closed and self.active is not None:self.active.cancel()

    def bind_deadlines(self,deadlines):
        with self.condition:
            if self.finalization_at is not None:raise PermissionError('client deadlines cannot be rebound')
            self.finalization_at=deadlines.evidence_at
            self.socket.sendall(json.dumps({'op':'deadlines',**{k:getattr(deadlines,k) for k in ('execution_at','worker_at','evidence_at','hard_at')}}).encode()+b'\n')
            while not self.deadline_ack:
                left=deadlines.remaining(deadlines.execution_at)
                if self.dead:raise PermissionError('supervisor deadline binding unavailable')
                self.condition.wait(min(left,1))

    def register(self,request,timeout_ms):
        with self.condition:
            if self.active is not None:raise PermissionError('concurrent worker registration denied')
            self.active=request
            if self.dead:raise PermissionError('supervisor disappeared before payload release')
            self.socket.sendall(json.dumps({'op':'register','pid':request.process.pid}).encode()+b'\n')
            deadline=time.monotonic()+min(timeout_ms/1000,1.0)
            while request.process.pid not in self.acknowledged:
                remaining=deadline-time.monotonic()
                if self.dead or remaining<=0:raise PermissionError('supervisor registration not acknowledged')
                self.condition.wait(remaining)

    def retire(self,request):
        with self.condition:
            if self.active is not request:raise PermissionError('worker registration mismatch')
            self.socket.sendall(json.dumps({'op':'retire','pid':request.process.pid}).encode()+b'\n')
            self.acknowledged.discard(request.process.pid)
            self.active=None

    def close(self):
        self.closed=True
        try:self.socket.sendall(b'{"op":"complete"}\n')
        except OSError:pass
        try:self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:pass
        self.socket.close()
        left=1 if self.finalization_at is None else self.finalization_at-time.monotonic()
        if left<=0:raise FinalityError("supervisor close cutoff exhausted")
        self.monitor.join(timeout=left)
        if self.monitor.is_alive():raise FinalityError("supervisor monitor finality unavailable")
