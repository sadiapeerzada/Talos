"""Hard-kill a single owned request process. No model is launched on import."""
import hashlib,json,os,selectors,signal,subprocess,tempfile,threading,time
from pathlib import Path
from talos.pilot.finality import ChildLease,FinalityError


def offline_environment():
    return {'LANG':'C.UTF-8','PYTHONHASHSEED':'0','HF_HUB_OFFLINE':'1','TRANSFORMERS_OFFLINE':'1',
        'HF_DATASETS_OFFLINE':'1','HF_HUB_DISABLE_TELEMETRY':'1','LANGSMITH_TRACING':'false','OTEL_SDK_DISABLED':'true'}


class RequestCancelled(TimeoutError):
    def __init__(self,pid,reaped):
        super().__init__('owned MLX request timed out/cancelled; usage/finality incomplete')
        self.pid=pid;self.reaped=reaped


class OwnedRequest:
    def __init__(self):self.process=None;self.cancelled=False;self.lock=threading.RLock();self.diagnostics=None

    def cancel(self):
        with self.lock:
            self.cancelled=True
            if getattr(self,'lease',None) is not None:
                self.lease.terminate(group=not self.supervised,deadline=self.cleanup_deadline)

    def run(self,command,payload,timeout_ms, *, sandbox_profile=None,supervisor=None,cleanup_deadline=None,execution_deadline=None):
        started=time.monotonic()
        self.supervised=supervisor is not None
        cleanup_deadline=started+timeout_ms/1000+1 if cleanup_deadline is None else cleanup_deadline
        self.cleanup_deadline=cleanup_deadline
        deadline=min(started+timeout_ms/1000,float("inf") if execution_deadline is None else execution_deadline)
        if cleanup_deadline<=deadline:raise FinalityError("cleanup reserve unavailable")
        if time.monotonic()>=deadline:raise FinalityError("execution cutoff exhausted before spawn")
        if self.cancelled or self.process is not None:raise PermissionError('owned request cannot be reused')
        encoded=json.dumps(payload,allow_nan=False).encode()
        if len(encoded)>1000000:raise ValueError('owned request payload exceeds worker input ceiling')
        with tempfile.TemporaryDirectory(prefix='talos-mlx-request-') as directory:
            env=offline_environment();env['TMPDIR']=directory
            if sandbox_profile is not None:
                import platform
                if platform.system()!='Darwin' or not Path('/usr/bin/sandbox-exec').is_file():raise PermissionError('reviewed macOS containment launcher unavailable')
                profile=Path(sandbox_profile)
                if profile.is_symlink() or not profile.is_file():raise PermissionError('real regular containment profile required')
                command=['/usr/bin/sandbox-exec','-D','SCRATCH='+str(Path(directory).resolve()),'-f',str(profile.resolve()),*command]
            input_path=Path(directory)/'request.json';input_path.write_bytes(encoded)
            with input_path.open('rb') as input_stream,self.lock:
                if time.monotonic()>=deadline:raise FinalityError("execution cutoff exhausted before spawn")
                if self.cancelled:raise PermissionError('cancelled before request spawn')
                self.process=subprocess.Popen(command,stdin=subprocess.PIPE if supervisor else input_stream,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    start_new_session=not self.supervised,process_group=os.getpgrp() if self.supervised else None,env=env,cwd=directory,close_fds=True)
                self.lease=ChildLease(self.process,group_leader=not self.supervised)
            streams={};timeout_failure=None
            try:
                if supervisor:
                    # The real worker reads its complete stdin before model loading.
                    # It cannot receive payload until the parent supervisor owns it.
                    if time.monotonic()>=deadline:raise FinalityError("cutoff before payload registration")
                    supervisor.register(self,max(1,int((deadline-time.monotonic())*1000)))
                    os.set_blocking(self.process.stdin.fileno(),False);pending=memoryview(encoded)
                    with selectors.DefaultSelector() as writer:
                        writer.register(self.process.stdin,selectors.EVENT_WRITE)
                        while pending:
                            remaining=deadline-time.monotonic()
                            if remaining<=0 or self.cancelled:raise subprocess.TimeoutExpired(command,timeout_ms/1000)
                            if writer.select(min(remaining,0.05)):
                                try:pending=pending[os.write(self.process.stdin.fileno(),pending):]
                                except BlockingIOError:pass
                    self.process.stdin.close()
                # Drain both streams incrementally. communicate() buffered unlimited
                # stderr/stdout until timeout; each stream is now capped at 2 MB.
                with selectors.DefaultSelector() as selector:
                    for name,stream in (('stdout',self.process.stdout),('stderr',self.process.stderr)):
                        selector.register(stream,selectors.EVENT_READ,name);streams[name]=bytearray()
                    while selector.get_map():
                        remaining=deadline-time.monotonic()
                        if remaining<=0 or self.cancelled:raise subprocess.TimeoutExpired(command,timeout_ms/1000)
                        for key,_ in selector.select(min(remaining,0.05)):
                            chunk=os.read(key.fileobj.fileno(),65536)
                            if not chunk:selector.unregister(key.fileobj);continue
                            if len(streams[key.data])+len(chunk)>2000000:raise ValueError('isolated MLX worker stream ceiling exceeded')
                            streams[key.data].extend(chunk)
                self.lease.wait_exit(deadline)
                status=self.lease.observe().si_status
                if self.cancelled:raise RequestCancelled(self.process.pid,self.lease.reaped)
                if status:raise ValueError('isolated MLX worker failed; no retry')
                return json.loads(streams['stdout'].decode('utf-8'))
            except subprocess.TimeoutExpired:
                self.cancel();timeout_failure=RequestCancelled(self.process.pid,False)
                raise timeout_failure from None
            except BaseException:
                self.cancel()
                raise
            finally:
                try:
                    # Signal only while the direct child is unreaped: its numeric
                    # identity cannot be recycled underneath the ownership lease.
                    self.lease.terminate(group=not self.supervised,deadline=self.cleanup_deadline)
                    if not self.supervised:self.lease.verify_group_empty(cleanup_deadline)
                    self.lease.reap(cleanup_deadline)
                    if timeout_failure is not None:timeout_failure.reaped=True
                    if supervisor is not None and hasattr(supervisor,'retire'):
                        supervisor.retire(self)
                finally:
                    self.diagnostics={name:{'bytes_retained':len(value),'sha256':hashlib.sha256(value).hexdigest()} for name,value in streams.items()}
                    self.diagnostics['stderr_text']=bytes(streams.get('stderr',b'')).decode('utf-8',errors='replace')
                    for stream in (self.process.stdout,self.process.stderr):stream.close()
                    if self.process.stdin is not None and not self.process.stdin.closed:self.process.stdin.close()
