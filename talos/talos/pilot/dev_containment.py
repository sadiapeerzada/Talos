"""Versioned DEV deployment checks, additional to the original seven-role gate.

No defaults, authority, activation or model launch. Operator-generated probes do
not substitute for genuine independent review of the signed deployment records.
"""
import os,stat
from pathlib import Path
from typing import Literal
from pydantic import Field,model_validator
from talos.corpus.models import Model
from talos.pilot.authority import file_hash

H=r'^[0-9a-f]{64}$'


class ReportReference(Model):
    path:str=Field(min_length=1)
    sha256:str=Field(pattern=H)


class DEVDeployment(Model):
    schema_version:Literal['talos.DEV-mlx-contained-deployment.v1']
    archive_path:str=Field(min_length=1)
    sandbox_profile_path:str=Field(min_length=1)
    sandbox_profile_sha256:str=Field(pattern=H)
    supervisor_implementation_sha256:str=Field(pattern=H)
    cleanup_reserve_ms:int=Field(ge=100,le=60000,strict=True)
    mlx_metal_report:ReportReference

    @model_validator(mode='after')
    def exact_paths(self):
        for value in (self.archive_path,self.sandbox_profile_path,self.mlx_metal_report.path):
            p=Path(value)
            if not p.is_absolute() or '..' in p.parts or str(p.resolve())!=value:
                raise ValueError('canonical absolute non-symlink deployment paths required')
        return self


def deployment_from(gate):
    from talos.pilot.protocol import loads
    path=gate.evidence_paths.get('containment_cancellation')
    if not path:raise PermissionError('signed DEV containment record absent')
    record=loads(Path(path).read_text())
    if 'os_deployment' not in record:raise PermissionError('versioned OS-contained DEV deployment absent; no uncontained fallback')
    return DEVDeployment.model_validate(record['os_deployment']),record


def verify_deployment(plan,scope,gate,python_path,archive_path):
    """Called only after existing seven-role/signature/scope checks succeed."""
    from talos.pilot.protocol import loads
    from talos.pilot.compat_sandbox import build_profile,public_read_roots
    from talos.pilot.compat_ledger import validate_location,verify_journal
    from talos.pilot.mlx_spec import ProposedMLXPilot
    deployment,record=deployment_from(gate)
    if archive_path!=deployment.archive_path:
        raise PermissionError('actual DEV archive differs from signed deployment')
    if deployment.cleanup_reserve_ms>=min(plan.hard_timeout_ms,plan.limits.amounts['elapsed_ms']):
        raise PermissionError('DEV cleanup reserve leaves no model time')
    private=Path(deployment.archive_path)
    st=(private if private.exists() else private.parent).stat()
    if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)&0o077:
        raise PermissionError('DEV evidence must be in an operator-owned private directory')
    if any(private.is_relative_to(Path(p)) for p in public_read_roots(python_path,plan.model.local_snapshot)):
        raise PermissionError('DEV private archive overlaps model-readable assets')
    if deployment.supervisor_implementation_sha256!=file_hash(Path(__file__).with_name('compat_supervisor.py')):
        raise PermissionError('DEV supervisor implementation changed')
    profile=Path(deployment.sandbox_profile_path)
    if file_hash(profile)!=deployment.sandbox_profile_sha256:raise PermissionError('DEV sandbox profile changed')
    budget=loads(Path(gate.evidence_paths['budget_pricing']).read_text())
    ledger=validate_location(budget['ledger_root'],deployment.archive_path,python_path,plan.model.local_snapshot)
    from talos.pilot.exploratory import ExploratoryPlan
    caps=scope.batch_caps.model_dump(mode='json') if type(plan) is ExploratoryPlan else ProposedMLXPilot().model_dump(mode='json')
    events=verify_journal(ledger,budget['ledger_initial_sha256'],plan.model.batch_id,caps)
    if type(plan) is ExploratoryPlan and (len(events)<2 or events[1] != ('MLX_exploratory_schedule',{'schedule':list(scope.schedule)})):
        raise PermissionError('durable exploratory schedule differs')
    references=dict(record['os_control_reports']);references['MLX_Metal']=deployment.mlx_metal_report.model_dump()
    if set(references)!={'network_denial','filesystem_isolation','process_tree_finality','MLX_Metal'}:
        raise PermissionError('complete DEV OS/Metal evidence required')
    files=[gate.registry_path,*gate.approval_paths,*gate.evidence_paths.values(),profile]
    if type(plan) is ExploratoryPlan:
        files.append(gate.run_authorization_path)
        advisory=loads(Path(gate.evidence_paths['ai_advisory_review']).read_text())
        for entry in [*advisory['reports'],advisory['methodology_disagreement']]:files.append(entry['path'])
    for reference in references.values():
        entry=ReportReference.model_validate(reference)
        if file_hash(entry.path)!=entry.sha256:raise PermissionError('DEV OS report changed')
        report=loads(Path(entry.path).read_text())
        raw=report.get('raw_observation_path');raw_sha=report.get('raw_observation_sha256')
        if (report.get('status')!='PASS' or report.get('source_sha256')!=scope.adapter_source_sha256
            or report.get('sandbox_profile_sha256')!=deployment.sandbox_profile_sha256
            or not raw or not raw_sha or file_hash(raw)!=raw_sha):
            raise PermissionError('actual source/profile-bound DEV containment evidence unavailable')
        files.extend((entry.path,raw))
    if any(Path(p).resolve().is_relative_to(private) or Path(p).resolve().is_relative_to(ledger) for p in files):
        raise PermissionError('DEV private evidence or ledger cannot masquerade as approval inputs')
    if profile.read_text()!=build_profile(python_path,plan.model.local_snapshot,files,
            ledger_root=ledger,archive_path=deployment.archive_path):
        raise PermissionError('DEV profile differs from closed capability matrix')
    return deployment
