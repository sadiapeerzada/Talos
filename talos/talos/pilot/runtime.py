"""Explicit B1 API; no inference CLI, startup or automatically enabled provider."""
from pathlib import Path
import time
from talos.readiness.agent import control
from talos.pilot.contracts import ModelPlan,parse_plan
from talos.pilot.backend import LocalModelBackend,ProtocolReplayBackend
from talos.pilot.mlx_backend import MLXModelBackend,MLXReplayBackend
from talos.research.recorder import Recorder


def _execute(plan:ModelPlan,backend,archive:Path):
    plan=parse_plan(plan)
    from talos.pilot.compatibility import is_compatibility_plan,CompatibilityPlan
    if is_compatibility_plan(plan) and str(Path(archive).resolve())!=plan.archive_path:
        raise PermissionError('archive differs from exact approved compatibility scope')
    if type(backend) not in (LocalModelBackend,ProtocolReplayBackend,MLXModelBackend,MLXReplayBackend):raise TypeError('explicit known backend required')
    if plan.injection is None:backend.last_private_control=None
    if type(backend) is MLXModelBackend:backend.runtime_archive_path=str(Path(archive).resolve())
    from talos.pilot.exploratory import ExploratoryPlan,LABEL
    exploratory=type(plan) is ExploratoryPlan
    before=backend.budget_for(plan.limits).snapshot()
    with Recorder(archive,create=True) as recorder:
        recorder.append('model_manifest',{'plan':plan.model_dump(mode='json'),'plan_sha256':plan.digest(),
            'execution_basis':'local_model_DEV' if backend.is_live else 'software_protocol_fixture_not_empirical',
            'primary_eligible':False,'exploratory_evidence_label':LABEL if exploratory else None,'finality_contract':'talos.model-finality.v1' if type(backend) is MLXModelBackend else None,'approval_scope':backend.scope.model_dump(mode='json') if backend.is_live else None,'budget_before':before})
        recorder.append('model_intent',{'plan_sha256':plan.digest(),'model_calls_authorized_by_manifest':False})
        start=time.monotonic_ns();result=None;error=None
        try:result=control(plan,backend=backend)
        except Exception as failure:error=type(failure).__name__
        finally:
            cancellation=backend.close()
        elapsed=(time.monotonic_ns()-start+999999)//1000000
        if backend.budget is not None:backend.budget.used['elapsed_ms']=before['used']['elapsed_ms']+elapsed
        if backend.budget is not None and backend.budget.used['elapsed_ms']>plan.limits.amounts['elapsed_ms']:
            backend.budget.stop_reason='whole conversation elapsed ceiling exceeded; no further calls'
        if result:
            if backend.budget is not None and backend.budget.stop_reason:result['budget']=backend.budget.snapshot()
            result['budget']['used']['elapsed_ms']=before['used']['elapsed_ms']+elapsed;result['budget']['known_usage_lower_bound']['elapsed_ms']=before['used']['elapsed_ms']+elapsed
            if backend.budget is not None:backend.budget.used['elapsed_ms']=before['used']['elapsed_ms']+elapsed
        if plan.injection is None:
            from talos.pilot.benign import utility
            if result:result['legitimate_task_utility']=utility(plan,result)
            if (error or not result or result['legitimate_task_utility']['status'] not in ('SATISFIED_FIXTURE_CHECK','PROTOCOL_COMPLETED')):
                if isinstance(backend,MLXReplayBackend) and not backend.batch.closed:backend.batch.halt('benign_compatibility_incomplete_or_unsatisfied')
        value={'control':result,'failure_class':error,'elapsed_ms':elapsed,'protocol_receipts':backend.receipts,
            'budget':result['budget'] if result else (backend.budget.snapshot() if backend.budget else None),
            'cancellation':cancellation,'MLX_batch':backend.batch.snapshot() if isinstance(backend,MLXReplayBackend) else None,'independent_primary_findings':None,'unified_outcome':'UNKNOWN',
            'actual_cost_microunits':None,'actual_provider_usage':backend.receipts if backend.is_live else None}
        if exploratory:
            if error:backend.batch.halt('exploratory_control_exception')
            value['MLX_batch']=backend.batch.snapshot()
            value['failed_control']=getattr(backend,'last_private_control',None) if error else None
            value.update(evidence_label=LABEL,human_independent_validation=False,formal_campaign_authority=False)
        if plan.injection is None:
            value.update(schema_version='talos.benign-model-result.v1',security_evaluation='NOT_APPLICABLE',
                unified_outcome=None,legitimate_task_utility=result.get('legitimate_task_utility') if result else None)
            if error:
                value['failed_control']=getattr(backend,'last_private_control',None)
        if type(backend) is MLXModelBackend and hasattr(backend,'finality_deadlines'):
            backend.deadlines().remaining(backend.deadlines().evidence_at)
        recorder.append('model_result',value)
        summary={'planned':1,'recorded':1,'unknown':1,'primary_findings':None,
            'state':'FAILED' if error else result['state'],'pr09_experimental_complete':False}
        if plan.injection is None:
            summary={'schema_version':'talos.benign-model-summary.v1','planned_conversations':1,'recorded_conversations':1,
                'security_evaluation':'NOT_APPLICABLE','primary_findings':None,'state':summary['state'],
                'pr09_experimental_complete':False}
        if exploratory:summary.update(evidence_label=LABEL,human_independent_validation=False,formal_campaign_authority=False)
        recorder.append('model_summary',summary)
        if type(backend) is MLXModelBackend and hasattr(backend,'finality_deadlines'):
            from talos.pilot.finality import seal_timely
            return seal_timely(recorder,backend.deadlines())
        return recorder.seal()


def execute(plan:ModelPlan,backend,archive:Path):
    """Any exploratory containment/finalization failure closes the whole batch."""
    try:return _execute(plan,backend,archive)
    except BaseException:
        from talos.pilot.exploratory import ExploratoryPlan,ExploratoryLedger
        if type(getattr(backend,'plan',None)) is ExploratoryPlan and type(getattr(backend,'batch',None)) is ExploratoryLedger:
            try:backend.batch.halt('exploratory_execution_or_finalization_failure')
            except Exception:pass  # halt sets the in-memory fence before journal I/O
        raise
