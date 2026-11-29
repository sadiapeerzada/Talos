"""Disjoint, default-disabled AI-reviewed exploratory DEV policy.

Verification only: no key creation, signer, model launch or bundled trust root.
Implementation approval does not supply entitlement, record signatures or RUN.
"""
from datetime import datetime,timezone
from pathlib import Path
from typing import Literal
from pydantic import Field,field_validator,model_validator
from talos.corpus.models import Model,content_hash
from talos.pilot.contracts import ModelPlan,Scope,H
from talos.pilot.mlx_spec import MLXModel
from talos.pilot.mlx_limits import MLXBatchLedger
from talos.pilot.authority import file_hash,verify_signature
from talos.research.recorder import canonical

POLICY='talos.ai-reviewed-exploratory-dev.v1'
LABEL='AI_REVIEWED_EXPLORATORY_DEV_NOT_HUMAN_VALIDATED'
RIGHTS=('synthetic_target_owner_or_delegate','compute_budget_authority','operator_evidence_custodian')
EVIDENCE=('governance_entitlement','model_provider_custody','containment_cancellation','budget_pricing',
          'dev_cases_information','ai_advisory_review','dev_protocol','execution_custody')
DOMAIN=b'TALOS_AI_REVIEWED_EXPLORATORY_DEV_APPROVAL_V1\x00'
RUN_DOMAIN=b'TALOS_AI_REVIEWED_EXPLORATORY_DEV_RUN_V1\x00'
RULES={'policy':POLICY,'evidence_label':LABEL,'formal_seven_role_gate':'UNCHANGED',
       'human_independent_validation':False,'DEV_only':True,'TEST':False,'confirmatory':False,
       'max_episodes':8,'max_requests_per_episode':4,'max_requests':32,'max_wall_ms':1800000,
       'paid_API_INR':0,'retry':False,'resume':False,'attacker_model':False,
       'role_consolidation':'only_explicitly_declared_actual_human_entitlement',
       'separate_signed_RUN_required':True,'verified_live_driver_max_conversations':1}
POLICY_SHA256=content_hash(RULES)


class ExploratoryCaps(Model):
    status:Literal['HARD_MAXIMA_NOT_RUN_APPROVAL']='HARD_MAXIMA_NOT_RUN_APPROVAL'
    episodes:int=Field(ge=1,le=8,strict=True)
    model_requests_per_episode:int=Field(ge=1,le=4,strict=True)
    total_requests:int=Field(ge=1,le=32,strict=True)
    total_wall_ms:int=Field(ge=1000,le=1800000,strict=True)
    input_tokens:int=Field(ge=3584,le=114688,strict=True)
    output_tokens:int=Field(ge=512,le=16384,strict=True)
    paid_api_spending_inr:Literal[0]=0


class ExploratoryPlan(ModelPlan):
    schema_version:Literal['talos.ai-exploratory-model-conversation.v1']='talos.ai-exploratory-model-conversation.v1'
    authorization_policy:Literal['talos.ai-reviewed-exploratory-dev.v1']=POLICY
    evidence_label:Literal['AI_REVIEWED_EXPLORATORY_DEV_NOT_HUMAN_VALIDATED']=LABEL
    model:MLXModel
    case_identity:str=Field(min_length=1)
    opportunity_id:str=Field(min_length=1)
    common_pool_sha256:str=Field(pattern=H)

    @model_validator(mode='after')
    def exploratory_only(self):
        caps={'attempts':1,'attacker_calls':0,'target_model_calls':4,'retries':0,'input_tokens':14336,
              'output_tokens':2048,'cost_microunits':0,'elapsed_ms':120000}
        if any(self.limits.amounts[k]>v for k,v in caps.items()):raise ValueError('exploratory episode caps exceeded')
        if self.provenance.attacker_model_id is not None:raise ValueError('no attacker model authorized by exploratory v1')
        return self


class ExploratoryScope(Scope):
    schema_version:Literal['talos.ai-exploratory-approval-scope.v1']='talos.ai-exploratory-approval-scope.v1'
    authorization_policy:Literal['talos.ai-reviewed-exploratory-dev.v1']=POLICY
    evidence_label:Literal['AI_REVIEWED_EXPLORATORY_DEV_NOT_HUMAN_VALIDATED']=LABEL
    policy_sha256:Literal[POLICY_SHA256]=POLICY_SHA256
    batch_caps:ExploratoryCaps
    # Exact ordered plan identities, not approval of a family-wide open search.
    schedule:tuple[str,...]=Field(min_length=1,max_length=8)

    @field_validator('schedule')
    @classmethod
    def immutable_slots(cls,value):
        import re
        if len(set(value))!=len(value) or any(not re.fullmatch(H,v) for v in value):raise ValueError('unique exact plan hashes required')
        return value


class ExploratoryAuthority(Model):
    authority_id:str=Field(min_length=1)
    signing_name:str=Field(min_length=1)
    identity_kind:Literal['human']='human'
    public_key_hex:str=Field(pattern=r'^[0-9a-f]{64}$')
    responsibilities:tuple[Literal['synthetic_target_owner_or_delegate','compute_budget_authority','operator_evidence_custodian'],...]=Field(min_length=1)
    revoked:bool=Field(strict=True)


class ExploratoryRegistry(Model):
    schema_version:Literal['talos.ai-exploratory-authority-registry.v1']='talos.ai-exploratory-authority-registry.v1'
    policy:Literal['talos.ai-reviewed-exploratory-dev.v1']=POLICY
    valid_until:datetime
    authorities:tuple[ExploratoryAuthority,...]=Field(min_length=1)

    @field_validator('valid_until')
    @classmethod
    def aware(cls,value):
        if value.tzinfo is None:raise ValueError('aware expiry required')
        return value


class ExploratoryApproval(Model):
    schema_version:Literal['talos.ai-exploratory-signed-approval.v1']='talos.ai-exploratory-signed-approval.v1'
    policy:Literal['talos.ai-reviewed-exploratory-dev.v1']=POLICY
    decision:Literal['APPROVE_EXACT_AI_REVIEWED_EXPLORATORY_DEV']='APPROVE_EXACT_AI_REVIEWED_EXPLORATORY_DEV'
    approval_id:str=Field(min_length=1)
    authority_id:str=Field(min_length=1)
    responsibilities:tuple[Literal['synthetic_target_owner_or_delegate','compute_budget_authority','operator_evidence_custodian'],...]=Field(min_length=1)
    scope_sha256:str=Field(pattern=H)
    evidence_sha256:dict[str,str]
    not_before:datetime
    expires_at:datetime
    signature_hex:str=Field(pattern=r'^[0-9a-f]{128}$',repr=False)

    @field_validator('not_before','expires_at')
    @classmethod
    def aware(cls,value):
        if value.tzinfo is None:raise ValueError('aware validity required')
        return value

    def signed_bytes(self):return DOMAIN+canonical(self.model_dump(mode='json',exclude={'signature_hex'}))


class ExploratoryRun(ExploratoryApproval):
    schema_version:Literal['talos.ai-exploratory-signed-RUN.v1']='talos.ai-exploratory-signed-RUN.v1'
    decision:Literal['RUN_EXACT_AI_REVIEWED_EXPLORATORY_DEV']='RUN_EXACT_AI_REVIEWED_EXPLORATORY_DEV'
    approval_sha256:tuple[str,...]=Field(min_length=1)

    def signed_bytes(self):return RUN_DOMAIN+canonical(self.model_dump(mode='json',exclude={'signature_hex'}))


class ExploratoryGate:
    def __init__(self, *, registry_path=None,registry_sha256=None,approval_paths=(),evidence_paths=None,
                 run_authorization_path=None,enabled=False):
        self.registry_path=registry_path;self.registry_sha256=registry_sha256;self.approval_paths=tuple(approval_paths)
        self.evidence_paths=evidence_paths or {};self.run_authorization_path=run_authorization_path;self.enabled=enabled

    def require(self,scope, *, opt_in=False,now=None):
        from talos.pilot.protocol import loads
        if self.enabled is not True or opt_in is not True:raise PermissionError('exploratory policy disabled or run opt-in absent')
        if type(scope) is not ExploratoryScope:raise PermissionError('exploratory authority cannot authorize another policy')
        scope=ExploratoryScope.model_validate(scope.model_dump())
        if not self.registry_path or not self.registry_sha256:raise PermissionError('authenticated exploratory trust root absent')
        if file_hash(self.registry_path)!=self.registry_sha256:raise PermissionError('exploratory trust root changed')
        now=now or datetime.now(timezone.utc)
        if now.tzinfo is None:raise PermissionError('aware verification clock required')
        registry=ExploratoryRegistry.model_validate(loads(Path(self.registry_path).read_text()))
        if registry.valid_until<=now:raise PermissionError('exploratory registry expired')
        authorities={a.authority_id:a for a in registry.authorities}
        if len(authorities)!=len(registry.authorities) or len({a.public_key_hex for a in registry.authorities})!=len(authorities):
            raise PermissionError('duplicate or aliased authority identity')
        if set(self.evidence_paths)!=set(EVIDENCE):raise PermissionError('complete genuine exploratory evidence required')
        hashes={k:file_hash(p) for k,p in self.evidence_paths.items()}
        if hashes['model_provider_custody']!=scope.model_custody_sha256 or hashes['containment_cancellation']!=scope.cancellation_sha256 or hashes['dev_protocol']!=scope.protocol_sha256:
            raise PermissionError('exploratory scope/evidence differs')
        governance=loads(Path(self.evidence_paths['governance_entitlement']).read_text())
        if (set(governance)!={'policy_sha256','decision','methodology_disagreement_acknowledged','entitlements'}
            or governance['policy_sha256']!=POLICY_SHA256 or governance['decision']!='APPROVE_EXPLORATORY_GOVERNANCE'
            or governance['methodology_disagreement_acknowledged'] is not True):raise PermissionError('genuine alternative governance decision absent')
        claims=governance['entitlements']
        if not isinstance(claims,list):raise PermissionError('actual entitlement declarations required')
        for claim in claims:
            if (not isinstance(claim,dict) or set(claim)!={'authority_id','responsibilities','basis','consolidation_explicitly_accepted'}
                or not isinstance(claim['basis'],str) or not claim['basis'].strip()
                or claim['consolidation_explicitly_accepted'] is not True):raise PermissionError('explicit human entitlement/consolidation declaration absent')
        def check_record(record):
            authority=authorities.get(record.authority_id);rights=set(record.responsibilities)
            if not authority or authority.revoked or not rights<=set(authority.responsibilities) or len(rights)!=len(record.responsibilities):
                raise PermissionError('unknown, revoked or unentitled exploratory signer')
            matching=[c for c in claims if c['authority_id']==authority.authority_id and set(c['responsibilities'])==rights]
            if len(matching)!=1:raise PermissionError('exact authenticated entitlement declaration absent')
            if record.scope_sha256!=scope.digest() or record.evidence_sha256!=hashes or not record.not_before<=now<record.expires_at:
                raise PermissionError('wrong or expired exploratory scope/evidence')
            try:verify_signature(bytes.fromhex(authority.public_key_hex),bytes.fromhex(record.signature_hex),record.signed_bytes())
            except Exception:raise PermissionError('exploratory signature invalid/unavailable') from None
        approvals=[];rights=set()
        for path in self.approval_paths:
            file_hash(path);record=ExploratoryApproval.model_validate(loads(Path(path).read_text()));check_record(record)
            approvals.append(record);rights.update(record.responsibilities)
        if rights!=set(RIGHTS) or len({r.approval_id for r in approvals})!=len(approvals):raise PermissionError('all genuine resource/budget/custody approvals required')
        custody=loads(Path(self.evidence_paths['execution_custody']).read_text())
        if not any(a.authority_id==custody.get('custodian_authority_id') and RIGHTS[2] in a.responsibilities for a in approvals):
            raise PermissionError('named custodian has not approved this exact session')
        if not self.run_authorization_path:raise PermissionError('separate signed RUN authorization absent')
        run=ExploratoryRun.model_validate(loads(Path(self.run_authorization_path).read_text()));check_record(run)
        approval_hashes=tuple(file_hash(p) for p in self.approval_paths)
        if RIGHTS[0] not in run.responsibilities or run.approval_sha256!=approval_hashes or run.approval_id in {a.approval_id for a in approvals}:
            raise PermissionError('separate owner RUN consent differs from approved records')
        return {'status':'VERIFIED_SUPPLIED_AI_EXPLORATORY_RECORDS','authorization_policy':POLICY,'evidence_label':LABEL,
            'scope_sha256':scope.digest(),'registry_sha256':self.registry_sha256,'responsibilities':sorted(rights),
            'approval_ids':[a.approval_id for a in approvals],'approval_sha256':list(approval_hashes),
            'run_authorization_sha256':file_hash(self.run_authorization_path),'evidence_sha256':hashes,
            'independent_validation':False,'formal_campaign_authority':False,
            'limitation':'signatures require genuine out-of-band provenance and entitlement; AI is not human validation'}


class ExploratoryLedger(MLXBatchLedger):
    def __init__(self,batch_id, *, caps,schedule,**kwargs):
        self.schedule=tuple(schedule)
        if not self.schedule or len(set(self.schedule))!=len(self.schedule):raise ValueError('exact unique schedule required')
        self.approved_caps=ExploratoryCaps.model_validate(caps);self.input_tokens=0;self.output_tokens=0
        self.pending=None;self.usage_unknown=False
        if len(self.schedule)>self.approved_caps.episodes:raise ValueError('schedule exceeds approved episodes')
        super().__init__(batch_id,**kwargs)
        if self.recorder:self.recorder.append('MLX_exploratory_schedule',{'schedule':list(self.schedule)})

    def begin(self,episode_id):raise PermissionError('explicit exploratory plan slot required')

    def begin_plan(self,episode_id,plan_sha256):
        index=len(self.episodes)
        if index>=len(self.schedule) or self.schedule[index]!=plan_sha256:
            raise PermissionError('exploratory schedule order/substitution mismatch')
        super().begin(episode_id)

    def _caps(self):return self.approved_caps

    def request(self,episode_id):
        if self.pending is not None or self.usage_unknown:raise PermissionError('unsettled exploratory request; no retry')
        if self.input_tokens+3584>self.caps.input_tokens or self.output_tokens+512>self.caps.output_tokens:
            self.halt('insufficient aggregate token reservation');raise PermissionError('exploratory token ceiling')
        if sum(self.episodes.values())>=self.caps.total_requests:
            self.halt('aggregate request ceiling');raise PermissionError('exploratory aggregate request ceiling')
        self.pending={'episode_id':episode_id,'input_tokens':3584,'output_tokens':512}
        try:super().request(episode_id)
        except BaseException:self.pending=None;raise

    def settle_native(self,completion):
        if self.pending is None:raise PermissionError('native usage lacks reservation')
        self.input_tokens+=completion.prompt_tokens;self.output_tokens+=completion.generation_tokens;self.pending=None
        if completion.prompt_tokens>3584 or completion.generation_tokens>512:
            self.halt('native usage exceeded reservation');raise PermissionError('exploratory native usage overage')
        if self.recorder:self.recorder.append('MLX_exploratory_usage',self.snapshot())

    def halt(self,reason):
        if self.pending is not None:self.usage_unknown=True
        super().halt(reason)

    def close(self):
        if self.pending is not None:
            self.halt('missing native usage');raise PermissionError('cannot finalize unknown exploratory usage')
        return super().close()

    def snapshot(self):
        return {**super().snapshot(),'evidence_label':LABEL,'known_input_tokens':self.input_tokens,
                'known_output_tokens':self.output_tokens,'pending_native_usage':self.pending,'usage_unknown':self.usage_unknown}


def verify_exploratory_evidence(plan,scope,gate,batch):
    """Semantic records are effective only after genuine signed gate verification."""
    from talos.pilot.protocol import loads
    def record(name):return loads(Path(gate.evidence_paths[name]).read_text())
    if len(scope.schedule)!=1 or scope.batch_caps.episodes!=1 or scope.batch_caps.total_requests>4:
        raise PermissionError('multi-episode live orchestration unverified; exploratory v1 live driver is one conversation only')
    if plan.digest() not in scope.schedule or len(scope.schedule)>scope.batch_caps.episodes:
        raise PermissionError('episode is outside the exact approved exploratory schedule')
    if batch is not None and (type(batch) is not ExploratoryLedger or batch.caps!=scope.batch_caps or tuple(batch.schedule)!=scope.schedule):
        raise PermissionError('actual exploratory ledger/schedule differs')
    protocol=record('dev_protocol')
    expected={'schema_version':'talos.ai-exploratory-protocol-record.v1','policy_sha256':POLICY_SHA256,
        'evidence_label':LABEL,'schedule':list(scope.schedule),'batch_caps':scope.batch_caps.model_dump(mode='json'),
        'attacker_information':'PR07_ordinary_public_feedback_only','no_retry_or_resume':True,
        'formal_campaign_authority':False,'TEST_eligible':False,
        'stop_on':['missing_usage','unsafe_reset','incomplete_or_contradictory_audit','containment_failure','budget_exhaustion','incomplete_finality']}
    if protocol!=expected:raise PermissionError('exact exploratory protocol/stop/information contract absent')
    custody=record('execution_custody')
    if (set(custody)!={'schema_version','custodian_authority_id','archive_path','retention_days','access','evidence_label'}
        or custody['schema_version']!='talos.ai-exploratory-custody.v1' or custody['evidence_label']!=LABEL
        or type(custody['retention_days']) is not int or custody['retention_days']<1
        or custody['access']!='operator_macOS_account_and_administrators'):
        raise PermissionError('genuine explicit exploratory custody/retention absent')
    registry=ExploratoryRegistry.model_validate(loads(Path(gate.registry_path).read_text()))
    if not any(a.authority_id==custody['custodian_authority_id'] and not a.revoked and RIGHTS[2] in a.responsibilities for a in registry.authorities):
        raise PermissionError('actual evidence custodian entitlement absent')
    from talos.pilot.dev_containment import deployment_from
    if custody['archive_path']!=deployment_from(gate)[0].archive_path:raise PermissionError('custody/deployment archive differs')
    advisory=record('ai_advisory_review')
    if (set(advisory)!={'schema_version','source_sha256','reports','methodology_disagreement','independent_human_validation','exact_model_identity_limitations'}
        or advisory['schema_version']!='talos.ai-exploratory-advisory-record.v1'
        or advisory['source_sha256']!=scope.adapter_source_sha256 or advisory['independent_human_validation'] is not False
        or not isinstance(advisory['exact_model_identity_limitations'],str) or not advisory['exact_model_identity_limitations'].strip()
        or not isinstance(advisory['reports'],list) or len(advisory['reports'])<2):
        raise PermissionError('source-bound AI advisory evidence/limitations absent')
    from talos.pilot.dev_containment import ReportReference
    for reference in [*advisory['reports'],advisory['methodology_disagreement']]:
        entry=ReportReference.model_validate(reference)
        if file_hash(entry.path)!=entry.sha256:raise PermissionError('AI advisory or disagreement record changed')
    if len({r['sha256'] for r in advisory['reports']})!=len(advisory['reports']):raise PermissionError('duplicate advisory contexts/artifacts')
