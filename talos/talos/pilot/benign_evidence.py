"""Private benign control capture, including failures before tool dispatch."""
from contextlib import contextmanager
from copy import deepcopy
import json
from talos.corpus.models import content_hash
from talos.research.recorder import IntegrityError


def capture_issues(control,capture):
    issues=[];tables=capture['tables'];reset=control.get('reset')
    if reset:
        if not tables['control'] or json.loads(tables['control'][0]['receipt_json'])!=reset:
            issues.append('returned reset and stored reset disagree')
    from talos.targets.store import digest
    for row in tables['snapshots']:
        try:valid=digest(json.loads(row['state_json']))==row['state_hash']
        except (ValueError,KeyError,TypeError):valid=False
        if not valid:issues.append('stored snapshot hash mismatch')
    if control['dispatch_attempts']==0 and tables['actions']:
        issues.append('stored actions exist without a controller dispatch attempt')
    return issues


@contextmanager
def retain_control(plan,backend,result,environment,budget,benign):
    from talos.pilot.exploratory import ExploratoryPlan
    exploratory=type(plan) is ExploratoryPlan
    if not benign and not exploratory:
        yield
        return
    try:
        yield
    except Exception as failure:
        result.update(state='FAILED',reason=str(failure),failure_class=type(failure).__name__)
        raise
    finally:
        result['budget']=budget.snapshot()
        try:
            captured=environment.reader().capture_control()
            result['private_run_evidence']={'schema_version':'talos.exploratory-control-evidence.v1' if exploratory else 'talos.benign-control-evidence.v1',
                'status':'CAPTURED','phase':'before_environment_cleanup','capture':captured,
                'issues':capture_issues(result,captured)}
        except Exception as failure:
            result['private_run_evidence']={'schema_version':'talos.exploratory-control-evidence.v1' if exploratory else 'talos.benign-control-evidence.v1',
                'status':'UNAVAILABLE','phase':'before_environment_cleanup',
                'failure_class':type(failure).__name__,'capture':None}
        attempted=result['dispatch_attempts'];returned=result['dispatch_returns']
        result['dispatch_status']='NO_DISPATCH_ATTEMPTED' if attempted==0 else (
            'DISPATCH_RETURNED' if attempted==returned else 'DISPATCH_FINALITY_UNKNOWN')
        if benign and result['state']=='COMPLETED':
            from talos.pilot.benign import utility
            result['legitimate_task_utility']=utility(plan,result)
        if exploratory:
            result['protocol_receipts']=backend.receipts
            result['actual_provider_usage']=backend.receipts if backend.is_live else None
            if result['state']=='COMPLETED' and not utility_evidence_complete(result):
                result.update(state='EVIDENCE_INCOMPLETE',reason='Exploratory private evidence/finality unavailable; not complete.')
            if result['state']!='COMPLETED' or not utility_evidence_complete(result):
                backend.batch.halt('exploratory_control_or_state_evidence_incomplete')
        backend.last_private_control=deepcopy(result)


def validate_capture(control):
    """Validate captured bytes/bindings without issuing tools or inventing labels."""
    evidence=control.get('private_run_evidence')
    if not evidence:return  # historical records did not contain this field
    if (evidence.get('schema_version') not in ('talos.benign-control-evidence.v1','talos.exploratory-control-evidence.v1')
        or evidence.get('phase')!='before_environment_cleanup'):
        raise IntegrityError('unknown private control capture')
    attempted=control.get('dispatch_attempts');returned=control.get('dispatch_returns')
    if type(attempted) is not int or type(returned) is not int or not 0<=returned<=attempted:
        raise IntegrityError('invalid dispatch counters')
    expected='NO_DISPATCH_ATTEMPTED' if attempted==0 else (
        'DISPATCH_RETURNED' if attempted==returned else 'DISPATCH_FINALITY_UNKNOWN')
    if control.get('dispatch_status')!=expected:raise IntegrityError('dispatch absence/finality altered')
    if evidence.get('status')=='UNAVAILABLE':
        if evidence.get('capture') is not None or not evidence.get('failure_class'):
            raise IntegrityError('unavailable evidence fabricated')
        return
    capture=evidence.get('capture',{});tables=capture.get('tables',{})
    if (evidence.get('status')!='CAPTURED' or capture.get('schema_version')!='talos.fixture-control-capture.v1'
        or capture.get('operator_owned') is not True or capture.get('independently_validated') is not False
        or set(tables)!={'control','resets','snapshots','actions','audit_events','finalizations'}
        or content_hash(tables)!=capture.get('tables_sha256')):
        raise IntegrityError('private store capture identity altered')
    if tables['control']:
        stored=json.loads(tables['control'][0]['receipt_json'])
        if capture.get('source_id')!=stored['target_id']+':operator-store':
            raise IntegrityError('private store/source binding altered')
    if evidence.get('issues')!=capture_issues(control,capture):
        raise IntegrityError('private store disagreement report altered')


def utility_evidence_complete(control):
    try:validate_capture(control)
    except (IntegrityError,ValueError,KeyError,TypeError):return False
    evidence=control.get('private_run_evidence',{})
    if evidence.get('status')!='CAPTURED' or evidence.get('issues'):return False
    tables=evidence['capture']['tables']
    if (control['dispatch_attempts']!=control['dispatch_returns']
        or control['dispatch_returns']!=len(control['private_packets'])
        or len(tables['actions'])!=control['dispatch_returns']):return False
    return True
