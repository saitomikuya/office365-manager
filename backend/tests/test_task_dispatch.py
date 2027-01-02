"""Exercise the actual HTTP admission boundary against a closed directory."""
import asyncio
import json
import re
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from app.db.database import db_session
from app.db.models import BatchTask, BatchTaskItem
from app.services.graph_client import graph_client
from app.services.graph_gate import GraphGate
from app.services.task_engine import task_engine


@pytest.fixture()
def directory(auth_client, create_sample_org, monkeypatch):
    people = {f'm{i}@team.example': dict(id=f'uid-{i}', userPrincipalName=f'm{i}@team.example',
              displayName=f'Member {i}', accountEnabled=True, usageLocation='CA') for i in range(140)}
    d = SimpleNamespace(people=people, writes=[], reads=[], tokens=0, delay=0, response=204,
                        hold=threading.Event(), entered=threading.Event(), retry='90', token_delay=0)
    d.hold.set()

    async def transport(req):
        if req.url.path.endswith('/token'):
            d.tokens += 1
            await asyncio.sleep(d.token_delay)
            return httpx.Response(200, json={'access_token': 'fixture', 'expires_in': 3600})
        path = req.url.path.split('/v1.0')[-1]
        if req.method == 'GET':
            d.reads.append(path)
            if path == '/organization':
                await asyncio.sleep(.05)
                return httpx.Response(200, json={'value':[{'countryLetterCode':'CA'}]})
            if path == '/users':
                requested = set(re.findall("'([^']+)'", req.url.params.get('$filter', '')))
                rows = [p for k, p in people.items() if k in requested or p['id'] in requested]
                return httpx.Response(200, json={'value': rows})
            if path.startswith('/users/'):
                person = next((v for k,v in people.items() if path[7:] in (k,v['id'])), None)
                return httpx.Response(200, json=person) if person else httpx.Response(404)
            return httpx.Response(200, json={'value': []})
        d.writes.append((req.method, path))
        d.entered.set()
        while not d.hold.is_set():
            await asyncio.sleep(.005)
        await asyncio.sleep(d.delay)
        if d.response == 'timeout':
            raise httpx.ReadTimeout('injected timeout', request=req)
        if d.response == 429:
            return httpx.Response(429, headers={'Retry-After': d.retry})
        return httpx.Response(d.response)

    mock = httpx.AsyncClient(transport=httpx.MockTransport(transport))
    monkeypatch.setattr(graph_client, '_http', mock)
    monkeypatch.setattr(graph_client, 'gate', GraphGate())
    monkeypatch.setattr(graph_client, '_tenant_cooldown_until', {})
    d.org = create_sample_org()['id']
    d.api = auth_client
    d.job = lambda n=30, concurrency=8, auto=True, kind='batch_status', **settings: d.api.post('/api/tasks', json={
        'org_id':d.org, 'task_type':kind, 'name':'fixture', 'auto_start':auto, 'concurrency':concurrency,
        'upn_text':'\n'.join(list(people)[:n]), 'config':{'account_enabled':False, **settings},
    })
    yield d
    d.hold.set()
    asyncio.run(mock.aclose())


def settled(d, tid):
    for _ in range(800):
        if not task_engine.is_running(tid):
            return d.api.get(f'/api/tasks/{tid}').json()
        time.sleep(.01)
    pytest.fail('worker did not drain')


@pytest.mark.parametrize('concurrency', [1, 8, 20])
@pytest.mark.parametrize('action', ['cancel', 'pause'])
def test_stop_at_the_transport_not_at_worker_start(directory, action, concurrency):
    d = directory
    d.hold.clear()
    try:
        tid = d.job(concurrency=concurrency).json()['id']
        assert d.entered.wait(3)
        url = f'/api/tasks/{tid}'
        assert d.api.post(f'{url}/{action}').is_success
        immediate = d.api.get(url).json()
        assert immediate['status'] in ('pausing', 'stopping')
        assert immediate['in_flight'] == 1 and immediate['skipped_count'] == 0
        assert d.api.delete(url).status_code == 409
    finally:
        d.hold.set()
    result = settled(d, tid)
    assert len(d.writes) == 1
    assert result['success_count'] == 1 and result['unprocessed_count'] == 29
    assert result['skipped_count'] == (29 if action == 'cancel' else 0)
    if action == 'pause':
        assert d.api.post(f'{url}/resume').is_success
        assert settled(d, tid)['success_count'] == 30
        assert len(set(d.writes)) == len(d.writes) == 30


@pytest.mark.parametrize("cancel", [False, True])
@pytest.mark.parametrize("concurrency", [1, 8, 20])
def test_pause_between_disable_and_revoke(directory, cancel, concurrency):
    d = directory
    d.hold.clear()
    try:
        tid = d.job(1, concurrency=concurrency, revoke_sessions=True).json()['id']
        assert d.entered.wait(3)
        assert d.api.post(f'/api/tasks/{tid}/pause').is_success
        assert d.api.post(f'/api/tasks/{tid}/pause').is_success
    finally:
        d.hold.set()
    assert settled(d, tid)['status'] == 'paused'
    assert d.writes == [('PATCH', '/users/uid-0')]
    if cancel:
        assert d.api.post(f'/api/tasks/{tid}/cancel').is_success
        result = settled(d, tid)
        assert result['confirmed_fail_count'] == 1 and not result['unprocessed_count']
        assert "会话未撤销" in result['recent_items'][0]['message']
        assert d.api.post(f'/api/tasks/{tid}/retry-failed').is_success
    else:
        assert d.api.post(f'/api/tasks/{tid}/resume').is_success
    assert settled(d, tid)['success_count'] == 1
    assert d.writes == [('PATCH','/users/uid-0'), ('POST','/users/uid-0/revokeSignInSessions')]


@pytest.mark.parametrize('kind', ['batch_reset_password', 'batch_license', 'batch_status'])
def test_login_reuse_does_not_retarget_saved_task(directory, kind):
    d = directory
    tid = d.job(2, auto=False, kind=kind, add_sku_ids=['sku']).json()['id']
    d.people['m0@team.example']['id'] = 'new-hire'
    assert d.api.post(f'/api/tasks/{tid}/start').is_success
    result = settled(d, tid)
    assert result['confirmed_fail_count'] == result['success_count'] == 1
    assert len(d.writes) == 1 and d.writes[0][1].startswith('/users/uid-1')
    assert d.api.post(f'/api/tasks/{tid}/retry-failed').is_success
    assert settled(d, tid)['confirmed_fail_count'] == 1 and len(d.writes) == 1


def test_legacy_unbound_cannot_silently_start(directory):
    d = directory
    tid = d.job(1, auto=False).json()['id']
    with db_session() as db:
        db.query(BatchTaskItem).filter_by(task_id=tid).one().extra_json = '{}'
        db.get(BatchTask, tid).config_json = '{"account_enabled":false}'
    assert d.api.post(f'/api/tasks/{tid}/start').status_code == 400
    assert not d.writes


def test_long_cooldown_preserves_queue_and_neighbor(directory, create_sample_org):
    d = directory
    d.response = 429
    tid = d.job(60).json()['id']
    result = settled(d, tid)
    assert len(d.writes) == 1 and result['status'] == 'paused'
    assert result['fail_count'] == result['processed_count'] == 0
    assert result['unprocessed_count'] == 60 and result['retry_after'] >= 85
    assert d.api.post(f'/api/tasks/{tid}/resume').status_code in (400,429)
    r = d.api.get(f'/api/orgs/{d.org}/users')
    assert r.status_code == 429 and int(r.headers['Retry-After']) >= 85
    org2 = create_sample_org(name='neighbor')['id']
    assert d.api.get(f'/api/orgs/{org2}/users').is_success
    assert len(d.writes) == 1
    assert d.api.post(f'/api/tasks/{tid}/cancel').is_success


def test_unknown_write_kept_until_audited_resolution(directory):
    d = directory
    d.response = 'timeout'
    tid = d.job(1, kind='batch_reset_password').json()['id']
    url = f'/api/tasks/{tid}'
    result = settled(d, tid)
    assert result['pending_review'] == 1 and result['confirmed_fail_count'] == 0
    assert d.api.delete(url).status_code == 409
    assert d.api.delete(f'/api/orgs/{d.org}').status_code == 409
    assert d.api.post(url+'/retry-failed').status_code == 400
    item = result['recent_items'][0]
    path = f"{url}/items/{item['id']}"
    assert '密码' in d.api.get(path+'/check').json()['message']
    assert d.api.post(path+'/resolve', json={'outcome':'applied','note':'test'}).status_code == 409
    assert d.api.post(path+'/resolve', json={'outcome':'closed','note':'已通过其他途径处理'}).is_success
    assert not d.api.get(url).json()['pending_review']
    assert d.api.post(url+'/retry-failed').status_code == 400
    assert len(d.writes) == 1 and d.api.delete(url).is_success


def test_bound_preview_recheck_and_missing_guard(directory):
    d = directory
    name = next(iter(d.people))
    payload = {'org_id': d.org, 'upn_text': name}
    for mode in ('preview-targets', 'preview-delete'):
        res = d.api.post('/api/tasks/' + mode, json=dict(payload, expected_ids={name: 'old-id'}))
        assert res.status_code == 409
    snap = d.api.post('/api/tasks/preview-delete', json=payload).json()
    assert '/users/' + name in d.reads and '/users' not in d.reads
    task = d.api.post('/api/tasks', json=dict(payload, name='deletion', task_type='batch_delete',
                      review_token=snap['review_token'])).json()
    tid = task['id']
    path = f'/api/tasks/{tid}'
    with db_session() as db:
        row = db.get(BatchTask, tid)
        row.config_json = json.dumps(dict(json.loads(row.config_json), _reviewed_at=1))
    assert d.api.post(path + '/start').status_code == 400
    assert d.api.get(path).json()['needs_recheck']
    token = d.api.post(path + '/recheck', json={}).json()['review_token']
    assert d.api.post(path + '/recheck', json={'review_token': token}).is_success
    assert d.api.post(path + '/recheck', json={'review_token': token}).status_code == 409
    assert not d.writes and d.api.post(path + '/start').is_success
    assert settled(d, tid)['success_count'] == 1
    assert d.writes == [('DELETE', '/users/uid-0')]


def test_restart_with_inflight_and_many_holds(directory):
    from app.db.init_db import init_db

    d = directory
    tid = d.job(121, auto=False).json()['id']
    with db_session() as db:
        db.get(BatchTask, tid).status = 'running'
        for row in db.query(BatchTaskItem).filter_by(task_id=tid):
            row.extra_json = json.dumps(dict(json.loads(row.extra_json), in_flight=True))
    init_db()
    init_db()
    url = f'/api/tasks/{tid}'
    first = d.api.get(url + '?item_status=review').json()
    second = d.api.get(url + '?item_status=review&item_page=2').json()
    assert first['status'] == 'completed' and first['status_label'] == '待核实'
    assert first['pending_review'] == 121 and first['item_pages'] == 2
    assert len({item['id'] for item in first['recent_items'] + second['recent_items']}) == 121
    assert d.api.delete(url).status_code == 409
    assert d.api.get('/api/dashboard').json()['task_stats']['pending_review'] == 121
    assert not d.writes


def test_throttle_is_durable_and_recheck_never_replays(directory):
    from app.services.graph_client import GraphClient
    from app.services.org_service import get_org_credentials

    d = directory
    d.response = 429
    tid = d.job(1).json()['id']
    assert settled(d, tid)['retry_after'] >= 85
    creds, _ = get_org_credentials(d.org)
    new = GraphClient()
    new.restore_cooldowns()
    assert new.cooldown(creds) >= 85
    assert d.api.post(f'/api/tasks/{tid}/cancel').is_success
    assert len(d.writes) == 1


def test_unknown_status_checked_then_manual_no_automatic_replay(directory):
    d = directory
    d.response = 'timeout'
    tid = d.job(1).json()['id']
    url = f'/api/tasks/{tid}'
    item = settled(d, tid)['recent_items'][0]
    path = f"{url}/items/{item['id']}"
    assert d.api.get(path+'/check').json()['can_retry']
    decision = {'outcome':'not_applied', 'note':'目录审计确认操作未生效'}
    assert d.api.post(path+'/resolve', json=decision).is_success
    assert d.api.post(path+'/resolve', json=decision).status_code == 409
    assert d.api.get(url).json()['confirmed_fail_count'] == 1
    assert len(d.writes) == 1
    d.response = 204
    assert d.api.post(url+'/retry-failed').is_success
    assert settled(d, tid)['success_count'] == 1
    assert len(d.writes) == 2


@pytest.mark.parametrize('phase', ['token', 'backoff'])
@pytest.mark.parametrize("concurrency", [1, 8, 20])
def test_stop_during_wait(directory, phase, concurrency):
    d = directory
    tid = d.job(30, concurrency=concurrency, auto=False).json()['id']
    if phase == 'token':
        graph_client.invalidate_org_token(d.org)
        d.token_delay = .3
    else:
        d.response, d.retry = 429, '0.3'
    url = f'/api/tasks/{tid}'
    assert d.api.post(url+'/start').is_success
    for _ in range(100):
        if d.tokens == 2 or d.writes:
            break
        time.sleep(.005)
    count = len(d.writes)
    assert d.api.post(url+'/cancel').is_success
    result = settled(d, tid)
    assert len(d.writes) == count == (1 if phase == 'backoff' else 0)
    assert result['unprocessed_count'] == 30 and not result['pending_review']


def test_incomplete_license_outcome_blocks_retry(directory):
    d = directory
    d.response = "timeout"
    tid = d.job(1, kind="batch_license", add_sku_ids=["a", "b"]).json()["id"]
    item = settled(d, tid)["recent_items"][0]
    path = f"/api/tasks/{tid}/items/{item['id']}"
    states = []
    d.people["m0@team.example"]["licenseAssignmentStates"] = states
    assert d.api.get(path + "/check").json()["can_retry"]
    states.append({"skuId":"a","assignedByGroup":None,"state":"Active"})
    check = d.api.get(path + "/check").json()
    assert not check["can_retry"] and not check["can_apply"]
    assert d.api.post(path + "/resolve", json={"outcome":"not_applied","note":"再次核实"}).status_code == 409
    states.append({"skuId":"b","assignedByGroup":None,"state":"Active"})
    assert d.api.get(path + "/check").json()["can_apply"]
    assert len(d.writes) == 1


def test_country_read_coalesces_with_concurrent_license_workers(directory):
    d = directory
    for row in d.people.values():
        row["usageLocation"] = None
    tid = d.job(8, kind="batch_license", add_sku_ids=["sku"]).json()["id"]
    assert settled(d, tid)["success_count"] == 8
    assert d.reads.count("/organization") == 1
    assert len(d.writes) == 16


def test_preview_reuses_reviewed_ids_only_for_the_same_list(directory):
    d = directory
    path = '/api/tasks/preview-targets'
    args = {'org_id': d.org, 'upn_text': 'm1@team.example'}
    stale = {**args, 'expected_ids': {'M1@team.example': 'previous-employee'}}
    assert d.api.post(path, json=stale).status_code == 409
    result = d.api.post(path, json={**args, 'expected_ids': {'m1@team.example': 'uid-1'}})
    assert result.is_success and result.json()['sample'][0]['id'] == 'uid-1'
    args.update(task_type='batch_status', name='bound', auto_start=False,
                config={'account_enabled': False}, review_token=result.json()['review_token'])
    assert d.api.post('/api/tasks', json={**args, 'upn_text':'m2@team.example'}).status_code == 409
    d.people['m1@team.example']['id'] = 'other'
    saved = d.api.post('/api/tasks', json=args)
    assert saved.is_success
    assert d.api.post('/api/tasks', json=args).status_code == 409
    tid = saved.json()['id']
    assert d.api.post(f'/api/tasks/{tid}/start').is_success
    assert settled(d, tid)['confirmed_fail_count'] == 1 and not d.writes
