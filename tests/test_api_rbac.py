import api, auth, db, integration
from fastapi.testclient import TestClient

def _login(client,username,password):
    response=client.post('/auth/login',json={'username':username,'password':password})
    assert response.status_code==200, response.text
    return response.json()['token']

def _change_password(client,token,old,new):
    response=client.post('/auth/change-password',headers={'Authorization':f'Bearer {token}'},json={'old_password':old,'new_password':new})
    assert response.status_code==200,response.text

def test_api_enforces_viewer_read_only(tmp_path,monkeypatch):
    path=tmp_path/'api.db'
    monkeypatch.setattr(db,'DB_PATH',path)
    monkeypatch.setattr(auth,'DB_PATH',path)
    monkeypatch.setattr(integration,'DB_PATH',path)
    with TestClient(api.app) as client:
        auth.create_initial_admin('owner','Initial-Strong-Password-1!')
        token=_login(client,'owner','Initial-Strong-Password-1!')
        _change_password(client,token,'Initial-Strong-Password-1!','Changed-Strong-Password-2!')
        admin=_login(client,'owner','Changed-Strong-Password-2!')
        response=client.post('/auth/users',headers={'Authorization':f'Bearer {admin}'},json={'username':'reader','password':'Temporary-Strong-Password-3!','role':'Viewer'})
        assert response.status_code==200,response.text
        viewer=_login(client,'reader','Temporary-Strong-Password-3!')
        _change_password(client,viewer,'Temporary-Strong-Password-3!','Reader-Strong-Password-4!')
        viewer=_login(client,'reader','Reader-Strong-Password-4!')
        headers={'Authorization':f'Bearer {viewer}'}
        assert client.get('/memories',headers=headers).status_code==200
        denied=client.post('/memories',headers=headers,json={'content':'hello','source':'user','confidence':.7})
        assert denied.status_code==403
