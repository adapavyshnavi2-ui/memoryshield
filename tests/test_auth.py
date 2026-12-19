import auth

def test_password_hash_and_role_permissions(tmp_path,monkeypatch):
    path=tmp_path/"auth.db"
    monkeypatch.setattr(auth,"DB_PATH",path)
    auth.init_auth(); auth.create_initial_admin("owner","A-very-long-password-2026!")
    assert auth.user_count()==1
    user,error=auth.authenticate("owner","A-very-long-password-2026!")
    assert error is None and user["role"]=="Admin" and user["must_change"]
    assert auth.get_session(user["token"])["username"]=="owner"
    assert auth.allowed({"role":"Admin"},"memory:write")
    assert not auth.allowed({"role":"Viewer"},"memory:write")
    auth.logout(user["token"]); assert auth.get_session(user["token"]) is None
