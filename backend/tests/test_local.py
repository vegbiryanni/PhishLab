from fastapi.testclient import TestClient
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route


def test_local_shell_headers_and_api_separation(tmp_path):
    from local import local_app

    (tmp_path / "index.html").write_text("shell")
    (tmp_path / "private.db").write_text("private")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "app.js").write_text("ok")
    api = Starlette(routes=[Route("/api/check", lambda request: PlainTextResponse("api"))])
    with TestClient(local_app(api, tmp_path), base_url="http://localhost") as client:
        shell = client.get("/investigations/123")
        assert shell.text == "shell"
        assert "frame-ancestors 'none'" in shell.headers["content-security-policy"]
        assert shell.headers["cache-control"] == "no-store"
        assert client.get("/assets/app.js").text == "ok"
        assert client.get("/assets/missing.js").status_code == 404
        assert client.get("/private.db").status_code == 404
        assert client.get("/api/check").text == "api"
        assert client.get("/api/missing").status_code == 404
        assert client.get("/", headers={"host": "untrusted.example"}).status_code == 400
