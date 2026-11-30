import ast
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient


def test_health_endpoint():
    source = Path("vapt_api.py").read_text()
    tree = ast.parse(source)

    root = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "root"
    )

    app = FastAPI()
    namespace = {"app": app}
    module = ast.Module(body=[root], type_ignores=[])
    exec(compile(module, "vapt_api.py", "exec"), namespace)

    client = TestClient(app)
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["status"] == "online"
