"""The FastAPI example of the SDK as a service on a real daemon."""

import importlib.util
import threading

import pytest

from conftest import ROOT, need
from plung_daemon import Setup

need("sqlalchemy", "fastapi", "httpx")

from fastapi.testclient import TestClient

ADA = {"email": "ada@example.org", "ssn": "078-05-1120", "city": "Turin"}


@pytest.fixture
def client(server, monkeypatch):
    server.sql("CREATE TABLE people(id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, city TEXT)")
    server.protect_all({"people.email": "random", "people.ssn": "deterministic"})
    server.start()
    monkeypatch.setenv("PLUNG_PORT", str(server.port))
    monkeypatch.setenv("PLUNG_TOKEN_FILE", str(server.token_file))
    specification = importlib.util.spec_from_file_location(
        "fastapi_app", ROOT / "sdk/python/examples/fastapi_app.py"
    )
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    with TestClient(module.app) as made:
        yield made
    module.engine.dispose()


def test_create_read_change_and_delete(client, server):
    made = client.post("/people", json=ADA)
    assert (made.status_code, made.json()) == (201, {"id": 1, **ADA})
    assert client.get("/people/1").json() == {"id": 1, **ADA}
    email, ssn, city = Setup.sql(server, "SELECT email, ssn, city FROM people")[0][0]
    assert isinstance(email, bytes) and isinstance(ssn, bytes) and city == "Turin"
    client.post("/people", json={"ssn": "219-09-9999"})
    found = client.get("/people", params={"ssn": ADA["ssn"]}).json()
    assert [person["id"] for person in found] == [1]
    assert client.get("/people", params={"ssn": "' OR 1 --"}).json() == []
    changed = client.put("/people/1", json={**ADA, "email": None})
    assert changed.json() == {"id": 1, **ADA, "email": None}
    assert client.delete("/people/1").status_code == 204
    assert client.get("/people/1").status_code == 404
    assert len(client.get("/people").json()) == 1


def test_many_requests_at_the_same_time(client):
    answers = []

    def work(number):
        for step in range(10):
            sent = {"email": f"{number}@{step}", "ssn": str(number), "city": None}
            made = client.post("/people", json=sent).json()
            read = client.get(f"/people/{made['id']}").json()
            answers.append(made == read == {"id": made["id"], **sent})

    threads = [threading.Thread(target=work, args=(number,)) for number in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(120)
    assert answers == [True] * 80
