"""The Django backend on a real daemon. Django's settings exist once per process,
so all tests share them and only the port and the token change."""

import datetime as dt
import logging
import uuid
from decimal import Decimal

import pytest

from conftest import need, run_example

need("django")

import django
from django.conf import settings

settings.configure(
    USE_TZ=True,
    TIME_ZONE="Asia/Jakarta",
    DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
    DATABASES={
        "default": {"ENGINE": "plung.django", "PORT": "1"},
        # The same database without the daemon, for migrations.
        "file": {"ENGINE": "django.db.backends.sqlite3", "NAME": "set by the test"},
    },
    INSTALLED_APPS=["django.contrib.auth", "django.contrib.contenttypes", "demo"],
)
django.setup()

from django.contrib.auth.models import User
from django.core.exceptions import ImproperlyConfigured
from django.core.management import call_command
from django.db import (
    DataError,
    IntegrityError,
    NotSupportedError,
    OperationalError,
    ProgrammingError,
    connection,
    connections,
    models,
    transaction,
)
from django.db.models import Count, F, Max
from django.db.models.functions import TruncDay, Upper

import plung
from demo.models import Order, Person

UTC = dt.UTC
NOW = dt.datetime(2024, 2, 29, 12, 34, 56, 789012, UTC)

PROTECTED = {
    "demo_person.email": "random",
    "demo_person.ssn": "deterministic",
    "demo_person.seen": "random",
    "demo_person.active": "deterministic",
    "demo_person.balance": "random",
    "demo_person.data": "random",
    "demo_person.key": "deterministic",
    "demo_order.item": "random",
    "demo_order.amount": "random",
}


def use(server):
    connection.close()
    connection.settings_dict["PORT"] = str(server.port)
    connection.settings_dict["OPTIONS"] = {"token_file": str(server.token_file)}


@pytest.fixture
def database(server):
    use(server.start())
    with connection.schema_editor() as editor:
        editor.create_model(Person)
        editor.create_model(Order)
    connection.close()
    server.stop()
    server.protect_all(PROTECTED)
    use(server.start())
    yield server
    connection.close()


VALUES = {
    "email": "ada@example.org",
    "ssn": "1",
    "city": "Turin",
    "born": dt.date(1815, 12, 10),
    "seen": NOW,
    "last": NOW,
    "active": True,
    "balance": Decimal("10.50"),
    "limit": Decimal("20.50"),
    "photo": b"\x00\xff",
    "data": {"a": [1, None]},
    "key": uuid.UUID(int=5),
    "spent": dt.timedelta(microseconds=7),
    "alarm": dt.time(6, 30),
}


def test_every_field(database):
    made = Person.objects.create(**{**VALUES, "balance": Decimal("10.5")})
    empty = Person.objects.create()
    found = Person.objects.get(ssn="1")
    assert found.pk == made.pk
    for name, value in VALUES.items():
        assert getattr(found, name) == value and type(getattr(found, name)) is type(value), (
            name
        )
        assert getattr(Person.objects.get(pk=empty.pk), name) is None
    assert str(found.balance) == "10.50" and str(found.limit) == "20.50"
    stored = database.sql("SELECT email, active, data, key, city FROM demo_person")[0][0]
    assert all(isinstance(value, bytes) for value in stored[:4]) and stored[4] == "Turin"


def test_queries(database):
    Person.objects.bulk_create(
        [
            Person(ssn=str(i), email=f"{i}@x", city="c", last=NOW, key=uuid.UUID(int=i))
            for i in range(300)
        ]
    )
    people = Person.objects
    assert people.count() == 300 and people.filter(ssn="7").exists()
    assert people.filter(ssn__in=["1", "2", "none"]).count() == 2
    assert people.filter(key=uuid.UUID(int=9)).get().ssn == "9"
    assert people.filter(email__isnull=True).count() == 0
    assert people.exclude(ssn="1").count() == 299
    assert len(people.order_by("-id")[:5]) == 5
    assert people.filter(last=NOW, last__year=2024).count() == 300
    assert people.filter(last__gt=NOW).count() == 0
    assert people.values("city").annotate(n=Count("id")).get() == {"city": "c", "n": 300}
    assert people.aggregate(Max("id"))["id__max"] == people.latest("id").pk
    assert people.annotate(big=Upper("city")).first().big == "C"
    assert people.filter(ssn="1").update(ssn="one", email=None) == 1
    person = people.get(ssn="one")
    assert person.email is None
    person.email = "new"
    person.save()
    person.refresh_from_db()
    assert person.email == "new"
    assert people.filter(ssn="2").delete()[0] == 1
    assert people.get_or_create(ssn="3")[1] is False
    assert people.update_or_create(ssn="n", defaults={"email": "e"})[1] is True
    assert len(list(people.iterator(chunk_size=50))) == 300


def test_joins_get_their_map_automatically(database):
    ada = Person.objects.create(**VALUES)
    Order.objects.create(person=ada, item="tea", amount=3)
    Order.objects.create(person=ada, item="milk")
    for _ in range(2):
        orders = list(Order.objects.select_related("person").order_by("id"))
        assert [(o.item, o.amount, o.person.email, o.person.balance) for o in orders] == [
            ("tea", 3, "ada@example.org", Decimal("10.50")),
            ("milk", 1, "ada@example.org", Decimal("10.50")),
        ]
    with_email = Order.objects.annotate(who=F("person__email")).order_by("id")
    assert with_email.values_list("item", "who")[0] == ("tea", "ada@example.org")
    assert len(Person.objects.prefetch_related("orders").get().orders.all()) == 2
    # A protected column cannot be used in the condition of a join.
    with pytest.raises(ProgrammingError):
        list(Order.objects.filter(person__ssn="1"))
    assert Person.objects.filter(pk=ada.pk).delete()[0] == 3


def test_raw_sql(database):
    Person.objects.create(ssn="1", city="100%")
    with connection.cursor() as cursor:
        cursor.execute("SELECT ssn, '%%s', '%%' FROM demo_person WHERE ssn = %s", ["1"])
        assert cursor.fetchall() == [("1", "%s", "%")]
        cursor.execute("SELECT city FROM demo_person WHERE ssn = %(ssn)s", {"ssn": "1"})
        assert cursor.fetchone() == ("100%",)
        cursor.execute("SELECT '%s'")
        assert cursor.fetchone() == ("%s",)
        cursor.executemany("INSERT INTO demo_person(ssn) VALUES (%s)", [["2"], ["3"]])
    assert [p.ssn for p in Person.objects.raw("SELECT * FROM demo_person")] == ["1", "2", "3"]


# ---- Transactions ----


def test_atomic(database):
    with transaction.atomic():
        Person.objects.create(ssn="1")
        with pytest.raises(KeyError), transaction.atomic():
            Person.objects.create(ssn="2")
            raise KeyError
    with pytest.raises(KeyError), transaction.atomic():
        Person.objects.create(ssn="3")
        raise KeyError
    assert [person.ssn for person in Person.objects.all()] == ["1"]
    called = []
    with transaction.atomic():
        assert not connection.connection.in_transaction  # no writer before the first write
        transaction.on_commit(lambda: called.append(1))
    assert called == [1]


def test_integrity(database):
    Person.objects.create(key=uuid.UUID(int=1))
    with pytest.raises(IntegrityError):
        Person.objects.create(key=uuid.UUID(int=1))
    with pytest.raises(IntegrityError), transaction.atomic():
        Order.objects.create(person_id=99, item="x")
    assert Order.objects.count() == 0 and Person.objects.count() == 1


def test_a_lost_transaction(database):
    with pytest.raises(OperationalError) as caught, transaction.atomic():
        Person.objects.create(ssn="lost")
        with database.connect(autocommit=True) as other:
            # This waits for the end of the idle transaction.
            other.cursor().execute("INSERT INTO demo_person(ssn) VALUES (?)", ("stored",))
        Person.objects.count()
    assert isinstance(caught.value.__cause__, plung.TransactionLostError)
    assert Person.objects.get().ssn == "stored"


def test_a_stopped_daemon(database):
    Person.objects.create(ssn="1")
    database.stop()
    with pytest.raises(OperationalError):
        Person.objects.count()
    assert not connection.is_usable()
    use(database.start())
    assert Person.objects.count() == 1 and connection.is_usable()


# ---- What is refused ----


def test_refusals(database):
    Person.objects.create(**VALUES)
    people = Person.objects
    for query in (
        people.filter(email="s3cr3t"),
        people.filter(ssn__contains="s3cr3t"),
        people.order_by("email"),
        people.filter(ssn__iexact="s3cr3t"),
    ):
        with pytest.raises(ProgrammingError) as caught:
            list(query)
        assert "s3cr3t" not in str(caught.value)
    for refused in (
        lambda: list(people.filter(city__regex="x")),
        lambda: list(people.filter(last__month=2)),
        lambda: list(people.filter(last__date=NOW.date())),
        lambda: list(people.annotate(day=TruncDay("last"))),
        lambda: list(people.annotate(later=F("last") + dt.timedelta(1))),
        lambda: connection.creation.create_test_db(),
        lambda: connection.client.runshell([]),
    ):
        with pytest.raises(NotSupportedError, match="plung"):
            refused()
    with pytest.raises(ValueError, match="time zone"):
        connection.ops.adapt_datetimefield_value(dt.datetime(2024, 1, 1))
    with pytest.raises(DataError), connection.cursor() as cursor:
        cursor.execute("SELECT %s", [dt.datetime(2024, 1, 1)])
    with pytest.raises(DataError) as caught:
        people.create(balance=Decimal("1.2345678901234567891"))
    assert "1.234" not in str(caught.value)
    assert people.count() == 1


def test_a_stored_value_of_another_type(database):
    with connection.cursor() as cursor:
        cursor.execute("INSERT INTO demo_person(seen, last) VALUES (%s, NULL)", ["s3cr3t"])
    with pytest.raises(DataError) as caught:
        Person.objects.get()
    assert "s3cr3t" not in str(caught.value)


def test_parameters_are_not_logged(database, caplog):
    caplog.set_level(logging.DEBUG, "django.db.backends")
    connection.force_debug_cursor = True
    try:
        Person.objects.create(email="s3cr3t", city="s3cr3t")
        with connection.cursor() as cursor:
            cursor.executemany("UPDATE demo_person SET city = %s", [["s3cr3t"]])
        queries = str(connection.queries)
    finally:
        connection.force_debug_cursor = False
    assert "INSERT INTO" in caplog.text and "1 times: UPDATE" in queries
    assert "s3cr3t" not in caplog.text + queries
    assert all("s3cr3t" not in str(vars(record)) for record in caplog.records)


# ---- Schema ----


def test_introspection(database):
    look = connection.introspection
    with connection.cursor() as cursor:
        assert sorted(look.table_names(cursor)) == ["demo_order", "demo_person"]
        columns = {c.name: c for c in look.get_table_description(cursor, "demo_person")}
        assert columns["ssn"].type_code.startswith("varchar") and columns["id"].pk
        constraints = look.get_constraints(cursor, "demo_order")
        assert any(c["foreign_key"] == ("demo_person", "id") for c in constraints.values())
        assert look.get_primary_key_column(cursor, "demo_person") == "id"


def test_schema_changes(database):
    class Extra(models.Model):
        name = models.CharField(max_length=5, db_index=True)

        class Meta:
            app_label = "extra"

    note = models.TextField(null=True)
    note.set_attributes_from_name("note")
    with connection.schema_editor() as editor:
        editor.create_model(Extra)
        editor.add_field(Extra, note)
    with connection.cursor() as cursor:
        assert len(connection.introspection.get_table_description(cursor, "extra_extra")) == 3
    other = models.CharField(max_length=9, default="x")
    other.set_attributes_from_name("name")
    with (
        pytest.raises(NotSupportedError, match="extra_extra"),
        connection.schema_editor() as editor,
    ):
        editor.alter_field(Extra, Extra._meta.get_field("name"), other)
    with connection.schema_editor() as editor:
        editor.delete_model(Extra)
    with pytest.raises(ProgrammingError), connection.schema_editor() as editor:
        editor.delete_model(Person)
    assert Person.objects.count() == 0


def test_migrations_run_on_the_file_before_the_columns_are_protected(server):
    """As docs/python.md says: some migrations of Django itself copy tables, which
    the daemon does not allow."""
    file = connections["file"]
    file.settings_dict["NAME"] = str(server.database)
    try:
        call_command("migrate", database="file", run_syncdb=True, verbosity=0)
    finally:
        file.close()
    rules = {"auth_user.email": "random", "auth_user.last_name": "deterministic", **PROTECTED}
    # Django's SQLite backend has a CHECK for this column that only JSON passes.
    del rules["demo_person.data"]
    server.protect_all(rules)
    use(server.start())
    User.objects.create_user("ada", "ada@example.org", "password", last_name="Lovelace")
    found = User.objects.get(last_name="Lovelace")
    assert found.email == "ada@example.org" and found.check_password("password")
    Person.objects.create(**VALUES)
    assert Person.objects.get().email == "ada@example.org"
    with pytest.raises(ProgrammingError):
        User.objects.filter(email="ada@example.org").exists()
    with pytest.raises(NotSupportedError, match="copy it"):
        call_command("migrate", "auth", "0001", verbosity=0)
    connection.close()


# ---- Settings ----


@pytest.mark.parametrize(
    "wrong",
    [
        {"NAME": "s3cr3t"},
        {"USER": "s3cr3t"},
        {"PASSWORD": "s3cr3t"},
        {"PORT": ""},
        {"OPTIONS": {"s3cr3t": 1}},
        {"OPTIONS": {"address": "unix:/s3cr3t"}},  # and a PORT
    ],
)
def test_wrong_settings(wrong, monkeypatch):
    connection.close()
    for name, value in wrong.items():
        monkeypatch.setitem(connection.settings_dict, name, value)
    with pytest.raises(ImproperlyConfigured) as caught:
        connection.connect()
    assert "s3cr3t" not in str(caught.value)


def test_an_address_instead_of_a_port(monkeypatch):
    options = {"address": "unix:/run/plung.sock", "token_file": "a", "server_user": "plung"}
    monkeypatch.setitem(connection.settings_dict, "PORT", "")
    monkeypatch.setitem(connection.settings_dict, "OPTIONS", options)
    assert connection.get_connection_params() == options


def test_time_zones_are_required(monkeypatch):
    connection.close()
    monkeypatch.setattr(settings, "USE_TZ", False)
    with pytest.raises(ImproperlyConfigured, match="USE_TZ"):
        connection.connect()


def test_the_example(server):
    server.sql("CREATE TABLE people(id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, city TEXT)")
    server.protect_all({"people.email": "random", "people.ssn": "deterministic"})
    server.start()
    shown = run_example(server, "django_demo.py").splitlines()
    assert shown[0] == "ada@example.org Turin" and "[NOT_SEARCHABLE]" in shown[1]
