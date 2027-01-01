"""The SQLAlchemy dialect on a real daemon."""

import datetime as dt
import logging
import pickle
from decimal import Decimal

import pytest

from conftest import need

need("sqlalchemy")

import sqlalchemy as sa
from sqlalchemy import exc
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    joinedload,
    mapped_column,
    relationship,
    selectinload,
)

import plung

UTC = dt.UTC
NOW = dt.datetime(2024, 2, 29, 12, 34, 56, 789012, UTC)


class Base(DeclarativeBase):
    pass


class Person(Base):
    __tablename__ = "people"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str | None]
    ssn: Mapped[str | None]
    city: Mapped[str | None]
    born: Mapped[dt.date | None]
    seen: Mapped[dt.datetime | None] = mapped_column(sa.DateTime(timezone=True))
    active: Mapped[bool | None]
    balance: Mapped[Decimal | None] = mapped_column(sa.Numeric(12, 2))
    photo: Mapped[bytes | None]
    orders: Mapped[list["Order"]] = relationship(back_populates="person", order_by="Order.id")


class Order(Base):
    __tablename__ = "orders"
    id: Mapped[int] = mapped_column(primary_key=True)
    person_id: Mapped[int] = mapped_column(sa.ForeignKey("people.id"))
    total: Mapped[Decimal] = mapped_column(sa.Numeric(12, 2))
    person: Mapped[Person] = relationship(back_populates="orders")


PROTECTED = {
    "people.email": "random",
    "people.ssn": "deterministic",
    "people.seen": "random",
    "people.active": "deterministic",
    "people.balance": "random",
    "orders.total": "random",
}


def url(server, **query):
    return sa.URL.create(
        "plung",
        host="127.0.0.1",
        port=server.port,
        query={"token_file": str(server.token_file), **query},
    )


def person(**changes):
    return Person(
        **{
            "email": "ada@example.org",
            "ssn": "1",
            "city": "Turin",
            "born": dt.date(1815, 12, 10),
            "seen": NOW,
            "active": True,
            "balance": Decimal("10.5"),
            "photo": b"\x00\xff",
            **changes,
        }
    )


@pytest.fixture
def engine(server):
    server.start()
    first = sa.create_engine(url(server))
    Base.metadata.create_all(first)
    Base.metadata.create_all(first)  # finds that everything exists
    first.dispose()
    server.stop()
    server.protect_all(PROTECTED)
    server.start()
    made = sa.create_engine(url(server))
    yield made
    made.dispose()


def values(found):
    return (
        found.email,
        found.ssn,
        found.city,
        found.born,
        found.seen,
        found.active,
        str(found.balance),
        found.photo,
    )


def test_orm(engine):
    with Session(engine) as session:
        session.add_all(
            [
                person(orders=[Order(total=Decimal("3.1"))]),
                person(ssn="2", email=None),
                Person(),
            ]
        )
        session.commit()
        found = session.scalars(sa.select(Person).where(Person.ssn == "1")).one()
        assert values(found) == (
            "ada@example.org",
            "1",
            "Turin",
            dt.date(1815, 12, 10),
            NOW,
            True,
            "10.50",
            b"\x00\xff",
        )
        assert session.scalar(sa.select(sa.func.count()).select_from(Person)) == 3
        assert values(session.get(Person, 3)) == (None,) * 6 + ("None", None)
        assert session.scalars(
            sa.select(Person.id).where(Person.ssn.in_(["1", "2"]), Person.active.is_not(None))
        ).all() == [1, 2]
        found.email = "new@example.org"
        session.commit()
        assert session.get(Person, 1, populate_existing=True).email == "new@example.org"
        session.delete(session.get(Person, 2))
        session.commit()
        assert session.scalars(sa.select(Person.id)).all() == [1, 3]


def test_joins_get_their_map_automatically(engine):
    with Session(engine) as session:
        session.add(person(orders=[Order(total=Decimal("3.1")), Order(total=Decimal("4"))]))
        session.commit()
        query = sa.select(Person.email, Order.total, sa.func.upper(Person.city)).join(Order)
        query = query.order_by(Order.id)
        for _ in range(2):  # the second one comes from the cache
            assert session.execute(query).all() == [
                ("ada@example.org", Decimal("3.10"), "TURIN"),
                ("ada@example.org", Decimal("4.00"), "TURIN"),
            ]
        for load in (joinedload, selectinload):
            session.expire_all()
            found = (
                session.scalars(sa.select(Person).options(load(Person.orders))).unique().one()
            )
            assert [str(order.total) for order in found.orders] == ["3.10", "4.00"]
        alias = sa.alias(Person.__table__, "p2")
        query = sa.select(Person.email, alias.c.ssn).join(alias, alias.c.id == Person.id)
        assert session.execute(query).all() == [("ada@example.org", "1")]


def test_a_map_by_hand(engine):
    with engine.begin() as connection:
        connection.execute(sa.insert(Person), [{"email": "x"}])
        connection.execute(sa.insert(Order), [{"person_id": 1, "total": Decimal(5)}])
    text = sa.text("SELECT p.email, o.id FROM people p JOIN orders o ON o.person_id = p.id")
    with engine.connect() as connection:
        with pytest.raises(exc.ProgrammingError):
            connection.execute(text)
        connection.rollback()
        mapped = text.execution_options(plung_colmap=["people.email", None])
        assert connection.execute(mapped).all() == [("x", 1)]


def test_core_with_many_rows_and_returning(engine):
    rows = [{"ssn": str(number), "email": f"{number}@x"} for number in range(500)]
    with engine.begin() as connection:
        connection.execute(sa.insert(Person), rows)
        found = connection.execute(
            sa.insert(Person).returning(Person.id, Person.email),
            [{"email": "a"}, {"email": "b"}],
        ).all()
        assert found == [(501, "a"), (502, "b")]
        changed = connection.execute(
            sa.update(Person).where(Person.ssn == "7").values(city="Z")
        )
        assert changed.rowcount == 1


def test_transactions(engine):
    with Session(engine) as session:
        session.add(person())
        session.rollback()
        session.add(person())
        session.flush()
        with pytest.raises(exc.IntegrityError), session.begin_nested():
            session.execute(sa.insert(Order).values(id=1, person_id=1, total=1))
            session.execute(sa.insert(Order).values(id=1, person_id=1, total=1))
        session.commit()
        assert session.scalar(sa.select(sa.func.count(Person.id))) == 1
        assert session.scalar(sa.select(sa.func.count(Order.id))) == 0
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        connection.execute(sa.insert(Person).values(city="stored at once"))
    with engine.connect() as connection:
        assert connection.scalar(sa.select(sa.func.count(Person.id))) == 2
        assert connection.get_isolation_level() == "SERIALIZABLE"


def test_exact_types_only(engine):
    with engine.connect() as connection:
        for column, value in [
            ("seen", dt.datetime(2024, 1, 1)),
            ("born", NOW),
            ("active", 2),
            ("seen", "2024-01-01"),
            ("balance", Decimal("NaN")),
        ]:
            with pytest.raises((exc.StatementError, plung.DataError)) as caught:
                connection.execute(sa.insert(Person), {column: value})
            assert "2024" not in str(caught.value)
            connection.rollback()


def test_not_searchable_is_an_error_without_the_value(engine):
    with Session(engine) as session:
        session.add(person())
        session.commit()
        with pytest.raises(exc.ProgrammingError) as caught:
            session.scalars(sa.select(Person).where(Person.email == "s3cr3t")).all()
        assert caught.value.orig.code is plung.ErrorCode.NOT_SEARCHABLE
        assert "s3cr3t" not in str(caught.value)
        session.rollback()
        assert session.get(Person, 1)


def test_parameters_are_not_logged(engine, caplog):
    caplog.set_level(logging.INFO, "sqlalchemy.engine")
    with engine.begin() as connection:
        connection.execute(sa.insert(Person), {"email": "s3cr3t", "city": "s3cr3t"})
    assert "INSERT INTO people" in caplog.text and "s3cr3t" not in caplog.text


def test_a_lost_connection_is_replaced(server, engine):
    with Session(engine) as session:
        session.add(person())
        session.commit()
    port = server.port
    server.stop()
    with pytest.raises(exc.OperationalError) as caught, engine.connect() as connection:
        connection.execute(sa.select(Person.id))
    assert caught.value.connection_invalidated or "nothing accepts" in str(caught.value)
    server.start()
    again = sa.create_engine(url(server), pool_pre_ping=True)
    with again.connect() as connection:
        assert connection.scalar(sa.select(Person.id)) == 1
    again.dispose()
    assert port


# ---- Schema ----


def test_reflection(engine):
    inspector = sa.inspect(engine)
    assert inspector.get_table_names() == ["orders", "people"]  # nothing of plung itself
    assert inspector.has_table("people") and not inspector.has_table("nothing")
    assert inspector.get_schema_names() == ["main"]
    columns = {column["name"]: column for column in inspector.get_columns("people")}
    assert isinstance(columns["balance"]["type"], sa.Numeric) and not columns["id"]["nullable"]
    assert inspector.get_pk_constraint("people")["constrained_columns"] == ["id"]
    assert inspector.get_foreign_keys("orders")[0]["referred_table"] == "people"
    assert inspector.get_indexes("people") == []
    with pytest.raises(exc.NoSuchTableError):
        inspector.get_columns("nothing")
    reflected = sa.Table("people", sa.MetaData(), autoload_with=engine)
    assert set(reflected.columns.keys()) == set(Person.__table__.columns.keys())


def test_introspection_that_the_daemon_refuses_is_an_error(engine):
    assert sa.inspect(engine).get_temp_table_names() == []
    with pytest.raises(exc.DBAPIError):
        sa.inspect(engine).get_columns("people", schema="temp")


def test_changes_of_a_protected_table_are_refused(engine):
    with pytest.raises(exc.DBAPIError):
        Person.__table__.drop(engine)
    assert sa.inspect(engine).has_table("people")


# ---- URL ----


@pytest.mark.parametrize(
    "text",
    [
        "plung://user@127.0.0.1:1/?token_file=x",
        "plung://:s3cr3t@127.0.0.1:1/?token_file=x",
        "plung://127.0.0.1:1/?token=s3cr3t",
        "plung://127.0.0.1:1/s3cr3t?token_file=x",
        "plung://127.0.0.1/?token_file=x",
        "plung://127.0.0.1:1/?s3cr3t=x",
        "plung://127.0.0.1:1/?token_file=s3cr3t&token_file=y",
    ],
)
def test_refused_urls(text):
    with pytest.raises(exc.ArgumentError) as caught:
        sa.create_engine(text).connect()
    assert "s3cr3t" not in str(caught.value)


def test_url_options_and_token_bytes(server):
    server.start()
    bare = sa.URL.create("plung", host="127.0.0.1", port=server.port)
    for engine in (
        sa.create_engine(url(server, timeout="5", connect_timeout="2.5")),
        sa.create_engine(bare, connect_args={"token": server.token}),
    ):
        with engine.connect() as connection:
            assert connection.scalar(sa.text("SELECT 1")) == 1
        assert server.token.hex() not in repr(engine) + repr(engine.url)
        engine.dispose()


def test_objects_can_be_pickled(engine):
    with Session(engine) as session:
        session.add(person())
        session.commit()
        rows = session.execute(sa.select(Person.email, Person.balance)).all()
    assert pickle.loads(pickle.dumps(rows)) == rows  # noqa: S301
