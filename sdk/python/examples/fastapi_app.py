"""A small service with a protected email and ssn: FastAPI, SQLAlchemy and plung.

    pip install "./sdk/python[fastapi]" uvicorn
    PLUNG_PORT=7000 PLUNG_TOKEN_FILE=plung.token uvicorn fastapi_app:app

Nothing in here knows that columns are encrypted. That is the policy's business:
email is meant to be random, so nobody can search for it, and ssn deterministic.
"""

import os
from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy import URL, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column


class Base(DeclarativeBase):
    pass


class Person(Base):
    __tablename__ = "people"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str | None]
    ssn: Mapped[str | None]
    city: Mapped[str | None]


class PersonIn(BaseModel):
    email: str | None = None
    ssn: str | None = None
    city: str | None = None


class PersonOut(PersonIn):
    model_config = ConfigDict(from_attributes=True)

    id: int


# The URL names the token file, never the token.
engine = create_engine(
    URL.create(
        "plung",
        host="127.0.0.1",
        port=int(os.environ["PLUNG_PORT"]),
        query={"token_file": os.environ["PLUNG_TOKEN_FILE"]},
    )
)
app = FastAPI()


def open_session() -> Iterator[Session]:
    with Session(engine) as session:
        yield session


Database = Annotated[Session, Depends(open_session)]


def find(session: Session, person_id: int) -> Person:
    person = session.get(Person, person_id)
    if person is None:
        raise HTTPException(404, "there is no such person")
    return person


# These are plain functions, so FastAPI runs them in threads and a statement
# does not block the others.


@app.post("/people", status_code=201)
def create(data: PersonIn, session: Database) -> PersonOut:
    person = Person(**data.model_dump())
    session.add(person)
    session.commit()
    return PersonOut.model_validate(person)


@app.get("/people")
def search(session: Database, ssn: str | None = None) -> list[PersonOut]:
    query = select(Person).order_by(Person.id).limit(100)
    if ssn is not None:
        query = query.where(Person.ssn == ssn)
    return [PersonOut.model_validate(person) for person in session.scalars(query)]


@app.get("/people/{person_id}")
def read(person_id: int, session: Database) -> PersonOut:
    return PersonOut.model_validate(find(session, person_id))


@app.put("/people/{person_id}")
def change(person_id: int, data: PersonIn, session: Database) -> PersonOut:
    person = find(session, person_id)
    for name, value in data.model_dump().items():
        setattr(person, name, value)
    session.commit()
    return PersonOut.model_validate(person)


@app.delete("/people/{person_id}", status_code=204)
def delete(person_id: int, session: Database) -> None:
    session.delete(find(session, person_id))
    session.commit()
