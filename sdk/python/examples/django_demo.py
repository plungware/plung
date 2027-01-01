"""Django models on plung, in one file and without migrations.

pip install "./sdk/python[django]"
PLUNG_PORT=7000 PLUNG_TOKEN_FILE=plung.token python django_demo.py
"""

import os

import django
from django.conf import settings

if not settings.configured:
    settings.configure(
        USE_TZ=True,
        DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
        DATABASES={
            "default": {
                "ENGINE": "plung.django",
                "PORT": os.environ["PLUNG_PORT"],
                "OPTIONS": {"token_file": os.environ["PLUNG_TOKEN_FILE"]},
            }
        },
    )
    django.setup()

from django.db import ProgrammingError, models, transaction


class Person(models.Model):
    email = models.EmailField(null=True)
    ssn = models.CharField(max_length=11, null=True)
    city = models.CharField(max_length=100, null=True)

    class Meta:
        app_label = "demo"
        db_table = "people"


def main() -> None:
    with transaction.atomic():
        Person.objects.create(email="ada@example.org", ssn="078-05-1120", city="Turin")

    for person in Person.objects.filter(ssn="078-05-1120"):
        print(person.email, person.city)

    try:
        Person.objects.filter(email="ada@example.org").first()
    except ProgrammingError as error:
        # If the policy encrypts email at random, nobody can search for it.
        print(error)


if __name__ == "__main__":
    main()
