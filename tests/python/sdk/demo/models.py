from django.db import models


class Person(models.Model):
    email = models.EmailField(null=True)
    ssn = models.CharField(max_length=11, null=True)
    city = models.CharField(max_length=100, null=True)
    born = models.DateField(null=True)
    seen = models.DateTimeField(null=True)
    last = models.DateTimeField(null=True)
    active = models.BooleanField(null=True)
    balance = models.DecimalField(max_digits=12, decimal_places=2, null=True)
    limit = models.DecimalField(max_digits=12, decimal_places=2, null=True)
    photo = models.BinaryField(null=True)
    data = models.JSONField(null=True)
    key = models.UUIDField(null=True, unique=True)
    spent = models.DurationField(null=True)
    alarm = models.TimeField(null=True)


class Order(models.Model):
    person = models.ForeignKey(Person, models.CASCADE, related_name="orders")
    item = models.CharField(max_length=20)
    amount = models.PositiveIntegerField(default=1)
