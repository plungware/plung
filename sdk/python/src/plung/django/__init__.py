"""Django database backend.

    DATABASES = {
        "default": {
            "ENGINE": "plung.django",
            "HOST": "127.0.0.1",
            "PORT": 7000,
            "OPTIONS": {"token_file": "/run/secrets/plung.token"},
        }
    }

It builds on Django's SQLite backend. What needs functions or settings that the
daemon does not offer raises NotSupportedError; docs/python.md has the list.
"""
