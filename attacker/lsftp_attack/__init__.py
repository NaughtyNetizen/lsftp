"""LSFTP attack simulation toolkit (design doc §9).

Pure standard library: the suite must run inside ``python:3.12-alpine`` with no
third-party wheels, so the whole protocol client is written on top of
``http.client`` + ``ssl``.
"""

__version__ = "1.0.0"
