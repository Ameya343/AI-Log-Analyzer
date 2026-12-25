"""Exceptions shared across layers."""
from __future__ import annotations


class ParseError(ValueError):
    """The record is malformed or not in the format this parser expects."""
