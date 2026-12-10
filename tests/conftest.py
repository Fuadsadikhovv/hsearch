"""Shared pytest fixtures."""

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def nmap_xml_path() -> Path:
    return FIXTURES / "nmap_sample.xml"
