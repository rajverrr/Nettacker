"""Tests for the x_xss_protection_vuln module's deprecated-header detection and metadata."""

import pytest

from nettacker.core.lib.http import response_conditions_matched
from nettacker.core.template import TemplateLoader


@pytest.fixture(scope="module")
def module_content():
    return TemplateLoader("x_xss_protection_vuln", {"target": "t", "user_agent": "UA"}).load()


@pytest.fixture(scope="module")
def step(module_content):
    return module_content["payloads"][0]["steps"][0]


def test_metadata_present(module_content):
    info = module_content["info"]
    assert info["description"]
    assert info["reference"]


@pytest.mark.parametrize(
    "value",
    [
        "1",
        "1; mode=block",
        "1;mode=block",
        "1; report=https://example.com/report",
        " 1; mode=block",
        " 1 ",
    ],
)
def test_flags_deprecated_enabled_header(step, value):
    result = response_conditions_matched(step, {"headers": {"X-XSS-Protection": value}})
    assert result["headers"]["x-xss-protection"]


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"X-XSS-Protection": "0"},
        {"X-XSS-Protection": "0; mode=block"},
        {"X-XSS-Protection": " 0 "},
        {"X-XSS-Protection": "10"},
        {"X-XSS-Protection": "invalid"},
    ],
)
def test_allows_disabled_or_missing_header(step, headers):
    assert not response_conditions_matched(step, {"headers": headers})
