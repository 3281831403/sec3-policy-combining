"""Public contract tests for policy conclusion combining."""

import pytest

from combining.combine import (
    ALLOW,
    DENY,
    NOT_APPLICABLE,
    SUPPORTED_ALGORITHMS,
    combine,
    combine_batch,
    combine_permit_overrides,
)


def _policy(algorithm):
    return {
        "algorithm": algorithm,
        "default": DENY,
        "algorithms": list(SUPPORTED_ALGORITHMS),
    }


def test_public_deny_overrides():
    assert combine([ALLOW, DENY], "deny_overrides", ALLOW) == DENY


def test_public_permit_overrides():
    assert combine_permit_overrides([DENY, NOT_APPLICABLE]) == DENY


def test_public_all_not_applicable_uses_default():
    assert (
        combine([NOT_APPLICABLE, NOT_APPLICABLE], "deny_overrides", DENY) == DENY
    )


def test_public_unknown_algorithm_rejected():
    with pytest.raises(ValueError):
        combine([ALLOW], "majority_vote", DENY)


def test_public_batch_requests_are_independent():
    outcome = combine_batch([[ALLOW], [DENY]], _policy("deny_overrides"))
    assert outcome == {0: ALLOW, 1: DENY}