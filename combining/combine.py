"""Policy conclusion normalization and combining helpers."""

ALLOW = "allow"
DENY = "deny"
NOT_APPLICABLE = "not_applicable"

SUPPORTED_ALGORITHMS = (
    "deny_overrides",
    "permit_overrides",
    "first_applicable",
)

CONCLUSIONS = (ALLOW, DENY, NOT_APPLICABLE)


def normalize_result(result):
    """Return the canonical form of a policy conclusion."""
    if not isinstance(result, str):
        raise TypeError("conclusion must be a string")
    return result.strip()


def _normalize_conclusions(results):
    """Normalize every conclusion, rejecting values outside the contract."""
    normalized = []
    for result in results:
        value = normalize_result(result)
        if value not in CONCLUSIONS:
            raise ValueError("unknown conclusion: " + str(value))
        normalized.append(value)
    return normalized


def _applicable(normalized):
    """Drop not-applicable conclusions; they take no part in combining."""
    return [value for value in normalized if value != NOT_APPLICABLE]


def _declared_algorithms(policy):
    """Return the algorithms a policy declares, or the supported set."""
    if isinstance(policy, dict) and "algorithms" in policy:
        declared = policy["algorithms"]
        if isinstance(declared, str) or not isinstance(
            declared, (list, tuple, set, frozenset)
        ):
            return ()
        return tuple(declared)
    return SUPPORTED_ALGORITHMS


def check_algorithm(name, policy):
    """Return True when name is one of the algorithms declared by policy."""
    return name in _declared_algorithms(policy)


def combine_deny_overrides(results):
    """Combine conclusions with deny taking precedence over allow."""
    applicable = _applicable(_normalize_conclusions(results))
    if DENY in applicable:
        return DENY
    if ALLOW in applicable:
        return ALLOW
    return NOT_APPLICABLE


def combine_permit_overrides(results):
    """Combine conclusions with allow taking precedence over deny."""
    applicable = _applicable(_normalize_conclusions(results))
    if ALLOW in applicable:
        return ALLOW
    if DENY in applicable:
        return DENY
    return NOT_APPLICABLE


def combine_first_applicable(results):
    """Return the first conclusion that is not not-applicable."""
    for value in _normalize_conclusions(results):
        if value != NOT_APPLICABLE:
            return value
    return NOT_APPLICABLE


def _check_supported(algorithm):
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError("unknown algorithm: " + str(algorithm))
    return algorithm


def _normalize_default(default):
    if default is None:
        raise ValueError("policy is missing a default conclusion")
    value = normalize_result(default)
    if value not in CONCLUSIONS:
        raise ValueError("unknown default conclusion: " + str(value))
    return value


def combine(results, algorithm, default):
    """Combine one request's conclusions using the named algorithm.

    The algorithm must be one of the supported algorithms; an undeclared or
    unknown algorithm raises ValueError instead of being silently accepted.
    Conclusions that are not applicable take no part in combining; if none
    remain, the policy's default conclusion is returned.
    """
    algorithm = _check_supported(algorithm)
    applicable = _applicable(_normalize_conclusions(results))
    if not applicable:
        return _normalize_default(default)

    if algorithm == "deny_overrides":
        return combine_deny_overrides(applicable)
    if algorithm == "permit_overrides":
        return combine_permit_overrides(applicable)
    return combine_first_applicable(applicable)


def validate_policy(policy):
    """Return the list of problems found in a policy declaration."""
    if not isinstance(policy, dict):
        return ["policy must be a mapping"]

    problems = []
    algorithms = policy.get("algorithms", SUPPORTED_ALGORITHMS)
    if isinstance(algorithms, str) or not isinstance(
        algorithms, (list, tuple, set, frozenset)
    ):
        problems.append("algorithm list must be a sequence")
        algorithms = ()
    if not algorithms:
        problems.append("algorithm list is empty")
    else:
        for declared in algorithms:
            if declared not in SUPPORTED_ALGORITHMS:
                problems.append("unknown algorithm: " + str(declared))

    name = policy.get("algorithm")
    if not name:
        problems.append("missing algorithm")
    elif not check_algorithm(name, policy):
        problems.append("unknown algorithm: " + str(name))

    if "default" not in policy:
        problems.append("missing default")
    else:
        try:
            default = normalize_result(policy["default"])
        except TypeError:
            problems.append("default must be a conclusion")
        else:
            if default not in CONCLUSIONS:
                problems.append("unknown default conclusion: " + str(default))

    return problems


def combine_batch(batches, policy):
    """Combine each request independently and return results by request index."""
    problems = validate_policy(policy)
    if problems:
        raise ValueError("; ".join(problems))

    algorithm = policy["algorithm"]
    default = policy["default"]
    outcomes = {}
    for index, batch in enumerate(batches):
        if isinstance(batch, str):
            raise TypeError("each request must be a collection of conclusions")
        outcomes[index] = combine(batch, algorithm, default)
    return outcomes
