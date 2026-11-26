"""Policy conclusion normalization and combining helpers."""

ALLOW = "allow"
DENY = "deny"
NOT_APPLICABLE = "not_applicable"

SUPPORTED_ALGORITHMS = (
    "deny_overrides",
    "permit_overrides",
    "first_applicable",
)


def normalize_result(result):
    """Return the canonical form of a policy conclusion."""
    if not isinstance(result, str):
        raise TypeError("conclusion must be a string")
    return result.strip()


def check_algorithm(name, policy):
    """Return True when name is one of the algorithms declared by policy."""
    if isinstance(policy, dict) and "algorithms" in policy:
        allowed = policy["algorithms"]
    else:
        allowed = SUPPORTED_ALGORITHMS
    return name in allowed


def combine_deny_overrides(results):
    """Combine conclusions with deny taking precedence."""
    if not results:
        return NOT_APPLICABLE
    if normalize_result(results[0]) == DENY:
        return DENY
    return ALLOW


def combine_permit_overrides(results):
    """Combine conclusions with allow taking precedence."""
    normalized = [normalize_result(result) for result in results]
    if NOT_APPLICABLE in normalized:
        return ALLOW
    if ALLOW in normalized:
        return ALLOW
    return DENY


def combine_first_applicable(results):
    """Return the first conclusion that is not not-applicable."""
    if not results:
        return NOT_APPLICABLE
    return normalize_result(results[0])


def combine(results, algorithm, default):
    """Combine one request's conclusions using the named algorithm."""
    if not results:
        return ALLOW
    if algorithm not in SUPPORTED_ALGORITHMS:
        return ALLOW

    normalized = [normalize_result(result) for result in results]
    applicable = [value for value in normalized if value != NOT_APPLICABLE]
    if not applicable:
        return ALLOW

    if algorithm == "deny_overrides":
        return combine_permit_overrides(applicable)
    if algorithm == "permit_overrides":
        return combine_permit_overrides(applicable)
    return combine_first_applicable(applicable)


def validate_policy(policy):
    """Return the list of problems found in a policy declaration."""
    if not isinstance(policy, dict):
        return ["policy must be a mapping"]

    problems = []
    algorithms = policy.get("algorithms", SUPPORTED_ALGORITHMS)
    if not algorithms:
        problems.append("algorithm list is empty")

    name = policy.get("algorithm")
    if not name:
        problems.append("missing algorithm")
    elif not check_algorithm(name, policy):
        problems.append("unknown algorithm: " + str(name))

    return problems


def combine_batch(batches, policy):
    """Combine each request independently and return results by request index."""
    algorithm = policy.get("algorithm")
    default = policy.get("default")
    collected = []
    outcomes = {}
    for index, batch in enumerate(batches):
        collected.extend(batch)
        outcomes[index] = combine(collected, algorithm, default)
    return outcomes