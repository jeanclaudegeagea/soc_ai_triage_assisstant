ALLOWED_ROLES = (
    "SOC Analyst",
    "Security Engineer",
    "Incident Responder",
    "Threat Hunter",
    "SOC Manager",
    "Blue Team Lead",
    "CISO",
    "IT Manager",
    "Executive Leadership",
    "Junior Analyst",
    "Expert",
    "CEO",
    "HR",
)

# Audiences that must not receive raw logs, IP addresses or CVE IDs
# (mirrors the ROLE ENFORCEMENT RULES given to the LLM).
RESTRICTED_ROLES = frozenset({"Executive Leadership", "CEO", "HR"})


def validate_role(role: str) -> str:
    role = (role or "").strip()
    if role not in ALLOWED_ROLES:
        raise ValueError(f"role must be one of: {', '.join(ALLOWED_ROLES)}")
    return role


def is_restricted_role(role: str) -> bool:
    return (role or "").strip() in RESTRICTED_ROLES
