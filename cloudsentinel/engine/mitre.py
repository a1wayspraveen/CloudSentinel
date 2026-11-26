"""Maps graph relationships to MITRE ATT&CK techniques."""

# Official MITRE Technique IDs and Names
MITRE_MAPPING = {
    "open_ingress": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "description": "Adversaries may attempt to take advantage of a weakness in an Internet-facing system."
    },
    "compromised_credentials": {
        "id": "T1078",
        "name": "Valid Accounts",
        "description": "Adversaries may obtain and abuse credentials of existing accounts."
    },
    "assume_role": {
        "id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "description": "Adversaries may circumvent mechanisms designed to control elevate privileges."
    },
    "public_access": {
        "id": "T1530",
        "name": "Data from Cloud Storage",
        "description": "Adversaries may access data from improperly secured cloud storage."
    },
    "iam_access": {
        "id": "T1098",
        "name": "Account Manipulation",
        "description": "Adversaries may manipulate accounts to maintain access or escalate privileges."
    }
}

def get_mitre_technique(relation: str) -> dict:
    """Return the MITRE ATT&CK technique for a specific graph edge relation."""
    return MITRE_MAPPING.get(relation, {
        "id": "T0000",
        "name": "Unknown",
        "description": "No MITRE technique mapped."
    })