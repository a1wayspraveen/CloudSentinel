"""Maps security findings to compliance frameworks (CIS, NIST, SOC2)."""

COMPLIANCE_MAPPING = {
    "open_ingress": {
        "CIS": "CIS AWS 5.2: Ensure no security groups allow ingress from 0.0.0.0/0 to port 22",
        "NIST": "NIST SP 800-53 (SC-7): Boundary Protection",
        "SOC2": "SOC 2 CC6.6: Logical Access - Network Boundaries"
    },
    "public_access": {
        "CIS": "CIS AWS 2.1.5: Ensure S3 Bucket Block Public Access is enabled",
        "NIST": "NIST SP 800-53 (AC-3): Access Enforcement",
        "SOC2": "SOC 2 CC6.1: Logical Access - Data Protection"
    },
    "iam_access": {
        "CIS": "CIS AWS 1.16: Ensure IAM policies are attached only to groups or roles",
        "NIST": "NIST SP 800-53 (AC-6): Least Privilege",
        "SOC2": "SOC 2 CC6.3: Logical Access - Authorization"
    },
    "assume_role": {
        "CIS": "CIS AWS 1.4: Ensure access keys are rotated",
        "NIST": "NIST SP 800-53 (IA-5): Authenticator Management",
        "SOC2": "SOC 2 CC6.1: Logical Access - Credentials"
    }
}

def get_compliance_mapping(relation: str) -> dict:
    """Return the compliance controls for a specific graph edge relation."""
    return COMPLIANCE_MAPPING.get(relation, {
        "CIS": "N/A",
        "NIST": "N/A",
        "SOC2": "N/A"
    })