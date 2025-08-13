from enum import Enum
from dataclasses import dataclass

class Category(Enum):
    VULNERABILITY = "vulnerability"
    COMPLIANCE = "compliance"

@dataclass
class Finding:
    id: str
    cvss: str
    where: str
    description: str
    severity: str
    identification_date: str
    module: str
    category: Category
    requirements: str
    tool: str

@dataclass
class GitLeaksFinding(Finding):
    fingerprint: str
    rule_id: str
    entropy: str