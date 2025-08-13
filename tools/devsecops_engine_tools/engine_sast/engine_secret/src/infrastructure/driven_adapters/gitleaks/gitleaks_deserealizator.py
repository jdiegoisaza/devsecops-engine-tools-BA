import os
import re
from datetime import datetime
from dataclasses import dataclass
from typing import List
from devsecops_engine_tools.engine_core.src.domain.model.finding import Finding, Category, GitLeaksFinding
from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.gateway.gateway_deserealizator import DeseralizatorGateway
from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.gateway.devops_platform_gateway import DevopsPlatformGateway

@dataclass
class GitleaksScanDeserealizator(DeseralizatorGateway):

    def get_list_vulnerability(self, results_scan_list: List[dict], devops_gateway: DevopsPlatformGateway) -> List[Finding]:
        list_open_vulnerabilities = []
        for result in results_scan_list:
            where_text, line, fingerprint_text, entropy_text = self.get_where_correctly(result, devops_gateway)
            
            vulnerability_open = GitLeaksFinding(
                id=fingerprint_text,
                cvss=None,
                where=f"{where_text}-Line {line}",
                description="Sensitive information in source code",
                severity="critical",
                identification_date=datetime.now().strftime("%d%m%Y"),
                module="engine_gitleaks",
                category=Category.VULNERABILITY,
                requirements=result.get("RuleID"),
                tool="Gitleaks",
                rule_id= result.get("RuleID"),
                fingerprint=fingerprint_text,
                entropy=entropy_text

            )
            list_open_vulnerabilities.append(vulnerability_open)
        return list_open_vulnerabilities
    
    def get_where_correctly(self, result: dict, devops_gateway: DevopsPlatformGateway):
        line = str(result.get("StartLine") or "Multiline")
        original_where = str(result.get("File"))
        original_fingerprint = str(result.get("Fingerprint"))
        operative_system = os.environ.get('AGENT_OS')
        if re.search(r'Linux', operative_system):
            original_where = original_where.replace("\\", "/")
            original_fingerprint = original_fingerprint.replace("\\", "/")
        
        directory = devops_gateway.get_variable("PATH_DIRECTORY")
        path_remove = directory or ""
        where_text = original_where.replace(path_remove, "")
        fingerprint_text = original_fingerprint.replace(path_remove, "")
        entropy_text = result.get("Entropy")
        return where_text, line, fingerprint_text, entropy_text