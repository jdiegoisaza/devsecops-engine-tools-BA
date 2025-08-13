import os
import re
import hashlib
from datetime import datetime
from dataclasses import dataclass
from typing import List, Optional

from devsecops_engine_tools.engine_core.src.domain.model.finding import Finding, Category
from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.gateway.gateway_deserealizator import DeseralizatorGateway
from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.gateway.devops_platform_gateway import (
    DevopsPlatformGateway
)

@dataclass
class SecretScanDeserealizator(DeseralizatorGateway):

    def _generate_hash(self, text: str) -> str:
        return hashlib.sha256(text.encode('utf-8')).hexdigest()[:8]

    def get_list_vulnerability(self, results_scan_list: List[dict], devops_gateway: DevopsPlatformGateway) -> List[Finding]:
        print(f"Vulnerabilities to deserialize:\n{results_scan_list}")
        list_open_vulnerabilities = []
        for result in results_scan_list:
            where_text, line = self.get_where_correctly(result, devops_gateway)
            hash_id = devops_gateway.get_variable("REPOSITORY") + where_text + line
            vulnerability_open = Finding(
                id=self._generate_hash(hash_id),
                cvss=None,
                where=f"{where_text}-Line {line}",
                description="Sensitive information in source code",
                severity="critical",
                identification_date=datetime.now().strftime("%d%m%Y"),
                module="engine_secret",
                category=Category.VULNERABILITY,
                requirements=result.get("DetectorName"),
                tool="Trufflehog",
            )
            list_open_vulnerabilities.append(vulnerability_open)
        return list_open_vulnerabilities
    
    def get_where_correctly(self, result: dict, devops_gateway: DevopsPlatformGateway):
        line = str(result.get("SourceMetadata").get("Data").get("Filesystem").get("line") or "Multiline")
        original_where = str(result.get("SourceMetadata").get("Data").get("Filesystem").get("file"))
        operative_system = os.environ.get('AGENT_OS')
        if re.search(r'Linux', operative_system):
            original_where = original_where.replace("\\", "/")
        
        directory = devops_gateway.get_variable("PATH_DIRECTORY")
        path_remove = directory or ""
        where_text = original_where.replace(path_remove, "")
        return where_text, line
