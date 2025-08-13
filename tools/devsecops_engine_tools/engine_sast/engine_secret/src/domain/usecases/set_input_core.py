from devsecops_engine_tools.engine_core.src.domain.model.input_core import InputCore
from devsecops_engine_tools.engine_core.src.domain.model.threshold import Threshold
from devsecops_engine_tools.engine_core.src.domain.model.exclusions import Exclusions

class SetInputCore:
    def __init__(self, remote_config, exclusions, pipeline_name, tool, repo_id):
        self.remote_config = remote_config
        self.exclusions = exclusions
        self.pipeline_name = pipeline_name
        self.tool = tool
        self.repo_id = repo_id

    def get_exclusions(self):
        list_exclusions = []
        for key, value in self.exclusions.items():
            if (key == "All") or (key == self.pipeline_name) or (key == self.repo_id):
                if value.get(self.tool, 0):
                    exclusions = [
                        Exclusions(
                            id=item.get("id", ""),
                            where=item.get("where", ""),
                            cve_id=item.get("rule_id", ""),
                            create_date=item.get("create_date", ""),
                            expired_date=item.get("expired_date", ""),
                            severity=item.get("severity", ""),
                            hu=item.get("hu", ""),
                            treatment=item.get("treatment", "Risk acceptance")
                        )
                        for item in value[self.tool]
                    ]
                    list_exclusions.extend(exclusions)
        return list_exclusions
    
