
import datetime

class HandleRemoteConfigPatterns:
    def __init__(
        self,
        exclusions,
        pipeline_name,
        tool
    ):
        self.exclusions = exclusions
        self.pipeline_name = pipeline_name
        self.tool = tool

    def get_repo_id(self, pipeline_name):
        """
        Get repository ID.

        Returns:
            str: Repository ID.
        """
        try:
            repo_code = pipeline_name.split("_")[0]
            return repo_code
        except Exception as e:
            print(f"##[Warning] Error getting repository ID for skip_tool: {e}")
            return ""

        
    def skip_from_exclusion(self):
        """
        Handle skip tool.

        Return: bool: True -> skip tool, False -> not skip tool.
        """
        skip_tool_limit_date = None

        repo_id = self.get_repo_id(self.pipeline_name)
        
        if ((self.pipeline_name in self.exclusions and 
             self.exclusions[self.pipeline_name].get("SKIP_TOOL", False) and
             (self.exclusions[self.pipeline_name].get("SKIP_TOOL_LIMIT_DATE") and 
              datetime.datetime.strptime(self.exclusions[self.pipeline_name]["SKIP_TOOL_LIMIT_DATE"], "%d%m%Y") > datetime.datetime.now()))
            or 
            (repo_id in self.exclusions and
             self.exclusions[repo_id].get("SKIP_TOOL", False) and
             (self.exclusions[repo_id].get("SKIP_TOOL_LIMIT_DATE") and 
              datetime.datetime.strptime(self.exclusions[repo_id]["SKIP_TOOL_LIMIT_DATE"], "%d%m%Y") > datetime.datetime.now()))):
        
            if self.pipeline_name in self.exclusions and self.exclusions[self.pipeline_name].get("SKIP_TOOL_LIMIT_DATE"):
                skip_tool_limit_date = datetime.datetime.strptime(self.exclusions[self.pipeline_name]["SKIP_TOOL_LIMIT_DATE"], "%d%m%Y")
            elif repo_id in self.exclusions and self.exclusions[repo_id].get("SKIP_TOOL_LIMIT_DATE"):
                skip_tool_limit_date = datetime.datetime.strptime(self.exclusions[repo_id]["SKIP_TOOL_LIMIT_DATE"], "%d%m%Y")
        
            print(f"##[Info] Skipping tool {self.tool} for repository {self.pipeline_name} due to exclusion configuration. Limit date: {skip_tool_limit_date}")
            return True
        else:
            return False