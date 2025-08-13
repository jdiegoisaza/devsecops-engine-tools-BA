from devsecops_engine_tools.engine_core.src.domain.model.gateway.devops_platform_gateway import (
    DevopsPlatformGateway,
)

import datetime


class HandleRemoteConfigPatterns:
    def __init__(
        self,
        tool_remote: DevopsPlatformGateway,
        dict_args,
    ):
        self.tool_remote = tool_remote
        self.dict_args = dict_args

    def get_remote_config(self, file_path):
        """
        Get remote configuration
        Return: dict: Remote configuration
        """
        return self.tool_remote.get_remote_config(
            self.dict_args["remote_config_repo"], file_path
        )

    def get_variable(self, variable):
        """
        Get variable.

        Returns:
            dict: Remote variable.
        """
        return self.tool_remote.get_variable(variable)
    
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

    
    def handle_skip_tool(self, exclusions, pipeline_name):
        """
        Handle skip tool.

        Return: bool: True -> skip tool, False -> not skip tool.
        """
        repo_id = self.get_repo_id(pipeline_name)


        skip_tool_limit_date = None
        
        if ((pipeline_name in exclusions and 
             exclusions[pipeline_name].get("SKIP_TOOL", False) and
             (exclusions[pipeline_name].get("SKIP_TOOL_LIMIT_DATE") and 
              datetime.datetime.strptime(exclusions[pipeline_name]["SKIP_TOOL_LIMIT_DATE"], "%d%m%Y") > datetime.datetime.now()))
            or 
            (repo_id in exclusions and
             exclusions[repo_id].get("SKIP_TOOL", False) and
             (exclusions[repo_id].get("SKIP_TOOL_LIMIT_DATE") and 
              datetime.datetime.strptime(exclusions[repo_id]["SKIP_TOOL_LIMIT_DATE"], "%d%m%Y") > datetime.datetime.now()))):
        
            if pipeline_name in exclusions and exclusions[pipeline_name].get("SKIP_TOOL_LIMIT_DATE"):
                skip_tool_limit_date = datetime.datetime.strptime(exclusions[pipeline_name]["SKIP_TOOL_LIMIT_DATE"], "%d%m%Y")
            elif repo_id in exclusions and exclusions[repo_id].get("SKIP_TOOL_LIMIT_DATE"):
                skip_tool_limit_date = datetime.datetime.strptime(exclusions[repo_id]["SKIP_TOOL_LIMIT_DATE"], "%d%m%Y")
        
            print(f"##[Info] Skipping tool {self.dict_args['tool']} for repository {pipeline_name} due to exclusion configuration. Limit date: {skip_tool_limit_date}")
            return True
        else:
            return False

    def process_handle_skip_tool(self):
        """
        Process handle skip tool.

        Return: bool: True -> skip tool, False -> not skip tool.
        """
        release_name = self.get_variable("release_name")
        return self.handle_skip_tool(
            self.get_remote_config("SCA/CONTAINER/Exclusions/Exclusions.json"),
            release_name if release_name else self.get_variable("pipeline_name"),
        )