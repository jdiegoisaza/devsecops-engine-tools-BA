from devsecops_engine_tools.engine_core.src.domain.model.input_core import InputCore
from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.DeserializeConfigTool import (
    DeserializeConfigTool,
    GitLeaksDeserializeConfigTool,
)
from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.gateway.tool_gateway import (
    ToolGateway,
)
from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.gateway.gateway_deserealizator import (
    DeseralizatorGateway,
)
from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.gateway.devops_platform_gateway import (
    DevopsPlatformGateway,
)
from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.gateway.git_gateway import (
    GitGateway,
)

from devsecops_engine_tools.engine_sast.engine_secret.src.infrastructure.driven_adapters.gitleaks.gitleaks_cmdb import (
    Cmdb,
)

from devsecops_engine_tools.engine_sast.engine_secret.src.domain.usecases.set_input_core import (
    SetInputCore,
)

from devsecops_engine_tools.engine_sast.engine_secret.src.domain.usecases.handle_remote_config_patterns import (
    HandleRemoteConfigPatterns,
)

import re
import datetime

class SecretScan:
    def __init__(
        self,
        tool_gateway: ToolGateway,
        devops_platform_gateway: DevopsPlatformGateway,
        tool_deserialize: DeseralizatorGateway,
        git_gateway: GitGateway,
    ):
        self.tool_gateway = tool_gateway
        self.devops_platform_gateway = devops_platform_gateway
        self.tool_deserialize = tool_deserialize
        self.git_gateway = git_gateway

    def process(self, dict_args, tool):
        tool = str(tool).lower()
        is_gitleaks_tool_in_dict_args = dict_args.get("tool_name").lower() == "gitleaks"
        if is_gitleaks_tool_in_dict_args:
            init_config_tool = self.devops_platform_gateway.get_remote_config(
                dict_args["remote_config_repo"],
                "SAST/Secret_Scan/GitLeaks/configTools.json",
            )
            config_tool = self.complete_config_tool(init_config_tool, tool)
            exclusions = self.devops_platform_gateway.get_remote_config(
                dict_args["remote_config_repo"],
                "SAST/Secret_Scan/GitLeaks/Exclusions/Exclusions.json",
            )
            
            repository_code_cmdb = self.extract_code(config_tool.scope_pipeline, cmdb_format=True)

            cmdb = Cmdb()
            cmdb_base_url = self.devops_platform_gateway.get_variable("CMDB_BASE_URL")
            cmdb_api_key = self.devops_platform_gateway.get_variable("CMDB_API_KEY")
            is_legacy = cmdb.fetch_graphql_data(
                cmdb_base_url, cmdb_api_key, repository_code_cmdb
            )
            if is_legacy:
                config_tool.level_compliance = config_tool.level_compliance_legacy
            else:
                config_tool.level_compliance = config_tool.level_compliance

        else:
            init_config_tool = self.devops_platform_gateway.get_remote_config(
                dict_args["remote_config_repo"],
                "SAST/Secret_Scan/TRUFFLEHOG/configTools.json",
            )
            config_tool = self.complete_config_tool(init_config_tool, tool)
            exclusions = self.devops_platform_gateway.get_remote_config(
                dict_args["remote_config_repo"],
                "SAST/Secret_Scan/TRUFFLEHOG/Exclusions/Exclusions.json",
            )

        repository_code = self.extract_code(config_tool.scope_pipeline)
        handle_remote_config_patterns = HandleRemoteConfigPatterns(
            exclusions, config_tool.scope_pipeline, repository_code, tool
        )

        skip_tool = handle_remote_config_patterns.skip_from_exclusion()

        set_input_core = SetInputCore(
            init_config_tool,
            exclusions,
            config_tool.scope_pipeline,
            dict_args["tool_name"].upper(),
            repository_code,
        )
        totalized_exclusions = set_input_core.get_exclusions()

        finding_list = []
        if skip_tool is False:
            self.tool_gateway.install_tool(
                self.devops_platform_gateway.get_variable("OS"),
                self.devops_platform_gateway.get_variable("TEMP_DIRECTORY"),
            )
            if (
                dict_args.get("tool_name")
                and dict_args["tool_name"].lower() != "gitleaks"
            ):
                files_pullrequest = self.git_gateway.get_files_pull_request(
                    self.devops_platform_gateway.get_variable("PATH_DIRECTORY"),
                    self.devops_platform_gateway.get_variable("TARGET_BRANCH"),
                    config_tool.target_branches,
                    self.devops_platform_gateway.get_variable("SOURCE_BRANCH"),
                    self.devops_platform_gateway.get_variable("ACCESS_TOKEN"),
                )
            else:
                files_pullrequest = {}
            
            print(f"\nPull request files:\n{files_pullrequest}")
            finding_list = self.tool_deserialize.get_list_vulnerability(
                self.tool_gateway.run_tool_secret_scan(
                    files_pullrequest,
                    exclusions,
                    self.devops_platform_gateway.get_variable("OS"),
                    self.devops_platform_gateway.get_variable("WORK_FOLDER"),
                    self.devops_platform_gateway.get_variable("PATH_DIRECTORY"),
                    config_tool.number_threads,
                ),
                self.devops_platform_gateway,
            )
            print(f"\nFinding list:\n{finding_list}")
            print(f"\nExclusions list:\n{totalized_exclusions}")

        input_core = InputCore(
            totalized_exclusions,
            threshold_defined=config_tool.level_compliance,
            path_file_results=finding_list,
            custom_message_break_build=config_tool.message_info_sast_build,
            scope_pipeline=config_tool.scope_pipeline,
            stage_pipeline="Build",
        )
        return finding_list, input_core

    def complete_config_tool(self, data_file_tool, tool):
        if tool == "gitleaks":
            config_tool = GitLeaksDeserializeConfigTool(
                json_data=data_file_tool, tool=tool
            )
        else:
            config_tool = DeserializeConfigTool(json_data=data_file_tool, tool=tool)

        config_tool.scope_pipeline = self.devops_platform_gateway.get_variable(
            "REPOSITORY"
        )
        return config_tool
    
    def extract_code(self, code, cmdb_format=False):
        if cmdb_format:
            match = re.search(r"\d+", code)
            if match:
                return match.group(0)
            return None
        else:
            return code.split("_")[0]
