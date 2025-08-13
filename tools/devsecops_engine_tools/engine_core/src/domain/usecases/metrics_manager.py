from devsecops_engine_tools.engine_core.src.domain.model.gateway.devops_platform_gateway import (
    DevopsPlatformGateway,
)
from devsecops_engine_tools.engine_core.src.domain.model.gateway.metrics_manager_gateway import (
    MetricsManagerGateway,
)
from devsecops_engine_tools.engine_core.src.domain.model.input_core import InputCore
from devsecops_engine_utilities.utils.logger_info import log_records
from devsecops_engine_tools.engine_core.src.infrastructure.helpers.util import (
    define_env,
)
from devsecops_engine_tools.engine_core.src.domain.usecases.Devlake import insert_json_to_devlake

from datetime import datetime
import json
import os


class MetricsManager:
    def __init__(
        self,
        devops_platform_gateway: DevopsPlatformGateway,
        metrics_manager_gateway: MetricsManagerGateway,
    ):
        self.devops_platform_gateway = devops_platform_gateway
        self.metrics_manager_gateway = metrics_manager_gateway

    def process(
        self, config_tool: any, input_core: InputCore, dict_args: any, scan_result: any
    ):
        execution_id = (
            self.devops_platform_gateway.get_variable("release_id")
            if input_core.stage_pipeline == "Release"
            else self.devops_platform_gateway.get_variable("build_execution_id")
        )

        scope_pipeline = input_core.scope_pipeline
        pull_request_id = self.devops_platform_gateway.get_variable("pull_request_id")
        if (pull_request_id != "" and pull_request_id is not None):
            scope_pipeline = self.devops_platform_gateway.get_variable("bv_repository_name")

        base_directory = os.path.expanduser("/tmp/log_engine_tools")
        file_path = f"{base_directory}/{scope_pipeline}.json"
        base_directory_path = os.path.expanduser(base_directory)
        
        if not os.path.exists(base_directory_path):
            os.makedirs(base_directory_path)
        else:
            if os.path.exists(file_path):
                os.remove(file_path)
        with open(
            file_path,
            "x",
        ) as file:
            body = {
                "id": execution_id,
                "date": datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'),
                "component": scope_pipeline,
                "stage": input_core.stage_pipeline,
                "check_type": dict_args["tool"],
                "environment": define_env(
                    self.devops_platform_gateway.get_variable("environment"),
                    self.devops_platform_gateway.get_variable("branch_name"),
                ),
                "events": log_records,
                "scan_result": scan_result,
            }
            if dict_args["tool_name"] == "gitleaks":
                body["check_type"] = "gitleaks"

            json.dump(body, file)
            print(f"Metrics file: {file_path}")

        # self.metrics_manager_gateway.send_metrics(
        #     config_tool, dict_args["tool"], file_path
        # )

        insert_json_to_devlake(file_path)