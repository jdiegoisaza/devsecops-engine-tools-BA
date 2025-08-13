from devsecops_engine_tools.engine_core.src.infrastructure.driven_adapters.azure.azure_devops import (
    AzureDevops,
)
from devsecops_engine_tools.engine_sca.engine_dependencies.src.infrastructure.driven_adapters.xray_tool.xray_manager_scan import (
    XrayScan,
)
from devsecops_engine_tools.engine_sca.engine_dependencies.src.infrastructure.driven_adapters.xray_tool.xray_deserialize_output import (
    XrayDeserializator,
)
from devsecops_engine_tools.engine_sca.engine_dependencies.src.infrastructure.entry_points.entry_point_tool import (
    init_engine_dependencies,
)


def runner_engine_dependencies(dict_args, config_tool, token):
    try:
        if config_tool["ENGINE_DEPENDENCIES"]["TOOL"] == "XRAY":
            tool_run = XrayScan()
            tool_deserializator = XrayDeserializator()


        tool_remote = AzureDevops()
        if ("use_remote_org" in dict_args and dict_args["use_remote_org"] == "true"):
            tool_remote.use_remote_org = True
            tool_remote.remote_org = dict_args["remote_config_url"]
            tool_remote.remote_proj = dict_args["remote_config_proj"].replace('\"','')
            tool_remote.remote_pat = dict_args["remote_config_pat"]
        return init_engine_dependencies(
            tool_run,
            tool_remote,
            tool_deserializator,
            dict_args,
            token,
            config_tool["ENGINE_DEPENDENCIES"]["TOOL"],
        )

    except Exception as e:
        raise Exception(f"Error SCAN engine dependencies : {str(e)}")


if __name__ == "__main__":
    runner_engine_dependencies()
