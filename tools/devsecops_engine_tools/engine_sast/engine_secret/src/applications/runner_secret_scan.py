import traceback
from devsecops_engine_tools.engine_sast.engine_secret.src.infrastructure.entry_points.entry_point_tool import (
    engine_secret_scan,
)
from devsecops_engine_tools.engine_sast.engine_secret.src.infrastructure.driven_adapters.azure_devops.azure_devops import (
    AzureDevops,
)
from devsecops_engine_tools.engine_sast.engine_secret.src.infrastructure.driven_adapters.trufflehog.trufflehog_run import (
    TrufflehogRun,
)

from devsecops_engine_tools.engine_sast.engine_secret.src.infrastructure.driven_adapters.trufflehog.trufflehog_deserealizator import (
    SecretScanDeserealizator,
)
from devsecops_engine_tools.engine_sast.engine_secret.src.infrastructure.driven_adapters.gitleaks.gitleaks_run import (
    GitleaksRun,
)
from devsecops_engine_tools.engine_sast.engine_secret.src.infrastructure.driven_adapters.gitleaks.gitleaks_deserealizator import (
    GitleaksScanDeserealizator,
)
from devsecops_engine_tools.engine_sast.engine_secret.src.infrastructure.driven_adapters.git_cli.git_run import (
    GitRun,
)


def runner_secret_scan(dict_args, tool):
    try:
        devops_platform_gateway = AzureDevops()
        tool_deserealizator = SecretScanDeserealizator()
        git_gateway = GitRun()
        tool_gateway = None
        if tool == "TRUFFLEHOG":
            tool_gateway = TrufflehogRun()
        if tool == "GITLEAKS":
            tool_gateway = GitleaksRun(dict_args)
            tool_deserealizator = GitleaksScanDeserealizator()
        if "use_remote_org" in dict_args and dict_args["use_remote_org"] == "true":
            devops_platform_gateway.use_remote_org = True
            devops_platform_gateway.remote_org = dict_args["remote_config_url"]
            devops_platform_gateway.remote_proj = dict_args[
                "remote_config_proj"
            ].replace('"', "")
            devops_platform_gateway.remote_pat = dict_args["remote_config_pat"]
        return engine_secret_scan(
            devops_platform_gateway=devops_platform_gateway,
            tool_gateway=tool_gateway,
            dict_args=dict_args,
            tool=tool,
            tool_deserealizator=tool_deserealizator,
            git_gateway=git_gateway,
        )
    except Exception as e:
        traceback.print_exc()
        raise Exception(f"Error engine_secret : {str(e)}")


if __name__ == "__main__":
    runner_secret_scan()
