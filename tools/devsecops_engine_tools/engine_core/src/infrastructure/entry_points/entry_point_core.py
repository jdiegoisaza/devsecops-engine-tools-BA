import argparse
import sys
from devsecops_engine_tools.engine_core.src.domain.usecases.break_build import (
    BreakBuild,
)
from devsecops_engine_tools.engine_core.src.domain.usecases.handle_scan import (
    HandleScan,
)
from devsecops_engine_tools.engine_core.src.domain.usecases.metrics_manager import (
    MetricsManager,
)
from devsecops_engine_utilities.utils.printers import (
    Printers,
)


def get_inputs_from_cli(args):
    parser = argparse.ArgumentParser()
    parser.add_argument("--remote_config_repo", type=str, required=True, help="")
    parser.add_argument(
        "--tool",
        choices=[
            "engine_iac",
            "engine_dast",
            "engine_secret",
            "engine_dependencies",
            "engine_container",
            "engine_container_ci",
            "engine_function",
        ],
        type=str,
        required=True,
        help="",
    )
    parser.add_argument("--tool_name", type=str, required=False, help="Name of the tool")
    parser.add_argument("--folder_path", type=str, required=False, help="")
    parser.add_argument(
        "--environment", choices=["dev", "qa", "pdn"], type=str, required=True, help=""
    )
    parser.add_argument(
        "--platform", choices=["eks", "openshift"], type=str, required=False, help=""
    )
    parser.add_argument(
        "--use_secrets_manager",
        choices=["true", "false"],
        type=str,
        required=False,
        help="",
    )
    parser.add_argument(
        "--use_vulnerability_management",
        choices=["true", "false"],
        type=str,
        required=False,
        help="",
    )
    parser.add_argument(
        "--send_metrics",
        choices=["true", "false"],
        type=str,
        required=False,
        help="",
    )
    parser.add_argument("--token_cmdb", required=False, help="")
    parser.add_argument("--token_vulnerability_management", required=False, help="")
    parser.add_argument("--token_engine_container", required=False, help="")
    parser.add_argument("--token_engine_dependencies", required=False, help="")
    parser.add_argument("--use_remote_org",choices=["true", "false"], type=str, required=False,help="Indicates if use remote organizacion config")
    parser.add_argument("--remote_config_url", type=str, required=False, help="AZDO Org URL")
    parser.add_argument("--remote_config_proj", type=str, required=False, help="Project Name of Remote Config Repo in AZDO Org")
    parser.add_argument("--remote_config_pat", type=str, required=False, help="Personal Access Token of AZDO Org")
    args = parser.parse_args()
    return {
        "remote_config_repo": args.remote_config_repo,
        "tool": args.tool,
        "tool_name": args.tool_name,
        "folder_path": args.folder_path,
        "environment": args.environment,
        "platform": args.platform,
        "use_secrets_manager": args.use_secrets_manager,
        "use_vulnerability_management": args.use_vulnerability_management,
        "send_metrics": args.send_metrics,
        "token_cmdb": args.token_cmdb,
        "token_vulnerability_management": args.token_vulnerability_management,
        "token_engine_container": args.token_engine_container,
        "token_engine_dependencies": args.token_engine_dependencies,
        "use_remote_org": args.use_remote_org,
        "remote_config_url": args.remote_config_url,
        "remote_config_proj": args.remote_config_proj,
        "remote_config_pat": args.remote_config_pat
    }


def init_engine_core(
    vulnerability_management_gateway: any,
    secrets_manager_gateway: any,
    devops_platform_gateway: any,
    print_table_gateway: any,
    metrics_manager_gateway: any,
):
    Printers.print_logo_tool()
    args = get_inputs_from_cli(sys.argv[1:])

    if ("use_remote_org" in args and args["use_remote_org"] == "true"):
        devops_platform_gateway.use_remote_org = True
        devops_platform_gateway.remote_org = args["remote_config_url"]
        devops_platform_gateway.remote_proj = args["remote_config_proj"].replace('\"','')
        devops_platform_gateway.remote_pat = args["remote_config_pat"]

    config_tool = devops_platform_gateway.get_remote_config(
        args["remote_config_repo"], "/resources/ConfigTool.json"
    )

    if config_tool[args["tool"].upper()]["ENABLED"] == "true":
        findings_list, input_core = HandleScan(
            vulnerability_management_gateway,
            secrets_manager_gateway,
            devops_platform_gateway,
        ).process(args, config_tool)

        scan_result = BreakBuild(devops_platform_gateway, print_table_gateway).process(
            findings_list,
            input_core,
        )
        if args["send_metrics"] == "true":
            MetricsManager(devops_platform_gateway, metrics_manager_gateway).process(
                config_tool, input_core, args, scan_result
            )
    else:
        print(
            devops_platform_gateway.message(
                "warning",
                "DevSecOps Engine Tool - {0} in maintenance...".format(args["tool"]),
            )
        )
