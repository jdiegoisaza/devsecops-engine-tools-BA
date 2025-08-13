from devsecops_engine_tools.engine_sca.engine_dependencies.src.domain.usecases.dependencies_sca_scan import (
    DependenciesScan,
)
from devsecops_engine_tools.engine_sca.engine_dependencies.src.domain.usecases.set_input_core import (
    SetInputCore,
)
from devsecops_engine_tools.engine_sca.engine_dependencies.src.domain.usecases.handle_remote_config_patterns import (
    HandleRemoteConfigPatterns,
)
from devsecops_engine_tools.engine_sca.engine_dependencies.src.domain.usecases.find_mono_repos import (
    FindMonoRepos,
)
from devsecops_engine_tools.engine_sca.engine_dependencies.src.domain.usecases.find_artifacts import (
    FindArtifacts,
)

import os
import sys


def init_engine_dependencies(
    tool_run, tool_remote, tool_deserializator, dict_args, token, tool
):
    sys.stdout.reconfigure(encoding="utf-8")

    remote_config = tool_remote.get_remote_config(
        dict_args["remote_config_repo"], "SCA/DEPENDENCIES/configTools.json"
    )
    exclusions = tool_remote.get_remote_config(
        dict_args["remote_config_repo"], "SCA/DEPENDENCIES/Exclusions/Exclusions.json"
    )
    pipeline_name = tool_remote.get_variable("pipeline_name")
    agent_directory = tool_remote.get_variable("agent_directory")
    print(f"Pipeline name: {pipeline_name}")
    print(f"Agent directory: {agent_directory}")
    repo_id = None
    if tool_remote.get_variable("pull_request_id") is not None:
        print("##[warning]PullRequest Scanning ON")
        repo_id = tool_remote.get_variable("bv_repository_name").split("_")[0]
    else:
        print("##[warning]PullRequest Scanning OFF")
    print(f"Repo ID: {repo_id}")
    handle_remote_config_patterns = HandleRemoteConfigPatterns(
        remote_config, exclusions, pipeline_name, agent_directory, repo_id, tool
    )
    skip_flag = handle_remote_config_patterns.skip_from_exclusion()
    scan_flag = handle_remote_config_patterns.ignore_analysis_pattern()
    dependencies_scanned = None
    deserialized = []
    input_core = SetInputCore(remote_config, exclusions, pipeline_name, tool, repo_id)

    if scan_flag and not (skip_flag):
        find_mono_repo = FindMonoRepos(pipeline_name)
        mr_path = find_mono_repo.find_mono_repo()
        agent_path = handle_remote_config_patterns.different_working_directory()
        current_path = os.getcwd()
        dependencies_scan_path = None
        BuildTask_Type = os.getenv("BuildTask")
        if BuildTask_Type is not None:
            print(f"##[info] Se encontro variable BuildTask con valor {BuildTask_Type}")
            if BuildTask_Type == "Gradle":
                dependencies_scan_path = os.getenv("DEPENDENCIES_PATH_GRADLE")
            elif BuildTask_Type == "Maven":
                dependencies_scan_path = os.getenv("DEPENDENCIES_PATH_MAVEN")

        if dependencies_scan_path is not None:
            current_path = dependencies_scan_path
        elif agent_path != current_path:
            current_path = agent_path
        elif mr_path != current_path:
            current_path = mr_path
        
        print(f"Final current path: {current_path}")

        bypass_limits_flag = handle_remote_config_patterns.bypass_archive_limits()
        pattern = handle_remote_config_patterns.excluded_files()

        find_artifacts = FindArtifacts(current_path, pattern)
        dir_to_scan_path = find_artifacts.find_artifacts()
        print(f"Artifacts: {find_artifacts}")
        print(f"Path to scan: {dir_to_scan_path}")
        dependencies_sca_scan = DependenciesScan(
            tool_run,
            tool_deserializator,
            remote_config,
            dir_to_scan_path,
            bypass_limits_flag,
            token,
        )
        dependencies_scanned = dependencies_sca_scan.process()
        if dependencies_scanned:
            deserialized = dependencies_sca_scan.deserializator(dependencies_scanned)
    else:
        print("Dependencies were not scanned due to exlusions policies.")
    core_input = input_core.set_input_core(dependencies_scanned)
    
    return deserialized, core_input
