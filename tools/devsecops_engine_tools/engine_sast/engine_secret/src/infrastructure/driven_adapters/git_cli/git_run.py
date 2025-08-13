from dataclasses import dataclass
import os
import git
from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.gateway.git_gateway import GitGateway
from devsecops_engine_utilities.utils.logger_info import MyLogger
from devsecops_engine_utilities import settings

logger = MyLogger.__call__(**settings.SETTING_LOGGER).get_logger()

@dataclass
class GitRun(GitGateway):

    def get_files_pull_request(self, sys_working_dir, target_branch, config_target_branch, source_branch, access_token):
        try:
            if target_branch not in config_target_branch:
                print("\nThe target branch selected is not a valid target branch")
                return []
            os.chdir(sys_working_dir)
            url_origin = os.popen('git remote get-url origin').read()
            print(f'REPO URL: {url_origin}')
            if "azure" not in url_origin:
                print("Host de repositorio no soportado...")
            url_origin = url_origin.split("@")[1] if "@" in url_origin else url_origin.replace('https://','')
            print(f'REPO URL MOD: {url_origin}')
            url_origin = f"https://{access_token}@{url_origin}"
            os.system("git remote remove origin")
            os.system(f"git remote add origin {url_origin}")
            repository = git.Repo(sys_working_dir)
            source_branch = self.get_git_source_branch(repository, source_branch)
            if source_branch != None:
                print(f'SourceBranch -> {source_branch} and TargetBranch -> {target_branch}')
                diff = repository.git.diff(f"origin/{source_branch}..origin/{target_branch}", name_only=True)
                if diff:
                    diff_files = diff.strip().split("\n")
                print("Pull Requests Associated Files:",len(diff_files))
                return diff_files
        except Exception as e:
            logger.warning(f"Error getting files PullRequest: {e}")
            return []
    
    def get_git_source_branch(self, repository, source_branch):
        try:            
            repository.remotes.origin.fetch()
            source_branch = source_branch.replace("refs/heads/", "")
            return source_branch
        except Exception as e:
            logger.warning(f"Error getting branches: {e}")
            return None