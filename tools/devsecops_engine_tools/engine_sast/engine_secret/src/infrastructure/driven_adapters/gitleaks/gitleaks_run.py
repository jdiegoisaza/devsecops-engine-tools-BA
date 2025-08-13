import json
import re
import subprocess
import requests
import tarfile
import shutil
import concurrent.futures
import os
import base64
from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.gateway.tool_gateway import ToolGateway
from devsecops_engine_tools.engine_sast.engine_secret.src.infrastructure.driven_adapters.azure_devops.azure_devops import (
    AzureDevops
    )


class GitleaksRun(ToolGateway):
    def __init__(self, dict_args):
        self.devops_platform_gateway = AzureDevops()
        self.dict_args = dict_args

    def install_tool(self, agent_os, agent_temp_dir) -> any:
        version = self.get_latest_tool_version_from_github()
        if (version is None):
            version = self.get_latest_tool_version_from_github_api()
        download_url = f"https://github.com/zricethezav/gitleaks/releases/download/v{version}/{self.get_download_file_name(agent_os, version)}"
        reg_exp_os = r'Windows'
        check_os = re.search(reg_exp_os, agent_os)
        if check_os:
            self.run_install_win(agent_os, download_url, agent_temp_dir)
        else:
            command = (
                f"gitleaks --version"
            )
            result = subprocess.run(command, capture_output=True, shell=True)
            output = result.stderr.strip()
            reg_exp = r'not found'
            check_tool = re.search(reg_exp, output.decode('utf-8'))
            if check_tool:
                self.run_install(agent_os, download_url, agent_temp_dir)
                
    def run_install(self, agent_os, download_url, agent_temp_dir):  
        temp = self.download_tool(download_url, agent_temp_dir)
        print(f"##[info] Downloading {download_url}")
        extracted_tool_location = os.path.join(self.extract_tar(temp, agent_temp_dir), self.get_gitleaks_executable_file_name(agent_os))
        cached_tool_directory = '/usr/local/bin'
        os.makedirs(cached_tool_directory, exist_ok=True)
        cached_tool_full_path = os.path.join(cached_tool_directory, os.path.basename(extracted_tool_location))
        shutil.move(extracted_tool_location, cached_tool_full_path)
        print(f"##[info] Cached tool executable: {cached_tool_full_path}")
        os.chmod(cached_tool_full_path, 0o700)
        return cached_tool_full_path

    def get_download_file_name(self, agent_os, version):
        operating_system = agent_os
        architecture = self.devops_platform_gateway.get_variable('OS_ARCHITECTURE')
        if operating_system == 'Windows_NT' and architecture.lower() == 'x64':
            return f"gitleaks_{version}_windows_x64.zip"
        if operating_system == 'Windows_NT' and architecture.lower() == 'x86':
            return f"gitleaks_{version}_windows_x32.zip"
        if operating_system == 'Darwin' and architecture.lower() == 'x64':
            return f"gitleaks_{version}_darwin_x64.tar.gz"
        if operating_system == 'Linux' and architecture.lower() == 'x64':
            return f"gitleaks_{version}_linux_x64.tar.gz"
        if operating_system == 'Linux' and architecture.lower() == 'x86':
            return f"gitleaks_{version}_linux_x32.tar.gz"
        if operating_system == 'Linux' and architecture.lower() == 'arm':
            return f"gitleaks_{version}_linux_armv7.tar.gz"
        raise ValueError(f"OS/Arch not supported: {operating_system}/{architecture}")

    
    def run_install_win(self, agent_os, download_url, agent_temp_dir):
            executable_file = self.get_gitleaks_executable_file_name(agent_os)
            command_complete = (
                "powershell -Command "
                "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; "
                f"New-Item -Path {agent_temp_dir} -ItemType Directory -Force; "
                f"Invoke-WebRequest -Uri {download_url} -OutFile {agent_temp_dir}/gitleaks.zip; "
                f"Expand-Archive -Path {agent_temp_dir}/gitleaks.zip -DestinationPath {agent_temp_dir}/gitleaks -Force; "
                "New-Item -Path C:/Gitleaks/bin -ItemType Directory -Force; "
                f"Copy-Item -Path {agent_temp_dir}/gitleaks/{executable_file} -Destination C:/Gitleaks/bin; "
                "$env:Path += ';C:/Gitleaks/bin'; "
                f"C:/Gitleaks/bin/{executable_file} --version"
            )
            process = subprocess.Popen(command_complete, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=True)
            process.communicate()
    
    def run_tool_secret_scan(self, files_commits, exclude_paths, agent_os, agent_work_folder, sys_working_dir, num_threads):
        executable_file = self.get_gitleaks_executable_file_name(agent_os)
        gitleaks_command = "gitleaks"
        if "Windows" in agent_os:
            gitleaks_command = f"C:/Gitleaks/bin/{executable_file}"
        with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as executor:
            results = executor.map(self.run_gitleaks, [gitleaks_command], [sys_working_dir])
        return self.decode_output(results)
    
    def run_gitleaks(self, gitleaks_command, sys_working_dir):
        config_file = self.download_file_from_azure_devops(self.dict_args['remote_config_repo'], '/SAST/Secret_Scan/GitLeaks/GitleaksUdmCombo_BAES.toml', sys_working_dir)
        # gitleaksignore_file = self.download_file_from_azure_devops(self.dict_args['remote_config_repo'], '/SAST/Secret_Scan/GitLeaks/.gitleaksignore', sys_working_dir)
        # self.replace_git_ignore(gitleaksignore_file, sys_working_dir)
        repository_name = self.devops_platform_gateway.get_variable('REPOSITORY')
        repository_name = os.path.split(repository_name.replace('\\', '/'))[-1]

        build_id = self.devops_platform_gateway.get_variable('BUILD_ID')
        report_path = f"{sys_working_dir}/{repository_name}_{build_id}_gitleaks.json"
        command = f'{gitleaks_command} dir "{sys_working_dir}" --config "{config_file}" --report-format json --report-path "{report_path}"  --no-banner --no-color --exit-code=99'
        result = subprocess.run(command, capture_output=True, shell=True, text=True)
        if result.stderr:
            print(f"STDERR GITLEAKS: {result.stderr}")
        if os.path.exists(report_path):
            with open(report_path, 'r') as file:
                scan_result = json.load(file)
            return scan_result
        else:
            return ''
    
    def decode_output(self, results):
        result = []
        for decode_output in results:
            if decode_output:
                if isinstance(decode_output, list):
                    for json_obj in decode_output:
                        if json_obj not in result:
                            result.append(json_obj)
                else:
                    print("##[Error] Error: decode_output is not a valid JSON list")
        return result
    def get_latest_tool_version_from_github(self):
        print("##[info] Querying GitHub latest release page")
        try:
            url = 'https://github.com/gitleaks/gitleaks/releases/latest'
            response = requests.get(url)
            if response.status_code != 200:
                raise ValueError("Cannot retrieve version")
            path = response.url
            version = path.split('/v')[1]
            if version.startswith('8'):
                print(f"##[info] Release info: {version}")
                return version
        except Exception as error:
            print(f"##[Error] Error fetching GitHub: {error}")
        return None

    def get_latest_tool_version_from_github_api(self):
        print("##[info] Querying GitHub API")
        try:
            url = 'https://api.github.com/repos/zricethezav/gitleaks/releases'
            response = requests.get(url)
            gitHubReleases = response.json()
            if not gitHubReleases:
                raise ValueError("Cannot retrieve version")
            # filter only gitleaks 8
            filtered_versions = [x for x in gitHubReleases if x['name'].startswith('v8')]
            # sort releases and get top release as latest
            sorted_versions = sorted(filtered_versions, key=lambda x: x['name'])
            version = sorted_versions[-1]['name']  
            version = version[1:]
            print(f"##[info] Release info: {version}")
            return version
        except Exception as error:
            print(f"##[Error] Error fetching GitHub: {error}")
            return None
        

    def get_gitleaks_executable_file_name(self, agent_os):
        if agent_os == 'Windows_NT':
            return 'gitleaks.exe'
        return 'gitleaks'
    
    def download_tool(self, url, agent_temp_dir):
        temp = os.path.join(agent_temp_dir, os.path.basename(url))
        response = requests.get(url)
        with open(temp, 'wb') as f:
            f.write(response.content)
        return temp

    def extract_tar(self, file_path, agent_temp_dir):
        base_name = os.path.splitext(os.path.splitext(os.path.basename(file_path))[0])[0]
        extract_path = os.path.join(agent_temp_dir, base_name)
        with tarfile.open(file_path, 'r:gz') as tar_ref:
            tar_ref.extractall(extract_path)
        return extract_path

    def download_file_from_azure_devops(self, repository, path, file_dir):
        if ("use_remote_org" in self.dict_args and self.dict_args["use_remote_org"] == "true"):
            team_collection_uri = self.dict_args["remote_config_url"]
            team_project = self.dict_args["remote_config_proj"]
            team_project = team_project.strip('"')
            personal_access_token = self.dict_args["remote_config_pat"]

        else:
            team_collection_uri = self.devops_platform_gateway.get_variable('TEAM_COLLECTION_URI')
            team_project = self.devops_platform_gateway.get_variable('TEAM_PROJECT')
            personal_access_token = self.devops_platform_gateway.get_variable('ACCESS_TOKEN')
            
        if team_collection_uri is None:
            raise ValueError("team_collection_uri is None")
        if team_project is None:
            raise ValueError("team_project is None")
        if personal_access_token is None:
            raise ValueError("personal_access_token is None")
        
        base_remote_url = (
            f"https://{team_collection_uri.rstrip('/').split('/')[-1].replace('.visualstudio.com','')}"
            f".visualstudio.com/{team_project}/_apis/git/repositories/{repository}/items?path={path}&api-version=6.0"
        )


        encoded_pat = base64.b64encode(f":{personal_access_token}".encode()).decode()
        headers = {
            'Authorization': f'Basic {encoded_pat}',
        }
        
        response = requests.get(base_remote_url, headers=headers)
        response.raise_for_status()
        
        output_file = os.path.join(file_dir, os.path.basename(path))
        with open(output_file, 'wb') as file:
            file.write(response.content)
        print(f"##[info] File downloaded to {output_file}")
        return output_file
    
    
    def replace_git_ignore(self, file_path, sys_working_dir):
        repository_name = self.devops_platform_gateway.get_variable('REPOSITORY')
            
        with open(file_path, 'r') as file:
            lines = file.readlines()
        
        with open(file_path, 'w') as file:
            for line in lines:
                updated_line = line.replace(f'/{repository_name}', '')
                file.write(f"{sys_working_dir}{updated_line}")

        # if agent_os == 'Windows_NT':
        #     with open(file_path, 'r') as file:
        #         lines = file.readlines()
            
        #     with open(file_path, 'w') as file:
        #         for line in lines:
        #             file.write(line.replace('/', '\\'))