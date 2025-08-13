import json
import re
import subprocess
import concurrent.futures
import logging
import os
import shutil

logging.basicConfig(level=logging.INFO)

from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.gateway.tool_gateway import (
    ToolGateway,
)

result = []


class TrufflehogRun(ToolGateway):
    def install_tool(self, agent_os, agent_temp_dir) -> any:
        logging.info("Starting tool installation...")

        # Verificar si es Windows
        if re.search(r"Windows", agent_os):
            self.run_install_win(agent_temp_dir)
        else:
            self.run_install()

        logging.info("Tool installation completed.")

    def run_install(self):
        logging.info("Starting non-Windows installation...")
        command = f"curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin"
        subprocess.run(command, capture_output=True, shell=True)
        logging.info("Non-Windows installation completed.")

    def run_install_win(self, agent_temp_dir):
        logging.info("Starting Windows installation...")
        command_complete = f"powershell -Command [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; [Net.ServicePointManager]::SecurityProtocol; New-Item -Path {agent_temp_dir} -ItemType Directory -Force; Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh' -OutFile {agent_temp_dir}\install_trufflehog.sh; bash {agent_temp_dir}\install_trufflehog.sh -b C:/Trufflehog/bin; $env:Path += ';C:/Trufflehog/bin'; C:/Trufflehog/bin/trufflehog.exe --version"
        process = subprocess.Popen(
            command_complete, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=True
        )
        process.communicate()
        logging.info("Windows installation completed.")

    def run_tool_secret_scan(
        self,
        files_commits,
        exclude_paths,
        agent_os,
        agent_work_folder,
        sys_working_dir,
        num_threads,
    ):
        logging.info("Starting secret scan...")
        trufflehog_command = "trufflehog"
        if "Windows" in agent_os:
            trufflehog_command = "C:/Trufflehog/bin/trufflehog.exe"
        include_paths = self.config_include_path(files_commits, agent_work_folder)
        exclude_path = self.config_exclude_path(files_commits, agent_work_folder, exclude_paths)
        with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as executor:
            results = executor.map(
                self.run_trufflehog,
                [trufflehog_command] * len(include_paths),
                [sys_working_dir] * len(include_paths),
                [exclude_path] * len(include_paths),
                include_paths,
            )
        return self.decode_output(results)

    def config_include_path(self, files, agent_work_folder):
        logging.info("Configuring include paths...")
        chunks = []
        
        if not files:
            logging.error("No files provided or files list is empty. Stopping execution.")
            return []
    
        if files and len(files) != 0:
            chunk_size = (len(files) + 3) // 4
            chunks = [
                files[i : i + chunk_size] for i in range(0, len(files), chunk_size)
            ]
        include_paths = []
        for i, chunk in enumerate(chunks):
            if not chunk:
                continue
            file_path = f"{agent_work_folder}/includePath{i}.txt"
            include_paths.append(file_path)
            with open(file_path, "w") as file:
                for file_pr_path in chunk:
                    file.write(f"{file_pr_path.strip()}\n")
                    logging.info(
                        f"File path added to includePath{i}.txt: {file_pr_path.strip()}"
                    )
        logging.info("Include paths configured.")
        return include_paths
    
    def config_exclude_path(self, files, agent_work_folder, exclusions):
        try:
            exclude_paths = exclusions.get("EXCLUDE_PATH", [])
            logging.info("Configuring exclude paths...")
    
            exclude_path_file = f"{agent_work_folder}/excludePath.txt"
            with open(exclude_path_file, "w") as file:
                for file_pr_path in files:
                    if any(exclude.lower() in file_pr_path.lower() for exclude in exclude_paths):
                        file.write(f"{file_pr_path.strip()}\n")
                        logging.info(f"File path added to excludePath.txt: {file_pr_path.strip()}")
    
            logging.info("Exclude paths configured.")
            return exclude_path_file
        except Exception as e:
            logging.error(f"Error configuring exclude paths: {e}")
            # Create an empty file in case of error
            exclude_path_file = f"{agent_work_folder}/excludePath.txt"
            open(exclude_path_file, "w").close()
            return exclude_path_file

    def run_trufflehog(
        self, trufflehog_command, sys_working_dir, exclude_path, include_path
    ):
        logging.info(f"Starting trufflehog scan for {include_path}...")
        command = f"{trufflehog_command} filesystem {sys_working_dir} --include-paths {include_path} --exclude-paths {exclude_path} --no-verification --json"

        result = subprocess.run(command, capture_output=True, shell=True, text=True)
        logging.info(f"Command: {command}")
        logging.info(f"Command output: {result.stdout}")
        if result.stderr:
            logging.error(f"Trufflehog STDERR: {result.stderr}")
        logging.info(f"Trufflehog scan for {include_path} completed.")
        return result.stdout.strip()

    def decode_output(self, results):
        for decode_output in results:
            if decode_output != '':
                object_json = decode_output.strip().split('\n')
                json_list = [json.loads(object) for object in object_json]
                for json_obj in json_list:
                    if json_obj not in result:
                        result.append(json_obj)
        return result
