import os
import platform
import shutil
import subprocess
import re
import traceback
import time

from devsecops_engine_tools.engine_sca.engine_container.src.domain.model.gateways.tool_gateway import (
    ToolGateway,
)
from devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.helpers.images_scanned import (
    ImagesScanned,
)
from devsecops_engine_utilities.utils.logger_info import MyLogger
from devsecops_engine_utilities import settings

logger = MyLogger.__call__(**settings.SETTING_LOGGER).get_logger()

class TrivyScan(ToolGateway):

    def __is_trivy_installed(self):
        # Check if Trivy is installed, cross-platform
        if platform.system() == "Windows":
            installed = shutil.which("trivy")
        else:
            installed = subprocess.run(
                ["which", "trivy"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
        return installed is not None and (hasattr(installed, "returncode") and installed.returncode == 0)

    def install_tool(self, version):
        try:
            if not self.__is_trivy_installed():
                if platform.system() == "Windows":
                # Windows installation commands for Trivy
                    if not os.path.exists("trivy.zip"):
                        command1 = [
                            "powershell", "-Command",
                            f"Invoke-WebRequest -Uri https://github.com/aquasecurity/trivy/releases/download/v{version}/trivy_{version}_Windows-64bit.zip -OutFile trivy.zip"
                        ]
                        subprocess.run(command1, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        command2 = ["powershell", "-Command", "Expand-Archive -Path trivy.zip -DestinationPath ./trivy -Force"]
                        subprocess.run(command2, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    trivy_path = os.path.abspath("./trivy") 
                    if trivy_path not in os.environ["PATH"]:
                        os.environ["PATH"] += os.pathsep + trivy_path
                else:
                    # Linux installation commands for Trivy
                    downloadTrivy = [
                        "wget",
                        f"https://github.com/aquasecurity/trivy/releases/download/v{version}/trivy_{version}_Linux-64bit.tar.gz"
                    ]
                    subprocess.run(downloadTrivy, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    extractTrivy = [
                        "tar",
                        "-xvzf",
                        f"trivy_{version}_Linux-64bit.tar.gz",
                        "-C",
                        "/usr/local/bin"
                    ]
                    subprocess.run(extractTrivy, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as error:
            raise RuntimeError(f"Error al instalar trivy: {error}")

    def scan_image(self, repository, tag, remoteconfig, release):
        file_name = "scanned_images.txt"
        repo = repository.split("/")[0] if len(repository.split("/")) >= 2 else ""
        repo2 = repository.split("/")[1] if len(repository.split("/")) >= 2 else ""
        image_name = f"{repository}:{tag}"
        result_file = f"{repo2}:{tag}" + "_scan_result.json"
        images_scanned = []

        if result_file not in ImagesScanned.get_images_already_scanned(file_name):
            pattern = remoteconfig["REGEX_EXPRESSION_PROJECTS"]
            if self._match_pattern(repo, pattern):
                if self._download_trivy_database():
                    self._scan_and_save_result(image_name, result_file, images_scanned, file_name, repository)
                else:
                   print("Unable to download Trivy database. Skipping image scan.")
            else:
                print(f"##vso[task.logissue type=warning;]The image {repository}:{tag} was not scanned,"
                    f"because it does not match the patterns {pattern}.")
        return images_scanned

    def _match_pattern(self, repo, pattern):
        match = re.match(pattern, repo.upper())
        return match is not None

    def _download_trivy_database(self):
        download_trivy_database_command = self._get_trivy_command()
        return self._retry_with_wait(download_trivy_database_command, "TOOMANYREQUESTS")

    def _get_trivy_command(self):
        """Retrieving command due to BuildTask."""
        _build_task = os.getenv("BuildTask", "n/a")
        if _build_task.lower() == "dotnet":
            return [
                "trivy",
                "image",
                "--download-db-only",
            ]
        else:
            return [
                "trivy",
                "image",
                "--java-db-repository",
                "registry.gitlab.com/gitlab-org/security-products/dependencies/trivy-java-db",
                "--download-java-db-only",
            ]

    def _retry_with_wait(self, command, error_message_keyword):
        start_time = time.time()
        max_time = 3 * 60  # 3 minutes in seconds
        while time.time() - start_time < max_time:
            try:
                subprocess.run(
                    command,
                    check=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                return True
            except subprocess.CalledProcessError as e:
                error_message = e.stderr
                if error_message_keyword not in error_message:
                    print(f"Error executing command: {error_message}")
                    break

                wait_time = self._extract_wait_time(error_message)
                if wait_time:
                    print(f"Too many requests. Waiting {wait_time} seconds before retrying...")
                    time.sleep(wait_time)
                else:
                    print("Error: Unable to get the wait time from the error message.")
                    break

        print("Maximum wait time reached. Aborting.")
        return False

    def _extract_wait_time(self, error_message):
        retry_after = re.search(r"retry-after: (\d+\.\d+)", error_message)

        if not retry_after:
            print("Unable to extract wait time from the error message.")
            return None

        wait_time = float(retry_after.group(1))

        if "µs" in error_message:
            wait_time /= 1000000  # Convert microseconds to seconds
        elif "ms" in error_message:
            wait_time /= 1000  # Convert milliseconds to seconds
        if wait_time < 1:
            wait_time = 1
        
        print(f"Waiting for {wait_time} seconds")

        return wait_time

    def _scan_and_save_result(self, image_name, result_file, images_scanned, file_name, repository):
        trivyScan = [
            "trivy",
            "--scanners",
            "vuln",
            "-f",
            "json",
            "-o",
            result_file,
            "--quiet",
            "image",
            image_name
        ]

        if self._retry_with_wait(trivyScan, "TOOMANYREQUESTS"):
            images_scanned.append(result_file)
            with open(file_name, "a") as file:
                file.write(result_file + "\n")
        else:
            traceback.print_exc()
            print(f"Error during image scan of {repository}")

    def run_tool_container_sca(
            self,
            remoteconfig,
            scan_image,
            release,
            token=None,
            skip_flag=False,
        ):
        try:
            trivy_version = remoteconfig["TRIVY"]["TRIVY_VERSION"]
            self.install_tool(trivy_version)
            images_scanned = []

            for image in scan_image:
                logger.info(f"Scanning image: {image}")
                repository, tag = image["Repository"], image["Tag"]
                images_scanned.extend(
                    self.scan_image(repository, tag, remoteconfig, release)
                )

            return images_scanned

        except Exception as ex:
           print(f"An overall error occurred: {ex}")

        return 0
