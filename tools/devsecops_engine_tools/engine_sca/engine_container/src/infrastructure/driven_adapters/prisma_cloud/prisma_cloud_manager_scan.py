import stat
import traceback
import os
import subprocess
import logging
import re

import requests
from requests.auth import HTTPBasicAuth

from devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.helpers.images_scanned import (
    ImagesScanned,
)
from devsecops_engine_tools.engine_sca.engine_container.src.domain.model.gateways.tool_gateway import (
    ToolGateway,
)
from devsecops_engine_utilities.utils.logger_info import MyLogger
from devsecops_engine_utilities import settings
from devsecops_engine_utilities.azuredevops.models.AzurePredefinedVariables import (
    AgentVariables,
)

logger = MyLogger.__call__(**settings.SETTING_LOGGER).get_logger()


class PrismaCloudManagerScan(ToolGateway):

    def download_twistcli(
        self, file_path, prisma_access_key, prisma_secret_key, prisma_console_url, prisma_api_version
    ):
        url = f"{prisma_console_url}/api/{prisma_api_version}/util/twistcli"
        try:
            response = requests.get(url, auth=HTTPBasicAuth(prisma_access_key, prisma_secret_key))
            
            logger.info(f"Request URL: {response.request.url}")
            logger.info(f"Request Headers: {response.request.headers}")
            logger.info(f"Response Status Code: {response.status_code}")
            logger.info(f"Response Headers: {response.headers}")
            logger.info(f"Response Body: {response.text}")

            if response.status_code != 200:
                logger.error(f"Failed to download twistcli, status code: {response.status_code}, response: {response.text}")
            
            with open(file_path, "wb") as file:
                file.write(response.content)

            os.chmod(file_path, stat.S_IRWXU)
            logging.info(f"twistcli downloaded and saved to: {file_path}")
            return 0

        except Exception as e:
            raise ValueError(f"Error downloading twistcli: {e}")

    def scan_image(
        self,
        file_path,
        repository,
        tag,
        remoteconfig,
        prisma_secret_key,
        release
    ):
        file_name = "scanned_images.txt"
        repo = repository.split("/")[0] if len(repository.split("/")) >= 2 else ""
        repo2 = repository.split("/")[1] if len(repository.split("/")) >= 2 else ""
        image_name = f"{repository}:{tag}"
        result_file = f"{repo2}:{tag}" + "_scan_result.json"
        images_scanned = []

        if (result_file) in ImagesScanned.get_images_already_scanned(file_name):
            print(f"The image {image_name} has already been scanned previously.")
        else:
            pattern = remoteconfig["REGEX_EXPRESSION_PROJECTS"]
            match = re.match(pattern, repo.upper())
            if match:
                #if match.group() in release.upper():
                                        
                    command = [
                        file_path,
                        "images",
                        "scan",
                        "--address", remoteconfig["PRISMA_CLOUD"]["PRISMA_CONSOLE_URL"],
                        "--user", remoteconfig["PRISMA_CLOUD"]["PRISMA_ACCESS_KEY"],
                        "--password", prisma_secret_key,
                    ]

                    if AgentVariables.Agent_Name.value().startswith("azuredevops-scaledjob"):
                        print(f'Agregamos flag --docker-address porque el agente es {AgentVariables.Agent_Name.value()}')
                        command.extend(["--docker-address", "tcp://192.168.37.6:2375"])
                    else:
                        print('No se agrega flag --docker-address, proceso normal')

                    command.extend([
                        "--output-file", result_file,
                        "--details", image_name,
                    ])

                    try:
                        result = subprocess.run(
                            tuple(command),
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            errors="replace"
                        )

                        # Loguear el código de retorno y las salidas
                        logger.info(f"Código de retorno: {result.returncode}")
                        logger.info(f"Salida estándar: {result.stdout.strip()}")
                        logger.info(f"Salida de error: {result.stderr.strip()}")
                        
                        images_scanned.append(result_file)
                        print(f"The image {image_name} was scanned")
                        with open(file_name, "a") as file:
                            file.write(result_file + "\n")
                    except subprocess.CalledProcessError as e:
                        logger.error(
                            f"Error during image scan of {repository}:{tag}"
                            f"\n errorcode: {e.returncode}"
                            f"\n output: {e.output}"
                        )
                        raise
            else:
                print(f"##vso[task.logissue type=warning;]The image {repository}:{tag} not was scanned,"
                      f"because not match with de patterns {remoteconfig['REGEX_EXPRESSION_PROJECTS']}.")

        return images_scanned

    def run_tool_container_sca(
        self,
        remoteconfig,
        scan_image,
        release,
        prisma_secret_key,
        skip_flag
    ):
        images_scanned=[]
        if not (skip_flag):
            try:
                file_path = os.path.join(
                    os.getcwd(), remoteconfig["PRISMA_CLOUD"]["TWISTCLI_PATH"]
                )

                if not os.path.exists(file_path):
                    self.download_twistcli(
                        file_path,
                        remoteconfig["PRISMA_CLOUD"]["PRISMA_ACCESS_KEY"],
                        prisma_secret_key,
                        remoteconfig["PRISMA_CLOUD"]["PRISMA_CONSOLE_URL"],
                        remoteconfig["PRISMA_CLOUD"]["PRISMA_API_VERSION"],
                    )
                
                if not os.path.exists(file_path):
                    raise FileNotFoundError(f"Error: No se pudo descargar twistcli en {file_path}")
                
                for image in scan_image:
                    repository, tag = image["Repository"], image["Tag"]
                    images_scanned.extend(
                        self.scan_image(
                            file_path,
                            repository,
                            tag,
                            remoteconfig,
                            prisma_secret_key,
                            release,
                        )
                    )

                return images_scanned

            except Exception as ex:
                logger.error(f"An overall error occurred: {ex}")
                traceback.print_exc()
                raise

        return images_scanned
