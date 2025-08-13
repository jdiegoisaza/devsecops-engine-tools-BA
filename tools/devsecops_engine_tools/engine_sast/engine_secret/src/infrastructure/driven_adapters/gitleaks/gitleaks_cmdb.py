from dataclasses import dataclass
import requests
from devsecops_engine_tools.engine_sast.engine_secret.src.domain.model.gateway.cmdb_gateway import (
    CmdbGateway
)
@dataclass
class Cmdb(CmdbGateway):
    def fetch_graphql_data(self, cmdb_url: str, cmdb_apikey: str, code: str) -> dict:
        query = """
            query GetCmdb($codigo: String) {
                cmdb(codigo: $codigo) {
                    codigo,
                    aplicacionLegacy
                }
            }
        """

        variables = {
            "codigo": code
        }

        headers = {
            'Content-Type': 'application/json',
            'apiKey': cmdb_apikey
        }

        if not cmdb_url:
            print('##[warning] CMDB URL is not defined.')
            return None
        elif not cmdb_apikey:
            print('##[warning] API Key is not defined.')
            return None
        elif not code:
            print('##[warning] Code is not defined.')
            return None

        try:
            response = requests.post(cmdb_url, headers=headers, json={"query": query, "variables": variables})
            response.raise_for_status()
            data = response.json()
            aplicacionLegacy = data.get('data', {}).get('cmdb', [{}])[0].get('aplicacionLegacy')
            if not aplicacionLegacy:
                print('##[warning] No value was found in the aplicacionLegacy field in the CMDB. Defaulting to non-Legacy.')
            aplicacionLegacy = aplicacionLegacy.lower()
            if aplicacionLegacy == "si" or aplicacionLegacy == "true":
                print("##[info] The application is marked as Legacy in the CMDB, the scan is defaulting to Legacy mode..")
                return True
            elif aplicacionLegacy == "no" or aplicacionLegacy == "false":
                print("##[info] The application is not marked as Legacy in the CMDB, the scan is defaulting to non-Legacy mode..")
                return False
            else:
                print("##[warning] The value found in the aplicacionLegacy field in the CMDB is not valid. Defaulting to non-Legacy.")
                return False
        except:
            print("##[warning] A problem occurred while fetching data from the CMDB, the scan is defaulting to non-Legacy mode..")
            return False