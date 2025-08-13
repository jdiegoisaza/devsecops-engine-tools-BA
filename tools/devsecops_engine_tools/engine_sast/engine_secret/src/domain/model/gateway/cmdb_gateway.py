from abc import ABCMeta, abstractmethod

class CmdbGateway(metaclass=ABCMeta):
    @abstractmethod
    def fetch_graphql_data(self, cmdb_url: str, cmdb_apikey: str, code: str) -> dict:
        "fetch_graphql_data"