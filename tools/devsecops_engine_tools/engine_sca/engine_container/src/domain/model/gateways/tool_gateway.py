from abc import ABCMeta, abstractmethod


class ToolGateway(metaclass=ABCMeta):
    @abstractmethod
    def run_tool_container_sca(
        self,
        dict_args,
        scan_image,
        release,
        token:str=None,
        skip_flag:bool=None,
    ) -> str:
        
        "run tool container sca"
