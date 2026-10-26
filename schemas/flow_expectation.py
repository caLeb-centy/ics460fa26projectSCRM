from dataclasses import dataclass



@dataclass
class FlowExpectation:
    src_ip: str
    dst_ip: str
    protocol: str
    dst_port: int 
    expected: str