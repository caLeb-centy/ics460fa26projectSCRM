from fastapi import FastAPI
from pydantic import BaseModel

from pybatfish.client.session import Session

from pipeline.main import process_request
from schemas.flow_expectation import FlowExpectation

app = FastAPI(title="firewall LLM API", version= "1.0")

class FirewallRequest(BaseModel):
    request: str
    src_ip: str
    dst_ip: str
    protocol: str
    dst_port: int
    expected: str


bf = Session(host="localhost")
bf.set_network("firewall-llm")


@app.get("/")
def root():
    return{
        "status": "running",
        "service": "Firewall LLM API"
    }

@app.post("/generate")
def generate_firewall(data: FirewallRequest):
    expected_flow = FlowExpectation(
        src_ip=data.src_ip,
        dst_ip=data.dst_ip,
        protocol=data.protocol,
        dst_port=data.dst_port,
        expected=data.expected
    )

    config = process_request(
        data.request,
        bf,
        expected_flow
    )


    if config is None:
        return {
            "status:": "failed",
            "request": data.request, 
            "config": None
        }

    return{
        "status": "passed",
        "request": data.request,
        "config": config
    }