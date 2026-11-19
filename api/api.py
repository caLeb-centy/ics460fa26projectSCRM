from enum import Enum

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from pybatfish.client.session import Session

from batch.batch_test import run_batch
from pipeline.main import process_prompt


app = FastAPI(
    title="Firewall LLM API",
    version="1.0"
)


class DatasetName(str, Enum):
    traffic_allow = "traffic_allow"
    traffic_deny = "traffic_deny"
    service_port = "service_port"
    host_subnet = "host_subnet"
    stateful_inspection = "stateful_inspection"
    nat = "nat"
    logging = "logging"
    ddos_rate_limiting = "ddos_rate_limiting"


class FirewallRequest(BaseModel):
    request: str


bf = Session(host="localhost")
bf.set_network("firewall-llm")


@app.get("/")
def root():
    return {
        "status": "running",
        "service": "Firewall LLM API"
    }


@app.post("/generate")
def generate_firewall(data: FirewallRequest):
    config, job_id = process_prompt(
        prompt=data.request,
        bf=bf,
    )

    if config is None:
        return {
            "status": "failed",
            "job_id": job_id,
            "request": data.request,
            "config": None
        }

    return {
        "status": "passed",
        "job_id": job_id,
        "request": data.request,
        "config": config
    }


@app.post("/batch")
def generate_batch(dataset: DatasetName):
    try:
        summary = run_batch(
            dataset_name=dataset.value,
            bf=bf,
        )
    except FileNotFoundError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        )

    return {
        "status": "completed",
        **summary,
    }
