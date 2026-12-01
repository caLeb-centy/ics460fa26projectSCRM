# LLM-Assisted Firewall Configuration Generator

**ICS 460 — Computer Networking | Fall 2026**

**Contributors:** Caleb Centy, Miftah Hassen

## Project Overview

This project uses a locally deployed Qwen3-4B language model to generate Linux iptables firewall rules from natural-language requirements. Rather than requiring users to manually construct firewall commands, the system accepts a description of the desired network behavior and generates a corresponding configuration.

Because language models can generate incorrect firewall rules, the project includes several validation stages to test generated configurations before accepting them.

The project also explores QLoRA fine-tuning to adapt Qwen3-4B to firewall rule generation.

## Features

- Natural-language firewall rule generation using Qwen3-4B.
- Local inference using 4-bit NF4 quantization.
- Syntax validation using `iptables-restore`.
- Static configuration parsing and modeling using Batfish.
- Automated Linux VM deployment using Vagrant.
- Runtime packet testing using Nping.
- Positive and negative probe generation.
- Feedback and regeneration with a maximum of three attempts.
- JSONL logging of validation results and generated configurations.
- QLoRA fine-tuning using Hugging Face Transformers and PEFT.

## Supported Firewall Categories

The original project proposed eight firewall categories. The completed runtime-testing framework currently supports two:

1. **Service/Port Rules:** Firewall rules involving protocols, ports, chains, and actions such as ACCEPT, DROP, and REJECT.
2. **Traffic Allow Rules:** Firewall rules involving source and destination addresses, subnets, protocols, and ports.

Additional categories, including stateful inspection and logging, were researched but were not fully integrated into the final runtime validator.

## Validation Pipeline

The firewall-generation pipeline consists of the following stages:

```text
Natural-Language Requirement
           |
           v
       Qwen3-4B
           |
           v
   Generated iptables Rule
           |
           v
     Syntax Validation
           |
           v
     Batfish Validation
           |
           v
    Vagrant VM Deployment
           |
           v
     Nping Runtime Testing
           |
           v
       PASS / FAIL
```

When validation fails, the system can provide feedback to the model and request a corrected configuration. A maximum of three generation attempts is allowed.

### Syntax Validation

Uses `iptables-restore --test` to check whether the generated configuration is syntactically acceptable.

### Batfish Validation

Uses Batfish to parse firewall configurations and construct a static network model. The current implementation primarily uses Batfish for configuration parsing and modeling rather than comprehensive reachability verification.

### Vagrant Deployment

Uses Vagrant-managed Linux virtual machines to test whether generated firewall configurations can be successfully installed.

Four VM workers were configured for deployment testing.

### Nping Runtime Validation

Uses Nping to generate network packets and test whether the generated firewall rule matches the intended traffic.

Runtime testing uses three isolated Linux network namespaces:

- **Sender:** Generates test packets.
- **Firewall:** Contains the iptables configuration being evaluated.
- **Receiver:** Represents the traffic destination.

Positive probes satisfy the reference rule's matching conditions. Negative probes intentionally violate individual conditions.

The validator monitors iptables packet counters to determine whether the packets matched the reference and generated rules.

Matching results, firewall chains, and declared actions are compared rather than requiring an exact textual match.

## Runtime Validation Modules

The runtime-testing framework is divided into four Python modules.

| Module | Purpose |
|---|---|
| `rule_extractor.py` | Extracts firewall rule conditions using regular expressions. |
| `probe_generator.py` | Generates positive and negative Nping probes. |
| `network_config.py` | Configures temporary IP addresses and routing information. |
| `runtime_validator.py` | Executes tests and compares generated rules against references. |

## Technologies Used

- Python 3
- Qwen3-4B
- PyTorch
- Hugging Face Transformers
- PEFT / QLoRA
- BitsAndBytes
- Linux iptables
- Batfish
- Docker
- Vagrant
- VirtualBox
- Nping
- FastAPI

## Development Environment

The project was developed and tested on Ubuntu Linux using an NVIDIA RTX 3060 Laptop GPU with 6 GB of VRAM.

Qwen3-4B was loaded using 4-bit NF4 quantization to reduce GPU memory requirements.

The testing infrastructure also requires Docker for Batfish and Vagrant with VirtualBox for the Linux firewall workers.

### Setup Requirements

Before running the complete system, the following must be configured:

1. A Python virtual environment with the project's dependencies.
2. A local copy of the Qwen3-4B model.
3. A running Batfish container.
4. Provisioned Vagrant firewall workers.
5. The three Linux network namespaces used by the runtime validator.
6. Nping installed in the runtime-testing VM.

The original project used local paths for model storage and virtual environments. These paths may need to be updated when running the project on another computer.

## Example

**Natural-language requirement:**

```text
Allow incoming HTTP traffic using TCP port 80
```

**Example generated configuration:**

```bash
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
```

The configuration is then evaluated through syntax validation, Batfish, VM deployment, and Nping runtime testing.

## Experimental Results

The original Qwen3-4B model was evaluated using 88 supported firewall requirements.

| Category | Cases | Passed | Failed | Errors | Success Rate |
|---|---:|---:|---:|---:|---:|
| Service/Port | 40 | 29 | 10 | 1 | 72.50% |
| Traffic Allow | 48 | 14 | 28 | 6 | 29.17% |
| **Total** | **88** | **43** | **38** | **7** | **48.86%** |

The model initially passed 30 test cases on the first attempt. Allowing up to three attempts increased the total to 43 successful cases.

These results represent the original model's end-to-end validation performance, not its fine-tuned performance.

### QLoRA Training

QLoRA training was completed using 90 dataset examples, divided into 72 training and 18 validation examples.

Training was performed for three epochs, producing an adapter of approximately 46 MB.

Training and validation losses decreased, but a completed post-fine-tuning firewall accuracy evaluation was not available at the project deadline.

## Known Limitations

- Runtime testing supports only two of the originally planned eight categories.
- The Nping validator primarily supports individual firewall rules rather than complete multi-rule configurations.
- Positive and negative probes test representative traffic and do not guarantee complete firewall correctness.
- Some address and routing combinations are unsupported by the current topology.
- Batfish's advanced static reachability capabilities are not fully utilized.
- Runtime testing is relatively slow.
- Larger and more diverse datasets are needed for further model evaluation.
- Generated firewall configurations should not be deployed to production systems without additional verification.

## Future Improvements

Future development will focus on supporting additional firewall categories, improving multi-rule testing, expanding datasets, reducing runtime-testing overhead, and making greater use of Batfish's static network-analysis capabilities.

Additional testing of the fine-tuned model is also planned.

## Academic Context

This project was developed for ICS 460 Computer Networking during Fall 2026.

The implementation is an academic prototype intended for experimentation and research into LLM-assisted firewall configuration.
