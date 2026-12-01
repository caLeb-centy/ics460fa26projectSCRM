from validators.rule_extractor import extract_value
import ipaddress

def build_probe(reference_rule, target):

    protocol = extract_value(reference_rule, "-p", "--protocol", "--proto")
    source_port = extract_value(reference_rule, "--sport", "--source-port")
    destination_port = extract_value(reference_rule, "--dport", "--destination-port")
    icmp_type = extract_value(reference_rule, "--icmp-type")

    if protocol is None:
        raise ValueError("No protocol specified")

    protocol = protocol.lower()

    command = ["sudo", "nping"]

    match protocol:
        case "tcp":
            command.append("--tcp")

        case "udp":
            command.append("--udp")

        case "icmp":
            command.append("--icmp")

        case _:
            raise ValueError(f"Unsupported protocol: {protocol}")

    if source_port:
        command.extend(["-g", source_port])

    if destination_port:
        command.extend(["-p", destination_port])

    if icmp_type:
        command.extend(["--icmp-type", icmp_type])

    command.extend(["-c", "1", target])

    return command


def service_port_probes(reference_rule, target):

    positive = build_probe(reference_rule, target)

    probes = [positive]

    protocol = extract_value(
        reference_rule, "-p", "--protocol", "--proto"
    ).lower()

    port = extract_value(
        reference_rule, "--dport", "--destination-port"
    )

    if port:
        negative_port = positive.copy()

        port_index = negative_port.index("-p") + 1

        alternative_port = 81 if int(port) == 80 else 80

        negative_port[port_index] = str(alternative_port)

        probes.append(negative_port)

    if protocol in ("tcp", "udp"):
        negative_protocol = positive.copy()

        protocol_index = negative_protocol.index(f"--{protocol}")

        negative_protocol[protocol_index] = (
            "--udp" if protocol == "tcp" else "--tcp"
        )

        probes.append(negative_protocol)

    elif protocol == "icmp":
        probes.append(
            ["sudo", "nping", "--tcp", "-p", "80", "-c", "1", target]
        )

    return probes


def matching_address(address, default):

    if address is None:
        return default

    network = ipaddress.ip_network(address, strict=False)

    if network.prefixlen == 0:
        return default

    if ipaddress.ip_address(default) in network:
        return default

    return str(next(network.hosts()))


def nonmatching_address(address):

    if address is None:
        return None

    network = ipaddress.ip_network(address, strict=False)

    if network.prefixlen == 0:
        return None

    candidates = [
        "172.16.0.200",
        "192.168.2.200",
        "10.2.0.200"
    ]

    for candidate in candidates:
        if ipaddress.ip_address(candidate) not in network:
            return candidate

    raise ValueError("Could not select nonmatching address")


def traffic_allow_probes(reference_rule, target):

    chain = extract_value(
        reference_rule, "-A", "--append"
    )

    source = extract_value(
        reference_rule, "-s", "--source"
    )

    destination = extract_value(
        reference_rule, "-d", "--destination"
    )

    default_source = (
        "10.0.1.1" if chain == "OUTPUT"
        else "10.0.0.10"
    )

    source_ip = matching_address(source, default_source)
    destination_ip = matching_address(destination, target)

    probes = service_port_probes(
        reference_rule, destination_ip
    )

    for probe in probes:
        probe[-1:-1] = ["-S", source_ip]

    positive = probes[0]

    wrong_source = nonmatching_address(source)
    wrong_destination = nonmatching_address(destination)

    if wrong_source is not None:
        negative_source = positive.copy()

        index = negative_source.index("-S") + 1
        negative_source[index] = wrong_source

        probes.append(negative_source)

    if wrong_destination is not None:
        negative_destination = positive.copy()
        negative_destination[-1] = wrong_destination

        probes.append(negative_destination)

    icmp_type = extract_value(reference_rule, "--icmp-type")

    if icmp_type == "echo-request":
        negative_icmp = positive.copy()

        index = negative_icmp.index("--icmp-type") + 1
        negative_icmp[index] = "echo-reply"

        probes.append(negative_icmp)

    return probes