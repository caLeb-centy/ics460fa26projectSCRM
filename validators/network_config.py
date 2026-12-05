import shlex


def configure_probe(probe, chain):

    source = None
    destination = probe[-1]

    if "-S" in probe:
        source = probe[probe.index("-S") + 1]

    setup = []
    cleanup = []

    def add_address(namespace, interface, address):

        setup.append(
            f"sudo ip -n {namespace} addr add "
            f"{address}/32 dev {interface}"
        )

        cleanup.insert(
            0,
            f"sudo ip -n {namespace} addr del "
            f"{address}/32 dev {interface}"
        )

    def add_route(address, gateway, interface):

        setup.append(
            f"sudo ip -n firewall route add "
            f"{address}/32 via {gateway} dev {interface}"
        )

        cleanup.insert(
            0,
            f"sudo ip -n firewall route del "
            f"{address}/32 via {gateway} dev {interface}"
        )

    if source:

        if chain == "OUTPUT":

            if source != "10.0.1.1":
                add_address("firewall", "f1", source)

        elif source != "10.0.0.10":

            add_address("sender", "s0", source)

            add_route(source, "10.0.0.10", "f0")

    if chain == "INPUT":

        if destination != "10.0.0.1":
            add_address("firewall", "f0", destination)

    elif destination != "10.0.1.20":

        add_address("receiver", "r0", destination)

        add_route(destination, "10.0.1.20", "f1")

    namespace = "firewall" if chain == "OUTPUT" else "sender"

    command = probe.copy()

    if command[0] == "sudo":
        command = command[1:]

    command = [
        "sudo", "ip", "netns", "exec", namespace
    ] + command

    return setup, shlex.join(command), cleanup