from pybatfish.client.session import Session
from pybatfish.datamodel.flow import HeaderConstraints

def check_batfish(
        bf,
        src_ip,
        dst_ip,
        protocol,
        dst_port,
        expected
):
    headers = HeaderConstraints(
        srcIps = src_ip,
        dstIps=dst_ip,
        ipProtocols=[protocol],
        dstPorts=str(dst_port)
    )

    result = bf.q.testFilters(
        headers=headers, nodes = "host1", filters="filter::INPUT"
    ).answer().frame()

    if result.empty:
        return{
            "success": False,
            "expected": expected,
            "actual": "UNKNOWN",
            "error": "Batfsih Returned no result"
        }


    action = str(result.iloc[0]["Action"]).upper()

    actual = {"PERMIT": "ALLOW", "DENY": "DENY"}.get(action, action)

    expected = expected.upper()

    return {
         "success": actual == expected,
         "expected" : expected, 
         "actual": actual,
         "matched_rule": result.iloc[0]["Line_Content"]
    }



bf = Session(host="localhost")  

bf.set_network("firewall-llm")

bf.init_snapshot(
    "/mnt/ai-ssd/firewall-llm/batfish_snapshot",
    name="ssh-test",
    overwrite=True
)

print("Snapshot initialized")

filters = bf.q.filterLineReachability().answer().frame()

print("\nFILTER LINE REACHABILITY:")
print(filters.to_string())

ac1 = bf.q.searchFilters(
    filters="host1[filter::INPUT]"
).answer().frame()

print("\nHOST1 INPUT FILTER:")
print(ac1.to_string())


parse_status = bf.q.fileParseStatus().answer().frame()

print(parse_status)

parse_warnings = bf.q.parseWarning().answer().frame()

print("\n PARSE WARNINGS:")
print(parse_warnings.to_string())

result = bf.q.reachability(
    pathConstraints={
        "startLocation": "host2"
    },
    headers=HeaderConstraints(
        srcIps="10.0.0.10",
        dstIps="10.0.0.20",
        ipProtocols=["TCP"],
        dstPorts="22"
    )
).answer().frame()

print(result.to_string())

ssh_filter_test = bf.q.testFilters(
    headers=HeaderConstraints(
        srcIps="10.0.0.10",
        dstIps="10.0.0.20",
        ipProtocols=["TCP"],
        dstPorts="22"
    ),
    nodes = "host1",
    filters="filter::INPUT"
).answer().frame()

print("\nEXACT SSH FILTER TEST:")
print(ssh_filter_test.to_string())


check = check_batfish(
     bf, 
     src_ip = "10.0.0.10",
     dst_ip="10.0.0.20",
     protocol="TCP",
     dst_port=22,
     expected="ALLOW"
)

print("\nBATFISH POLICY CHECK:")
print(check)
