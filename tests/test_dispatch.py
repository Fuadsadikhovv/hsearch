from hsearch.core.engine import plan_jobs
from hsearch.core.nmap_parser import Service, parse_nmap_xml
from hsearch.modules import all_modules, web_modules
from hsearch.modules.misc_services import MiscServicesModule


def _jobs(nmap_xml_path, modules):
    services = parse_nmap_xml(nmap_xml_path)[0].open_services
    return plan_jobs(modules, services)


def test_service_to_module_mapping(nmap_xml_path):
    jobs = _jobs(nmap_xml_path, all_modules())
    by_mod = {}
    for stage, mod, svcs in jobs:
        by_mod.setdefault(mod.name, []).append(sorted(s.port for s in svcs))
    assert by_mod["web-probe"] == [[80], [8443]]          # one job per HTTP port
    assert by_mod["web"] == [[80], [8443]]
    assert by_mod["smb"] == [[445]]
    assert by_mod["ftp"] == [[21]]
    assert by_mod["ldap/ad"] == [[389]]
    assert [22] in by_mod["misc"]                          # ssh
    assert by_mod["exploits"][0] == [21, 22, 80, 8443]     # versioned services only
    assert "dns" not in by_mod                              # no port 53


def test_stage_ordering(nmap_xml_path):
    stages = [stage for stage, _, _ in _jobs(nmap_xml_path, all_modules())]
    assert stages == sorted(stages) and stages[0] == 1


def test_web_only_modules(nmap_xml_path):
    names = {mod.name for _, mod, _ in _jobs(nmap_xml_path, web_modules())}
    assert names == {"web-probe", "web", "exploits"}


def test_dns_and_misc_triggers():
    services = [Service(port=53, name="domain"), Service(port=6379, name="redis"),
                Service(port=2049, name="nfs"), Service(port=161, protocol="udp", name="snmp"),
                Service(port=8080, name="http-proxy")]
    names = {mod.name for _, mod, _ in plan_jobs(all_modules(), services)}
    assert {"dns", "misc", "web", "web-probe"} <= names
    kinds = {MiscServicesModule.kind(s) for s in services}
    assert {"redis", "nfs", "snmp"} <= kinds
