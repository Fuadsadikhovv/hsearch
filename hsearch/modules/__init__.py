"""Service-triggered enumeration modules."""

from typing import List

from hsearch.modules.base import BaseModule
from hsearch.modules.dns import DNSModule
from hsearch.modules.exploit_hints import ExploitHintsModule
from hsearch.modules.ftp import FTPModule
from hsearch.modules.ldap_ad import LDAPModule
from hsearch.modules.misc_services import MiscServicesModule
from hsearch.modules.smb import SMBModule
from hsearch.modules.web import WebEnumModule, WebProbeModule


def all_modules() -> List[BaseModule]:
    """Every enumeration module, in scheduling order."""
    return [
        WebProbeModule(),
        LDAPModule(),
        WebEnumModule(),
        SMBModule(),
        FTPModule(),
        DNSModule(),
        MiscServicesModule(),
        ExploitHintsModule(),
    ]


def web_modules() -> List[BaseModule]:
    """Only the HTTP modules (``--web-only``)."""
    return [WebProbeModule(), WebEnumModule(), ExploitHintsModule()]
