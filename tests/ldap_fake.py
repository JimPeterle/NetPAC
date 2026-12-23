"""A stand-in for the ldap3 package: a directory in memory, so the LDAP login is tested without a server."""

import re

NONE = "NO_INFO"

SERVICE_DN = "CN=svc-netpac,OU=Service,DC=example,DC=com"
SERVICE_PASSWORD = "service-secret"


class Directory:
    """Users as {dn: (password, sAMAccountName, groups[, userAccountControl])}; records the filters it was searched with."""

    def __init__(self, users):
        self.users = users
        self.filters = []
        self.binds = []


class Tls:
    def __init__(self, validate=None, ca_certs_data=None):
        self.validate = validate
        self.ca_certs_data = ca_certs_data


class Server:
    def __init__(self, url, use_ssl=False, tls=None, get_info=None, connect_timeout=None):
        self.url = url
        self.use_ssl = use_ssl
        self.tls = tls


def make_module(directory):
    """Returns an object that works like the ldap3 module for ldap_directory."""

    class Connection:
        def __init__(self, server, user=None, password=None, read_only=True, receive_timeout=None, raise_exceptions=False):
            self.user, self.password = user, password
            self.result = {}
            self.response = []

        def open(self):
            return True

        def start_tls(self):
            return True

        def bind(self):
            directory.binds.append(self.user)
            if self.user is None:
                return True
            if self.user == SERVICE_DN and self.password == SERVICE_PASSWORD:
                return True
            entry = directory.users.get(self.user)
            # like Active Directory, a disabled account (userAccountControl bit 2) can't bind
            if entry and self.password == entry[0] and not (entry[3:] and entry[3] & 2):
                return True
            self.result = {"description": "invalidCredentials"}
            return False

        def search(self, base, search_filter, attributes=None, size_limit=0):
            # like Active Directory, names are compared without upper and lower case
            directory.filters.append(search_filter)
            name = re.search(r"sAMAccountName=([^)]*)\)", search_filter).group(1)
            self.response = [{"type": "searchResEntry", "dn": dn,
                              "attributes": {"memberOf": entry[2], "userAccountControl": entry[3] if entry[3:] else 512}}
                             for dn, entry in directory.users.items() if entry[1].casefold() == name.casefold()]
            self.response.append({"type": "searchResRef", "uri": ["ldap://other.example.com/"]})
            return True

        def unbind(self):
            return True

    module = type("ldap3", (), {})()
    module.NONE = NONE
    module.Tls = Tls
    module.Server = Server
    module.Connection = Connection
    return module
