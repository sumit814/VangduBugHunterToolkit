"""
Curated forced-browsing path lists — the raw ammunition for discovery.

This is **data, not a Technique**. It carries the big path/param wordlists that
:mod:`bachunter.discovery.wordlist` (forced browsing) and
:mod:`bachunter.discovery.params` (parameter mining) draw from, so there is a
single source of truth instead of a copy in every module.

Everything here is plain, deduplicated Python:
  * :data:`ADMIN_PATHS`     — admin / management / console / dashboard surfaces,
    including framework-specific ones (WordPress, Joomla, Spring Actuator,
    Rails, Django, phpMyAdmin, cPanel …) and debug/metrics leak endpoints.
  * :data:`API_PATHS`       — REST / GraphQL roots, versioned collections and
    machine-readable docs (Swagger/OpenAPI, ``.well-known`` …).
  * :data:`SENSITIVE_FILES` — VCS metadata, backups, config/secret files and
    other artefacts that should never be web-reachable.
  * :data:`SENSITIVE_PARAMS`— object-reference / ownership / privilege param
    names that gate access control (imported by ParamMiner).

Path lists are clean strings with a leading ``'/'``; ``SENSITIVE_PARAMS`` are
bare param-name substrings (no slash). All four are de-duplicated at import
time while preserving first-seen order.
"""
from __future__ import annotations

from typing import Iterable


def _dedupe(paths: Iterable[str]) -> list[str]:
    """Return ``paths`` with duplicates removed, first-seen order preserved."""
    seen: set[str] = set()
    out: list[str] = []
    for p in paths:
        if p and p not in seen:
            seen.add(p)
            out.append(p)
    return out


# ---------------------------------------------------------------------------
# Admin / management / console / dashboard surfaces (~120).
# ---------------------------------------------------------------------------
ADMIN_PATHS: list[str] = _dedupe([
    # generic admin roots and casings
    "/admin", "/admin/", "/Admin", "/ADMIN", "/administrator", "/administrator/",
    "/administration", "/admins", "/adminarea", "/admin-area", "/admin_area",
    "/adminpanel", "/admin-panel", "/admin_panel", "/admincp", "/admin-cp",
    "/admin/index", "/admin/index.php", "/admin/home", "/admin/main",
    "/admin/dashboard", "/admin/login", "/admin/login.php", "/admin/logon",
    "/admin/auth", "/admin/account", "/admin/settings", "/admin/config",
    "/admin/config.php", "/admin/setup", "/admin/install", "/admin/tools",
    "/admin/system", "/admin/users", "/admin/user", "/admin/user/list",
    "/admin/accounts", "/admin/members", "/admin/roles", "/admin/delete",
    "/admin/create", "/admin/edit", "/admin/manage", "/admin/console",
    "/admin/api", "/admin/backup", "/admin/logs", "/admin/log",
    "/admin/db", "/admin/database", "/admin/reports", "/admin/stats",
    "/admin.php", "/admin.html", "/admin.aspx", "/admin.jsp", "/admin.do",
    "/_admin", "/_admin/", "/.admin", "/siteadmin", "/site-admin",
    "/webadmin", "/web-admin", "/sysadmin", "/superadmin", "/superuser",
    "/root", "/rootadmin", "/useradmin", "/user/admin", "/users/admin",
    "/api/admin", "/api/v1/admin", "/api/v2/admin", "/backend", "/backoffice",
    "/back-office", "/back_office", "/backend/admin",

    # management / control / staff consoles
    "/management", "/manage", "/manager", "/managers", "/manage/users",
    "/console", "/controlpanel", "/control-panel", "/control_panel", "/control",
    "/dashboard", "/dashboards", "/dash", "/panel", "/cp", "/cpanel",
    "/staff", "/staff/admin", "/moderator", "/moderation", "/operator",
    "/portal", "/portal/admin", "/internal", "/internal/admin", "/private",
    "/secure", "/secured", "/restricted",

    # framework / product specific
    "/wp-admin", "/wp-admin/", "/wp-login.php", "/wp-admin/admin-ajax.php",
    "/joomla/administrator", "/typo3", "/typo3/index.php", "/umbraco",
    "/user/login", "/django-admin", "/django-admin/", "/admin/django",
    "/rails/info", "/rails/info/routes", "/rails/info/properties",
    "/phpmyadmin", "/phpMyAdmin", "/pma", "/mysql", "/myadmin", "/dbadmin",
    "/adminer", "/adminer.php", "/sqladmin",
    "/manager/html", "/host-manager/html", "/jmx-console", "/web-console",
    "/system/console", "/crx/de", "/apex", "/solr", "/solr/admin",
    "/jenkins", "/jenkins/script", "/hudson", "/grafana", "/kibana",
    "/nagios", "/zabbix", "/webmin", "/plesk", "/whm", "/directadmin",

    # Spring Boot Actuator / debug / metrics / status leaks
    "/actuator", "/actuator/", "/actuator/env", "/actuator/health",
    "/actuator/info", "/actuator/beans", "/actuator/mappings",
    "/actuator/httptrace", "/actuator/threaddump", "/actuator/heapdump",
    "/actuator/loggers", "/actuator/metrics", "/actuator/configprops",
    "/actuator/gateway/routes", "/env", "/health", "/info", "/beans",
    "/metrics", "/prometheus", "/trace", "/dump", "/heapdump", "/threaddump",
    "/server-status", "/server-info", "/status", "/stats", "/debug",
    "/debug/pprof", "/debug/vars", "/monitoring", "/monitor",
])


# ---------------------------------------------------------------------------
# API roots, versioned collections and machine-readable docs (~80).
# ---------------------------------------------------------------------------
API_PATHS: list[str] = _dedupe([
    # roots and versions
    "/api", "/api/", "/apis", "/rest", "/rest/", "/restapi", "/service",
    "/services", "/api/v1", "/api/v2", "/api/v3", "/api/v4", "/api/v1/",
    "/api/v2/", "/v1", "/v2", "/v3", "/api/1", "/api/2", "/api/latest",
    "/api/current", "/api/internal", "/api/private", "/api/public",
    "/api/mobile", "/api/beta", "/internal/api", "/private/api", "/mobile/api",

    # GraphQL
    "/graphql", "/graphiql", "/graphql/console", "/api/graphql", "/v1/graphql",
    "/v2/graphql", "/query", "/gql", "/graphql/v1", "/altair", "/playground",

    # docs / schema
    "/swagger", "/swagger/", "/swagger-ui", "/swagger-ui.html",
    "/swagger-ui/index.html", "/swagger.json", "/swagger.yaml",
    "/swagger/v1/swagger.json", "/api/swagger.json", "/openapi.json",
    "/openapi.yaml", "/openapi", "/api-docs", "/api/docs", "/apidocs",
    "/api/swagger", "/docs", "/redoc", "/api/schema", "/schema.json",
    "/.well-known/", "/.well-known/openid-configuration",
    "/.well-known/security.txt", "/.well-known/jwks.json",

    # common collections / privileged endpoints
    "/api/users", "/api/user", "/api/v1/users", "/api/v2/users", "/v1/users",
    "/v2/users", "/api/me", "/api/account", "/api/accounts", "/api/profile",
    "/api/admin", "/api/v1/admin", "/api/orders", "/api/v1/orders",
    "/api/order", "/api/products", "/api/items", "/api/customers",
    "/api/auth", "/api/login", "/api/token", "/api/keys", "/api/session",
    "/api/config", "/api/settings", "/api/health", "/api/status",
    "/api/export", "/api/search", "/api/upload", "/api/files",
])


# ---------------------------------------------------------------------------
# Secret / backup / config artefacts that should never be web-reachable (~50).
# ---------------------------------------------------------------------------
SENSITIVE_FILES: list[str] = _dedupe([
    # VCS metadata
    "/.git/config", "/.git/HEAD", "/.git/index", "/.git/logs/HEAD",
    "/.gitignore", "/.gitattributes", "/.svn/entries", "/.svn/wc.db",
    "/.hg/store", "/.bzr/branch/branch.conf",

    # env / config / secrets
    "/.env", "/.env.local", "/.env.production", "/.env.backup", "/.env.dev",
    "/config.json", "/config.php", "/config.yml", "/config.yaml",
    "/configuration.php", "/settings.py", "/settings.json", "/appsettings.json",
    "/appsettings.Development.json", "/web.config", "/.htaccess", "/.htpasswd",
    "/wp-config.php", "/wp-config.php.bak", "/credentials", "/secrets.json",
    "/.aws/credentials", "/.aws/config", "/.npmrc", "/.dockercfg",
    "/docker-compose.yml", "/docker-compose.yaml", "/Dockerfile",

    # keys
    "/id_rsa", "/id_dsa", "/id_ed25519", "/.ssh/id_rsa", "/server.key",
    "/private.key", "/.pem",

    # backups / dumps
    "/backup.zip", "/backup.tar.gz", "/backup.sql", "/database.sql",
    "/dump.sql", "/db.sqlite", "/backup.bak", "/site.zip", "/www.zip",

    # misc leaks
    "/.DS_Store", "/sitemap.xml", "/robots.txt", "/crossdomain.xml",
    "/phpinfo.php", "/info.php", "/composer.json", "/composer.lock",
    "/package.json", "/yarn.lock", "/.travis.yml", "/.gitlab-ci.yml",
])


# ---------------------------------------------------------------------------
# Access-control-relevant parameter names (substring match; no leading slash).
# ParamMiner imports this as its single source of truth.
# ---------------------------------------------------------------------------
SENSITIVE_PARAMS: tuple[str, ...] = tuple(_dedupe([
    # object references / identifiers
    "id", "uid", "guid", "uuid", "gid", "pid", "oid", "sid", "tid", "rid",
    "userid", "user_id", "user", "username", "uname", "member", "memberid",
    "member_id", "customerid", "customer_id", "customer", "clientid",
    "client_id", "accountid", "account_id", "account", "acct", "acctid",
    "profileid", "profile_id", "profile", "personid", "person_id",
    "orderid", "order_id", "order", "invoiceid", "invoice_id", "invoice",
    "cartid", "cart_id", "transactionid", "transaction_id", "txnid",
    "docid", "doc_id", "doc", "documentid", "document_id", "fileid",
    "file_id", "file", "filename", "attachmentid", "attachment_id",
    "messageid", "message_id", "msgid", "ticketid", "ticket_id",
    "recordid", "record_id", "objectid", "object_id", "itemid", "item_id",
    "nodeid", "node_id", "entityid", "entity_id", "resourceid", "resource_id",
    "key", "ref", "reference", "number", "no", "num", "index", "seq",
    "path", "dir", "folder", "page",

    # ownership / tenancy hints
    "owner", "ownerid", "owner_id", "creator", "author", "authorid",
    "org", "orgid", "org_id", "organization", "organizationid", "tenant",
    "tenantid", "tenant_id", "company", "companyid", "team", "teamid",
    "workspace", "workspaceid", "project", "projectid", "group", "groupid",
    "group_id",

    # privilege / role toggles
    "role", "roleid", "role_id", "roles", "admin", "isadmin", "is_admin",
    "isadministrator", "superuser", "issuperuser", "privilege", "privileges",
    "priv", "perm", "perms", "permission", "permissions", "level", "access",
    "accesslevel", "access_level", "scope", "scopes", "grant", "grants",
    "type", "usertype", "user_type", "accounttype", "account_type", "status",
    "active", "enabled", "verified", "approved", "authorized", "flag", "flags",
]))


__all__ = [
    "ADMIN_PATHS",
    "API_PATHS",
    "SENSITIVE_FILES",
    "SENSITIVE_PARAMS",
]
