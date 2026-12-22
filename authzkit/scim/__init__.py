"""SCIM 2.0 (RFC 7643 / 7644) provisioning of a tenant's users and groups.

- :mod:`authzkit.scim.protocol` — filters, PATCH, attributes, discovery
  documents. Plain dicts in and out, no storage.
- :mod:`authzkit.scim.directory` — applies them to the SQL store.

``authz_service`` adds the HTTP endpoints.
"""

from authzkit.scim.directory import ScimDirectory
from authzkit.scim.protocol import ScimError

__all__ = ["ScimDirectory", "ScimError"]
