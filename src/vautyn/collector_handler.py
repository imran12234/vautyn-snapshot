"""AWS Lambda entry for the FastAPI collector.

Mangum exposes API Gateway's IAM context to the ASGI authentication dependency.
Tenant identity and storage remain in the FastAPI path. Reserved concurrency is intentionally
unset so this function does not consume the account reservation quota.
"""

from __future__ import annotations

from mangum import Mangum

from vautyn.api import app

handler = Mangum(app, lifespan="off")
