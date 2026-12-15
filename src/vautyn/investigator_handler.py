"""AWS Lambda entry for the investigator session-read API.

Mangum exposes API Gateway IAM context to verify_investigator_auth.
This handler is packaged separately from collector ingest.
"""

from __future__ import annotations

from mangum import Mangum

from vautyn.investigator_api import app

handler = Mangum(app, lifespan="off")
