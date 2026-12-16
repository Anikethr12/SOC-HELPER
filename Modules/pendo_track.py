"""
Sends Sooty usage events to the Pendo Track API.

Tracking is off unless the PENDO_INTEGRATION_KEY environment variable holds the Pendo
track event secret. PENDO_VISITOR_ID and PENDO_ACCOUNT_ID identify the analyst and the
team, and both fall back to "system". PENDO_DATA_HOST overrides the default data host.

Only derived values (counts, flags, verdicts) are sent. Never pass indicators, email
addresses, hashes, or decoded values as properties. Tracking failures never stop Sooty.
"""

import os
import sys
import time

import requests

DEFAULT_DATA_HOST = "data.pendo.io"
REQUEST_TIMEOUT_SECONDS = 5


def track(event, properties=None):
    integration_key = os.environ.get("PENDO_INTEGRATION_KEY")
    if not integration_key:
        return

    data_host = os.environ.get("PENDO_DATA_HOST", DEFAULT_DATA_HOST)
    # Drop empty values so properties stay small and only hold known results
    cleaned = {
        key: value for key, value in (properties or {}).items() if value is not None
    }
    payload = {
        "type": "track",
        "event": event,
        "visitorId": os.environ.get("PENDO_VISITOR_ID", "system"),
        "accountId": os.environ.get("PENDO_ACCOUNT_ID", "system"),
        "timestamp": int(time.time() * 1000),
        "properties": cleaned,
    }
    headers = {
        "Content-Type": "application/json",
        "x-pendo-integration-key": integration_key,
    }

    try:
        response = requests.post(
            "https://" + data_host + "/data/track",
            json=payload,
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        if response.status_code >= 400:
            sys.stderr.write(
                "Pendo track event " + event + " failed with status "
                + str(response.status_code) + "\n"
            )
    except Exception as exc:
        sys.stderr.write("Pendo track event " + event + " failed: " + str(exc) + "\n")
