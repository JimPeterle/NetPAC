"""Ansible callback: writes the values of set_stats to NETPAC_OUTPUT_FILE, for the next steps of a workflow.

Ansible loads this file itself; NetPAC sets ANSIBLE_CALLBACK_PLUGINS for workflow jobs only.
"""

import json
import os

from ansible.plugins.callback import CallbackBase

DOCUMENTATION = """
name: netpac_outputs
type: aggregate
short_description: Passes set_stats values to NetPAC workflows
description:
  - Writes the values of set_stats (without per_host) as JSON to the file in NETPAC_OUTPUT_FILE.
"""


class CallbackModule(CallbackBase):
    """Stores the custom stats at the end of the playbook."""

    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "netpac_outputs"

    def v2_playbook_on_stats(self, stats):
        """Writes the values that were set for the whole run ('_run'), not those of single hosts."""

        path = os.environ.get("NETPAC_OUTPUT_FILE")
        values = stats.custom.get("_run")
        if path and values:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(values, f, default=str)
