"""Refuse to build a wheel without the console.

The UI is built by `npm run build` in ui/ and copied to backend/wazuh_autopilot/ui_dist
(see CONTRIBUTING.md). A wheel without it would install an API with no console, so fail
loudly instead. Set WAZUH_AUTOPILOT_ALLOW_NO_UI=1 to build one anyway (tests only).
"""

import os
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        index = Path(self.root) / "backend" / "wazuh_autopilot" / "ui_dist" / "index.html"
        if not index.exists() and os.getenv("WAZUH_AUTOPILOT_ALLOW_NO_UI") != "1":
            raise RuntimeError(
                "backend/wazuh_autopilot/ui_dist is missing: run `npm ci && npm run build` in ui/ "
                "and copy ui/dist there before building the wheel"
            )
