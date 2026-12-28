#!/usr/bin/env python3
"""Start the remote agent, which is the ``dashboard_agent`` package beside this file.

Kept so ``python /app/agent.py`` (the image's entrypoint before the agent became a package)
still works: in a container whose entrypoint was pinned by hand, or one the updater
recreates without the old image to compare against (runners/agent-updater ``successor_body``).
"""
import runpy

runpy.run_module("dashboard_agent", run_name="__main__", alter_sys=True)
