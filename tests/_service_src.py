"""The source of a service module AND of every module split out of it.

web_dashboard/services/azure_service.py is being split into siblings (azure_managed_nodes.py,
azure_ot_zoning.py, ...; see CONTRIBUTING, "Splitting a large service module"). A test that
reads `azure_service.py` as text to enforce a rule over the Azure layer would, after a move,
quietly stop covering the code that left: a scan for `asyncio.to_thread` (the shared-executor
outage guard in test_cloud_executor) or for inline tag reads (test_tag_policy) passes on a file
that no longer contains the code it exists to watch. Those tests read through here instead, so
they cover the whole logical module however it is divided.

A module counts as split out of `<stem>` when it carries the marker every moved module has:
`from . import <stem> as _az`, the late-bound handle on the original (scripts/split_module.py
writes it). No list to maintain: a new split module is covered the moment it exists.

Not a test file (no ``test_`` prefix): imported by tests, run by none.
"""
import os
import re

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SERVICES = os.path.join(_ROOT, "web_dashboard", "services")


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def service_files(stem):
    """Paths of ``<stem>.py`` followed by every service module split out of it."""
    stem = stem[:-3] if stem.endswith(".py") else stem
    marker = re.compile(rf"^from \. import {re.escape(stem)} as _az\b", re.M)
    paths = [os.path.join(_SERVICES, stem + ".py")]
    for name in sorted(os.listdir(_SERVICES)):
        if name.endswith(".py") and name != stem + ".py":
            path = os.path.join(_SERVICES, name)
            if marker.search(_read(path)):
                paths.append(path)
    return paths


def service_source(stem):
    """The text of ``<stem>.py`` and its split-out modules, one after another."""
    return "\n".join(_read(p) for p in service_files(stem))
