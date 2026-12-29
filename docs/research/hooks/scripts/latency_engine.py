#!/usr/bin/env python3
"""Reads its input, imports the policy engine and manifest loader, exits 0. Research fixture."""

import sys

import bawbel_gate.policy.engine  # noqa: F401
import bawbel_gate.policy.manifest  # noqa: F401

sys.stdin.read()
