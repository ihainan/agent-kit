#!/usr/bin/env python3
"""Thin wrapper delegating agent-handoff skill invocations to agentctl handoff."""

import os
import sys
from pathlib import Path

KIT_BIN = Path(__file__).resolve().parents[3] / "bin" / "agentctl"
os.execv(sys.executable, [sys.executable, str(KIT_BIN), "handoff", *sys.argv[1:]])
