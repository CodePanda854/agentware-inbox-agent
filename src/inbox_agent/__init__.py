"""Inbox Duty Agent — an unattended inbox & calendar agent (Agentware T1).

Hand-written small loop: perceive -> classify -> policy check -> act -> trace.
All safety decisions are made in code (see policy.py), never by a model.
"""

__version__ = "0.1.0"
