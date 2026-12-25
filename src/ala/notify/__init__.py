"""Notifications: e-mail, Slack, Teams, webhooks and ticketing (FR-INT-4), including breach notices."""
from .router import Notifier

__all__ = ["Notifier"]
