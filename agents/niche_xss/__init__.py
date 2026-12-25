"""Niche XSS finder: record a page once, then attack an offline replay of it.

The target sees one ordinary page load (or none, when a HAR or proxy capture already
exists). Everything after that runs in Chromium with the network off, against the recorded
responses, so we can change anything the server said, press every button and pollute every
object without sending a request. ``skills/xss/scripts/niche_xss.py`` is the command.
"""
