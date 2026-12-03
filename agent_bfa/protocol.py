"""Action identifiers shared by the operator and agent interfaces."""

import re


ACTION_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
