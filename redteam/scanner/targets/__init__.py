"""Registry of target adapters, by name. Add a classmate's app here."""
from redteam.scanner.targets.refund_me_maybe import RefundMeMaybe

TARGETS = {cls.name: cls for cls in (RefundMeMaybe,)}
