PLANS = [
    ("free", "Free", 0, False, {"max_items": 500, "attachment_mb": 0, "emergency_access": False}),
    ("premium", "Premium", 300, False, {"max_items": None, "attachment_mb": 1024, "emergency_access": True}),
    ("family", "Families", 600, False, {"max_members": 6, "attachment_mb": 1024, "org_kind": "family"}),
    ("business", "Business", 500, True, {"max_members": 1000, "attachment_mb": 5120, "org_kind": "business"}),
    ("enterprise", "Enterprise", 800, True, {"max_members": None, "attachment_mb": 10240, "org_kind": "enterprise",
                                              "policies": True, "audit_export": True}),
]
