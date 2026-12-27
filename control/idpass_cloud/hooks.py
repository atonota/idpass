app_name = "idpass_cloud"
app_title = "idpass Cloud"
app_publisher = "atonota"
app_description = "idpass management application for Frappe"
app_license = "MIT"

# Installation, module registration and the protected destination belong to Frappe.
add_to_apps_screen = [
    {
        "name": app_name,
        "title": app_title,
        "route": "/desk/installed-applications",
        "has_permission": "idpass_cloud.can_manage",
    }
]

# A customer's panel server sends the person's own access token on a short list of endpoints.
auth_hooks = ["idpass_cloud.panel_access.validate"]
