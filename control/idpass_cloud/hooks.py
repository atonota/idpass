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

# The page had this address before. People may still have the old link.
website_redirects = [{"source": "/idpass-invitations", "target": "/invitations"}]

# Without these values every page shows the name and the icon of the software it is built with.
# An empty footer text would not count as a value.
website_context = {"footer_powered": " ", "favicon": "/assets/idpass_cloud/favicon.svg"}

# A customer's panel server sends the person's own access token on a short list of endpoints.
auth_hooks = ["idpass_cloud.panel_access.validate"]

# Frappe falls back to its own time zone when the site has none. Both steps fill only an empty value.
after_install = "idpass_cloud.site_setup.ensure_time_zone"
after_migrate = "idpass_cloud.site_setup.ensure_time_zone"
