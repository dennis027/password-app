from django.urls import path, re_path

from . import views

urlpatterns = [
    path("shares", views.item_shares),
    path("shares/received", views.received_shares),
    path("shares/<uuid:share_id>/revoke", views.revoke_item_share),
    path("links", views.links),
    path("links/<uuid:link_id>/revoke", views.revoke_link),
    path("links/<uuid:link_id>/meta", views.link_meta),
    path("links/<uuid:link_id>/open", views.link_open),
    path("emergency", views.emergency),
    path("emergency/<uuid:ea_id>", views.emergency_delete),
    path("emergency/<uuid:ea_id>/accept", views.emergency_accept),
    path("emergency/<uuid:ea_id>/confirm", views.emergency_confirm),
    path("emergency/<uuid:ea_id>/request", views.emergency_request),
    path("emergency/<uuid:ea_id>/vault", views.emergency_vault),
    re_path(r"^emergency/(?P<ea_id>[0-9a-f-]{36})/(?P<decision>approve|reject)$", views.emergency_decide),
]
