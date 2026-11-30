from django.urls import path

from . import views

urlpatterns = [
    path("orgs", views.orgs),
    path("orgs/<uuid:org_id>", views.org_detail),
    path("orgs/<uuid:org_id>/invite", views.invite),
    path("orgs/<uuid:org_id>/accept", views.accept),
    path("orgs/<uuid:org_id>/dashboard", views.org_dashboard),
    path("orgs/<uuid:org_id>/audit", views.org_audit),
    path("orgs/<uuid:org_id>/collections", views.create_collection),
    path("orgs/<uuid:org_id>/collections/<uuid:vault_id>", views.delete_collection),
    path("orgs/<uuid:org_id>/members/<uuid:member_id>", views.member_detail),
    path("orgs/<uuid:org_id>/members/<uuid:member_id>/confirm", views.confirm_member),
    path("billing/plans", views.plans),
    path("billing/subscription", views.my_subscription),
    path("billing/checkout", views.checkout),
    path("billing/webhook", views.stripe_webhook),
]
