from django.urls import path

from . import views

urlpatterns = [
    path("sync", views.sync),
    path("directory", views.directory),
    path("vault-export-event", views.export_event),
    path("vaults", views.create_vault),
    path("vaults/<uuid:vault_id>", views.vault_detail),
    path("vaults/<uuid:vault_id>/rotate", views.rotate_vault),
    path("vaults/<uuid:vault_id>/grants", views.grants),
    path("vaults/<uuid:vault_id>/grants/<uuid:account_id>", views.revoke_grant),
    path("vaults/<uuid:vault_id>/items/<uuid:item_id>", views.item_detail),
    path("vaults/<uuid:vault_id>/items/<uuid:item_id>/restore", views.restore_item),
    path("vaults/<uuid:vault_id>/items/<uuid:item_id>/move", views.move_item),
    path("vaults/<uuid:vault_id>/items/<uuid:item_id>/attachments", views.upload_attachment),
    path("vaults/<uuid:vault_id>/items/<uuid:item_id>/attachments/<uuid:attachment_id>", views.attachment_detail),
]
