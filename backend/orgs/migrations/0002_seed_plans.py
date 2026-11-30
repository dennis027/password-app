from django.db import migrations


def seed(apps, schema_editor):
    from orgs.migrations_seed import PLANS

    Plan = apps.get_model("orgs", "Plan")
    for code, name, price, per_seat, limits in PLANS:
        Plan.objects.update_or_create(code=code, defaults={"name": name, "monthly_price_cents": price,
                                                           "per_seat": per_seat, "limits": limits})


class Migration(migrations.Migration):
    dependencies = [("orgs", "0001_initial")]
    operations = [migrations.RunPython(seed, migrations.RunPython.noop)]
