import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Point Alembic at the ORM metadata so `--autogenerate` can detect drift
# between the models and the migration history.
from app.db.models import Base  # noqa: E402

target_metadata = Base.metadata


def get_url():
    # Prefer env override when running locally
    return os.getenv('DATABASE_URL', config.get_main_option('sqlalchemy.url'))


def run_migrations_offline():
    url = get_url()
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True, compare_type=True)

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    connectable = engine_from_config(
        configuration={**config.get_section(config.config_ini_section), 'sqlalchemy.url': get_url()},
        prefix='sqlalchemy.',
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()


