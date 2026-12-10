"""Celery settings that long-running jobs depend on."""


def test_celery_redelivery_timeout_exceeds_longest_task():
    from app.tasks.celery_app import celery_app

    timeout = celery_app.conf.broker_transport_options["visibility_timeout"]
    assert timeout > 8 * 3600  # initialize_database hard time limit
