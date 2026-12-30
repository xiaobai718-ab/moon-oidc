"""Isolate test servers from a developer's manual MOON_OIDC_* settings."""
import os
from pathlib import Path


def server_environment(root, **settings):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith('MOON_OIDC_')}
    env['MOON_OIDC_CONFIG'] = str(Path(root) / 'config/demo.json')
    env.update({key: str(value) for key, value in settings.items()})
    return env
