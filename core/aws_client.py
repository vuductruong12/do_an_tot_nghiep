from botocore.config import Config


AWS_READ_CLIENT_CONFIG = Config(
    retries={
        "mode": "standard",
        "max_attempts": 5,
    },
)


def create_read_client(session, service_name: str):
    """Create an AWS read client with the scanner's common retry policy."""
    return session.client(service_name, config=AWS_READ_CLIENT_CONFIG)
