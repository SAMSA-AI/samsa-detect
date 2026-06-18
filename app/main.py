"""Local development entrypoint for samsa-detect.

Run with: python -m app.main

access_log is disabled here too (no-PII rule): the uvicorn access log records the
client address, which this service must never log. Production launches via
start.sh apply the same setting.
"""

import uvicorn

from app.application import get_app
from app.settings import get_settings


def main() -> None:
    """Run the development server."""
    settings = get_settings()
    uvicorn.run(
        get_app(),
        host=settings.HOST,
        port=settings.PORT,
        access_log=False,
    )


if __name__ == "__main__":
    main()
