"""structlog configuration for samsa-detect.

Hard no-PII rule (Code Measure 2.1): this service must never log client IP,
User-Agent, or request bodies. We therefore:
  * do NOT install a request-logging middleware that captures those fields
    (unlike daku-main's app/middleware/logging.py), and
  * silence the uvicorn access logger, which would otherwise emit the client
    address on every request.
"""

import logging

import structlog


def setup_logging() -> None:
    """Configure structlog + stdlib logging without any PII capture."""
    settings_level = logging.getLevelName(_normalised_level())

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(settings_level),
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )

    logging.basicConfig(level=settings_level, format="%(message)s")

    # No-PII: mute the uvicorn/gunicorn access logger entirely. The access log line
    # contains the client IP, which we must not record. Application-level structlog
    # events (which carry no client address) remain enabled.
    for access_logger_name in ("uvicorn.access", "gunicorn.access"):
        access_logger = logging.getLogger(access_logger_name)
        access_logger.handlers.clear()
        access_logger.setLevel(logging.CRITICAL + 1)
        access_logger.propagate = False
        access_logger.disabled = True


def _normalised_level() -> str:
    """Resolve the configured log level, tolerating numeric strings."""
    from app.settings import get_settings

    raw = get_settings().LOG_LEVEL
    if raw.isdigit():
        return logging.getLevelName(int(raw))
    return raw.upper()
