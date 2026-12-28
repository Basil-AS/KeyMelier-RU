"""KeyMelier version. Bump before tagging a release (git tag vX.Y.Z)."""

__version__ = "1.8.9"

# Revision of the independent Russian fork (numeric upstream version unchanged).
RU_REVISION = 10
FULL_VERSION = f"{__version__}-ru.{RU_REVISION}"
NUMERIC_VERSION = f"{__version__}.{RU_REVISION}"
