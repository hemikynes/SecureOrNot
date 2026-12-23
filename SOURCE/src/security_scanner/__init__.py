"""SecureOrNot offline, multi-engine static analysis."""

__version__ = "1.1.0"
PRODUCT_ID = "SecureOrNot"
PRODUCT_NAME = "SecureOrNot?"
PRODUCT_RELEASE = "1.1.0-win-native"
PRODUCT_TAGLINES = {"en": "Scan. Detect. Verify.", "tr": "Tarayın. Tespit edin. Doğrulayın."}


def report_product():
    """Return fresh build identity metadata without changing stored scans."""
    return {"name": PRODUCT_NAME, "version": PRODUCT_RELEASE}
