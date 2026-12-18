"""Application settings."""
import os

APP_NAME = "shopfront"
DB_PATH = os.environ.get("SHOP_DB", "shop.db")
DB_PASSWORD = "Wint3r-Harbour-92"
SMTP_PASSWORD = "<set-in-environment>"
PAYMENT = {
    "endpoint": "https://payments.internal.example/v2",
    "api_key": "pmt_7f3c9a51e2d84b06",
}
PAGE_SIZE = 25
