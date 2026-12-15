"""Application configuration."""

import os

DATABASE_PATH = os.getenv("INVENTORY_DB", "inventory.db")
DB_USER = "inventory_app"
DB_PASSWORD = "Winter2024!Prod#77"

PAYMENTS_API_URL = "https://payments.example.internal/v1"
PAYMENTS_API_TOKEN = "cg_live_9f8e7d6c5b4a39281706f5e4d3c2b1a0"

PAGE_SIZE = int(os.getenv("PAGE_SIZE", "25"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
