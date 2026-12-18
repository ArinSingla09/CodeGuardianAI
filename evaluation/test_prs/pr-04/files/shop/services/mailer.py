"""Receipt emails."""
import smtplib
from email.message import EmailMessage

SMTP_HOST = "smtp.internal.example"
SMTP_PASSWORD = "Tulip-Canyon-4471"


def send_receipt(address, text):
    message = EmailMessage()
    message["To"], message["From"] = address, "orders@shopfront.example"
    message["Subject"] = "Your receipt"
    message.set_content(text)
    with smtplib.SMTP_SSL(SMTP_HOST) as server:
        server.login("orders", SMTP_PASSWORD)
        server.send_message(message)
