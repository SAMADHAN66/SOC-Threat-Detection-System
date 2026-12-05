
import os
import smtplib
import ssl
from pathlib import Path
from email.message import EmailMessage
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / ".env")

GMAIL_ADDRESS = os.getenv("GMAIL_ADDRESS")
GMAIL_APP_PASSWORD = os.getenv("GMAIL_APP_PASSWORD")
RECIPIENT_EMAIL = os.getenv("RECIPIENT_EMAIL")


def send_email_alert(alert):

    if not all([
        GMAIL_ADDRESS,
        GMAIL_APP_PASSWORD,
        RECIPIENT_EMAIL
    ]):
        print("Error: Gmail credentials are missing.")
        return False

    message = EmailMessage()

    message["Subject"] = (
        f"SOC Alert: {alert.get('severity')} - "
        f"{alert.get('alert_type')}"
    )

    message["From"] = GMAIL_ADDRESS
    message["To"] = RECIPIENT_EMAIL

    body = "SOC SECURITY ALERT\n"
    body += "=" * 40 + "\n\n"

    for key, value in alert.items():
        label = key.replace("_", " ").title()
        body += f"{label}: {value}\n"

    body += "\nPlease review your SOC dashboard."
    body += "\n\nPython-Based SOC Threat Detection System"

    message.set_content(body)

    try:
        context = ssl.create_default_context()

        with smtplib.SMTP(
            "smtp.gmail.com", 587, timeout=30
        ) as server:

            server.ehlo()
            server.starttls(context=context)
            server.ehlo()

            server.login(
                GMAIL_ADDRESS,
                GMAIL_APP_PASSWORD
            )

            server.send_message(message)

        print("Email alert sent successfully.")
        return True

    except Exception as error:
        print(f"Email delivery failed: {error}")
        return False


if __name__ == "__main__":

    test_alert = {
        "alert_type": "SOC Email Notification Test",
        "severity": "High",
        "source_ip": "192.168.1.105",
        "status": "Test",
        "message": "This is a simulated security alert."
    }

    send_email_alert(test_alert)
code .env.example