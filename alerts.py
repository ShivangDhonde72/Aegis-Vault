import os
import smtplib
import ssl
import traceback
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.image import MIMEImage

# Sender credentials environment variables se aate hain
# .env file me set karein (see .env.example)
SENDER_EMAIL = os.environ.get("SENDER_EMAIL", "")
SENDER_PASSWORD = os.environ.get("SENDER_PASSWORD", "")


def send_email_alert(to_email, subject, body, image_path=None):
    if not SENDER_EMAIL or not SENDER_PASSWORD:
        print("❌ [EMAIL ERROR] SENDER_EMAIL / SENDER_PASSWORD env vars set nahi hain!")
        print("   .env file me apna Gmail aur App Password set karein. See .env.example")
        return False, "Sender credentials missing"

    if not to_email:
        print("❌ [EMAIL ERROR] Recipient email (to_email) empty hai!")
        return False, "Recipient email missing"

    try:
        msg = MIMEMultipart()
        msg['From'] = SENDER_EMAIL
        msg['To'] = to_email
        msg['Subject'] = subject
        msg.attach(MIMEText(body, 'plain'))

        if image_path and os.path.exists(image_path):
            with open(image_path, 'rb') as fp:
                img = MIMEImage(fp.read())
                img.add_header('Content-Disposition', 'attachment',
                               filename=os.path.basename(image_path))
                msg.attach(img)

        context = ssl.create_default_context()
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            server.login(SENDER_EMAIL, SENDER_PASSWORD.replace(" ", ""))
            server.send_message(msg)

        print(f"✅ [EMAIL SENT] Alert successfully sent to: {to_email}")
        return True, "Email sent successfully"

    except Exception as e:
        print(f"❌ [EMAIL ERROR] {type(e).__name__}: {e}")
        traceback.print_exc()
        return False, str(e)