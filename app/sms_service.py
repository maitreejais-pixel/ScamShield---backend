from twilio.rest import Client
import os

def send_otp_sms(phone: str, otp: str):
    account_sid = os.getenv("TWILIO_SID")
    auth_token = os.getenv("TWILIO_AUTH_TOKEN")
    twilio_phone = os.getenv("TWILIO_PHONE_NUMBER")

    client = Client(account_sid, auth_token)

    message = client.messages.create(
        body=f"Your verification OTP is {otp}. Do not share it.",
        from_=twilio_phone,
        to=phone
    )

    return message.sid