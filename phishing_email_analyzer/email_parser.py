from email import policy
from email.parser import BytesParser
import re

def parse_email(file_path):

    with open(file_path, "rb") as file:

        msg = BytesParser(
            policy=policy.default
        ).parse(file)

    sender = msg["From"]

    subject = msg["Subject"]

    body = ""

    if msg.is_multipart():

        for part in msg.walk():

            if part.get_content_type() == "text/plain":

                body += part.get_content()

    else:

        body = msg.get_content()

    urls = re.findall(
        r'https?://[^\s]+',
        body
    )

    return sender, subject, body, urls