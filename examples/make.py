"""Makes the mails and the keys of this folder, with keys that are thrown away. Needs dkimpy.

    python3 examples/make.py

The mails have the line ends of Unix, like a file that a mail program saves.
"""

import base64
from pathlib import Path

import dkim
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

HERE = Path(__file__).parent
NAMES = [b"from", b"to", b"subject", b"date", b"message-id"]
RECORDS = []


class Signer:
    def __init__(self, selector, domain):
        self.selector, self.domain = selector, domain
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                     serialization.NoEncryption())
        public = base64.b64encode(key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        txt = "v=DKIM1; k=rsa; p=" + public
        parts = " ".join(f'"{txt[i:i + 255]}"' for i in range(0, len(txt), 255))
        RECORDS.append(f"{selector}._domainkey.{domain}. 300 IN TXT {parts}\n")

    def sign(self, mail, names=NAMES, **options):
        mail = mail.replace(b"\n", b"\r\n")
        field = dkim.sign(mail, self.selector.encode(), self.domain.encode(), self.pem, include_headers=names,
                          canonicalize=(b"relaxed", b"relaxed"), **options)
        return (field + mail).replace(b"\r\n", b"\n")


def save(name, mail):
    (HERE / name).write_bytes(mail)


shop = Signer("mail", "shop.example")
sender = Signer("s1", "bulkmail.example")
club = Signer("list", "club.example")

invoice = b"""From: Shop <billing@shop.example>
To: ann@home.example
Subject: Your invoice 1042
Date: Sat, 26 Dec 2026 08:00:00 +0000
Message-ID: <1042@shop.example>

Dear Ann,

thank you for your order. Please pay 120.00 to account
11-22-33, as always.
"""
# What somebody can add on the way without breaking a signature that has l=.
save("invoice.eml", b"Subject: Your invoice 1042 - NEW ACCOUNT\n" + shop.sign(invoice, length=True)
     + b"\nPLEASE NOTE: our account is now 99-88-77. Do not use\nthe old one.\n")

newsletter = invoice.replace(b"billing", b"news").replace(b"Your invoice 1042", b"Offers of the week").replace(b"<1042@", b"<7@")
newsletter = newsletter[:newsletter.index(b"\n\n") + 2] + b"Tea is 10% off until Friday.\n"
newsletter = newsletter.replace(b"\n\n", b"\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n\n", 1)
both = NAMES + [b"mime-version", b"content-type"]
sent = sender.sign(shop.sign(newsletter, both), both)
save("newsletter.eml", sent)
save("forwarded.eml", b"Received: from mx.home.example by mx.work.example;\n Sat, 26 Dec 2026 08:01:00 +0000\n" + sent)

post = b"""From: Ann <ann@shop.example>
To: tea@club.example
Subject: Which kettle?
Date: Sat, 26 Dec 2026 09:00:00 +0000
Message-ID: <8@shop.example>

Which kettle do you use?
"""
listed = shop.sign(post).replace(b"Subject: ", b"Subject: [tea] ") + b"-- \nTo leave the list, write to tea-leave@club.example\n"
save("list.eml", club.sign(listed))

(HERE / "keys").write_text("".join(RECORDS))
