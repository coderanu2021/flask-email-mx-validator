Disposable Email Checker

1. Download disposable_email_blocklist.conf from:
https://github.com/disposable-email-domains/disposable-email-domains

2. Place it in the same folder as app.py

3. Install:
pip install -r requirements.txt

4. Run server:
python app.py

API:
/check-email?email=test@example.com
/check-emails?emails=one@example.com,two@example.com

POST /check-emails JSON body:
{ "emails": ["one@example.com", "two@example.com"] }

5. Run from file:
python app.py --file emails.txt

File format: one email address per line. Blank lines and lines starting with # are ignored.
