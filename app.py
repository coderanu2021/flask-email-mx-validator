from flask import Flask, request, jsonify, render_template
import argparse
import json
import dns.resolver

app = Flask(__name__)

BLOCKLIST_FILE = "disposable_email_blocklist.conf"


def load_blocklist():
    try:
        with open(BLOCKLIST_FILE, "r", encoding="utf-8") as f:
            return {
                line.strip().lower()
                for line in f
                if line.strip() and not line.startswith("#")
            }
    except FileNotFoundError:
        app.logger.warning("%s not found; disposable domain checks are disabled.", BLOCKLIST_FILE)
        return set()

DISPOSABLE_DOMAINS = load_blocklist()

def get_root_domain(host):
    parts = host.lower().rstrip(".").split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host.lower()


def parse_domain(email):
    if "@" not in email:
        raise ValueError("Invalid email address")
    domain = email.split("@", 1)[1].strip().lower()
    if not domain:
        raise ValueError("Invalid email address")
    return domain


def check_host(domain):
    domain = domain.lower().strip()
    if domain in DISPOSABLE_DOMAINS:
        return {
            "valid": False,
            "reason": "Disposable email domain detected",
            "domain": domain
        }

    try:
        mx_records = dns.resolver.resolve(domain, "MX")
        for mx in mx_records:
            mx_host = str(mx.exchange).rstrip(".").lower()
            root_domain = get_root_domain(mx_host)
            if root_domain in DISPOSABLE_DOMAINS:
                return {
                    "valid": False,
                    "reason": "Disposable MX detected",
                    "mx": mx_host,
                    "root_domain": root_domain,
                    "domain": domain
                }
    except Exception:
        pass

    return {"valid": True, "domain": domain}


def check_email_domain(email):
    domain = parse_domain(email)
    result = check_host(domain)
    return {"email": email, **result}


@app.route("/check-email")
def check_email():
    email = request.args.get("email", "").strip().lower()
    if not email:
        return jsonify({"valid": False, "reason": "Missing email parameter"}), 400

    try:
        return jsonify(check_email_domain(email))
    except ValueError as e:
        return jsonify({"valid": False, "reason": str(e)}), 400


@app.route("/check-emails", methods=["GET", "POST"])
def check_emails():
    emails = []
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        emails = data.get("emails") if isinstance(data, dict) else None
    else:
        emails_param = request.args.get("emails", "")
        if emails_param:
            emails = [e.strip().lower() for e in emails_param.split(",") if e.strip()]

    if not emails:
        return jsonify({"valid": False, "reason": "Missing emails list"}), 400
    if not isinstance(emails, list):
        return jsonify({"valid": False, "reason": "Emails must be a list"}), 400

    results = []
    for email in emails:
        try:
            results.append(check_email_domain(email))
        except ValueError as e:
            results.append({"email": email, "valid": False, "reason": str(e)})

    return jsonify({"results": results})


@app.route("/check-host")
def api_check_host():
    host = request.args.get("host", "").strip().lower()
    if not host:
        return jsonify({"valid": False, "reason": "Missing host parameter"}), 400

    return jsonify(check_host(host))


@app.route("/api/info")
def api_info():
    return jsonify({
        "message": "Disposable Email Checker API",
        "check_endpoint": "/check-email?email=tehzmhwugnuhbehlxe@onldm.net",
        "check_host_endpoint": "/check-host?host=example.com",
        "batch_endpoint": "/check-emails?emails=one@example.com,two@example.com",
        "status": "running"
    })


@app.route("/")
def home():
    return render_template("index.html")


def load_emails_from_file(file_path):
    with open(file_path, "r", encoding="utf-8") as f:
        return [
            line.strip().lower()
            for line in f
            if line.strip() and not line.strip().startswith("#")
        ]


def check_emails_list(emails):
    results = []
    for email in emails:
        if not isinstance(email, str):
            results.append({"email": None, "valid": False, "reason": "Invalid email entry"})
            continue
        try:
            results.append(check_email_domain(email))
        except ValueError as e:
            results.append({"email": email, "valid": False, "reason": str(e)})
    return results


def main():
    parser = argparse.ArgumentParser(description="Disposable Email Checker")
    parser.add_argument("--file", "-f", help="Path to a file with one email address per line")
    parser.add_argument("--check-host", help="Check a specific host/domain and print the result")
    parser.add_argument("--host", default="127.0.0.1", help="Flask host to bind to")
    parser.add_argument("--port", default=5000, type=int, help="Flask port to bind to")
    parser.add_argument("--debug", action="store_true", help="Run Flask in debug mode")
    args = parser.parse_args()

    if args.file:
        emails = load_emails_from_file(args.file)
        results = check_emails_list(emails)
        print(json.dumps({"results": results}, indent=2))
    elif args.check_host:
        result = check_host(args.check_host)
        print(json.dumps(result, indent=2))
    else:
        app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
