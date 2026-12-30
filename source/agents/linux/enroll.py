"""Local enrollment only. The installed agent is a standalone Go binary."""
import json
import ssl
from urllib import error, parse, request


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def validate_server_url(url, allow_http=False):
    target = parse.urlsplit(url)
    allowed_protocol = target.scheme == "https"
    if (not allowed_protocol or not target.hostname or target.username is not None
            or target.password is not None or target.path not in ("", "/")
            or target.query or target.fragment):
        raise ValueError("Enter an HTTPS origin without a path.")
    return url.rstrip("/")


def api(config, endpoint, data):
    if endpoint != "enroll" or data != {"channel":"linux"} or not config["url"].startswith("https://"):
        raise ValueError("Invalid enrollment request.")
    url = config["url"].rstrip("/") + "/api/runner/enroll"
    req = request.Request(url, data=json.dumps(data).encode(), method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + config["token"],
    })
    handlers = [NoRedirect, request.ProxyHandler({})]
    if config.get("clientCert") or config.get("caFile"):
        context = ssl.create_default_context(cafile=config.get("caFile") or None)
        if config.get("clientCert"):
            context.load_cert_chain(config["clientCert"], config["clientKey"])
        handlers.append(request.HTTPSHandler(context=context))
    try:
        with request.build_opener(*handlers).open(req, timeout=30) as reply:
            raw = reply.read(262145)
            if len(raw) > 262144:
                raise ValueError("The server response exceeded the size limit.")
            return json.loads(raw)
    except error.HTTPError as exc:
        if exc.code == 401:
            try:
                message = json.loads(exc.read(4096)).get("message")
            except (ValueError, AttributeError):
                message = None
            if message == "Invalid agent credentials.":
                hint = "Authorization header missing or invalid; check the reverse proxy."
            elif message == "Enrollment code expired, was already used, or belongs to a different device.":
                hint = "Create a fresh Home enrollment code for the Linux channel (valid five minutes)."
            else:
                hint = "Check the Home server URL and reverse proxy authentication."
            raise ValueError("HTTP 401: " + hint) from None
        raise ValueError("Enrollment failed: HTTP " + str(exc.code)) from None
